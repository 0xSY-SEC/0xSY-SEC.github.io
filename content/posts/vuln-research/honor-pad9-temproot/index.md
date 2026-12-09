---
title: "荣耀平板 9 免解 BL 临时 Root：CVE-2026-43499 的一次设备级适配"
date: 2026-12-09
draft: false
description: "bootloader 锁死、官方不发解锁码的荣耀平板 9，用 GhostLock 拿到一次开机内的 root。"
summary: "荣耀平板 9（HEY2-W09，骁龙 6 Gen 1）的 bootloader 解不开，官方也不发解锁码。这台机器最后是用 CVE-2026-43499 拿到临时 root 的，重启就没了。下面是从内核配置、设备偏移、CFI 和模块签名一路折腾到跑通的记录。"
tags:
  - Android
  - 内核漏洞
  - 提权
  - CVE-2026-43499
  - GhostLock
  - KernelSU
  - 荣耀
categories:
  - 漏洞研究
showTableOfContents: true
---

## 结果

荣耀平板 9，HEY2-W09 / HNHEY2-Q，骁龙 6 Gen 1（SM6450）。root 拿到了，三个条件：

- bootloader 全程锁定，没解
- boot / super / vbmeta 一个字节没写
- 重启就没了

管理器里显示 `工作中 [越狱模式]`、`LKM`、版本 `32601-2`，`su -c id` 返回 `uid=0(root)`，SELinux 域 `u:r:ksu:s0`。

![](about.jpg)

*荣耀平板 9，HEY2-W09，8.0.0.191(C00E185R3P4)，Android 14。处理器那一栏官方写的是「第一代骁龙 6 移动平台」，就是 SM6450。*

这不是一键 root，也没法套到别的机器上，同型号换个固件版本大概率就失效。它能说明的事情只有一件：BL 锁死的情况下，内核里的本地提权仍然绕得过去，前提是厂商没把那个补丁打上。

## 编号差了一位

我一开始记成 43399，查了一圈才发现方向全错。

| 编号 | 实际是什么 | 能不能用 |
| --- | --- | --- |
| CVE-2026-43399 | Linux `drm/amdgpu` 引用泄漏 | 不能 |
| CVE-2024-43399 | MobSF 的 Zip Slip | 不能 |
| CVE-2025-43399 | Apple iOS/macOS 信息泄露 | 不能 |
| CVE-2026-43499 | Linux rtmutex UAF（GhostLock） | 用这个 |

## 漏洞

CVE-2026-43499，代号 GhostLock，Linux 内核 rtmutex 子系统里的 use-after-free，位置在 `kernel/locking/rtmutex.c` 的 `remove_waiter()`。

这个函数默认被清理的等待者一定属于当前正在执行的任务，所以出队时直接用了 `current`。而 `futex_requeue()` 调 `rt_mutex_start_proxy_lock()` 做代理锁回滚的时候，`waiter->task` 并不是 `current`。于是 rbtree 出队没持有 `waiter->task->pi_lock`，目标任务的 `pi_blocked_on` 也没被清空，waiter 结构已经释放了，任务还留着指针。堆喷把这块内存抢回来伪造一个 waiter，接下来 PI 链调整时的 rbtree 重平衡就会往受控地址写受控值。

这条 bug 从 2011 年的 2.6.39 一直活到 2026 年。修法是把 `remove_waiter()` 里的 `current` 换成 `waiter::task`，各分支的修复线是 5.10.261、5.15.212、6.1.175、6.6.140、6.12.86、6.18.27。

内核自带的 lockdep 查不出来。它只检查锁的持有状态，不检查清理的对象对不对。

对 Android 影响大，是因为触发条件只有一个 `CONFIG_FUTEX_PI=y`。futex 优先级继承是 `pthread_mutex` PI 属性的底层依赖，厂商内核基本都开着。

## 这台机器为什么在范围内

`/proc/config.gz` 里读出来的四项：

```
CONFIG_FUTEX_PI=y            ← 唯一的硬性前提
CONFIG_KALLSYMS_ALL=y        ← 模块能解析 52 万行符号
CONFIG_CFI_CLANG=y           ← 有 CFI，麻烦但能绕
CONFIG_MODULE_SIG_FORCE=y    ← 强制模块签名，得临时关掉
```

`CONFIG_MODULE_SIG_FORCE=y` 意味着未签名模块一律加载不了。整条链得先在内存里把 `sig_enforce` 改成 0，等 `kernelsu.ko` 晚加载完再改回 1。

真正麻烦的是 `CONFIG_CFI_CLANG=y`。编译器生成的间接调用带 CFI 类型哈希，荣耀的 HISEC 把不匹配当成攻击，直接硬复位设备。移植版因此把 83 个内核函数全改走裸汇编跳板，一个 C 函数指针都不敢留。

网上那些一键 root 工具在这台机器上跑不通，原因也在这：它们带的是别人机型的 profile，偏移对不上，CFI 哈希对不上，一跑就复位。

## 链子

```
CVE-2026-43499 (futex PI UAF)
        │
        ├─► KASLR 泄漏（nf_logger 槽位 + boot_id）
        ├─► sysctl boot_id ctl_table 劫持
        │      └─► direct-map 别名 → 内核任意读写
        ├─► cred 换成 init_cred  →  uid=0（内核域）
        ├─► SELinux → permissive
        ├─► sig_enforce → 0
        └─► 晚加载 kernelsu.ko
               ├─► 208 个未定义符号按 /proc/kallsyms 重写成 SHN_ABS
               └─► ksud 四阶段 → 管理器接管
```

KASLR 是这么泄的：`nf_log_register()` 会把 `nfulnl_logger` 的地址写进静态的 `loggers[][]` 数组。静态镜像里那格是 0，跑起来是实际链接地址，一比就能算出 slide。这次的实测值是 `0x1f4a400000`。

任意读写来自 `sysctl_bootid`。它是 16 字节缓冲区，对应的 `ctl_table` 项在 `random_table + 0x100`。把 `ctl.data` 改成任意内核地址，读 `/proc/sys/kernel/random/boot_id` 就得到 16 字节内核内存。

写入目标挑的是 `buffer + 3`，不是 `buffer`。这样 rb_erase 的次级 8 字节存储还落在缓冲区跟它紧邻的尾部，不会踩坏相邻数据。稳不稳就看这种地方。

模块过签名校验的办法：`load_ko` 读 `/proc/kallsyms`（此时 `kptr_restrict` 已经临时置 0），把 208 个未定义符号逐个解析、改写成 `SHN_ABS`，然后 `init_module(flags=0)`。用 `flags=0` 不用 `MODULE_INIT_IGNORE_*`，是因为这个内核上 IGNORE 标志会走 `try_to_force_load()`，可能静默失败；而模块的 `__versions` 是空的，走 flags-only vermagic 比较就够了。

```
[*] undefined symbols to resolve: 208
[*] resolved 208/208 from /proc/kallsyms
[*] patched 208 symbols to SHN_ABS; 0 unresolved
[+] module loaded OK!
kernelsu 212992 0 - Live 0x... (OE)
```

## 跑出来的样子

![](manager-main.jpg)

*管理器主页。绿色卡片 `工作中 [越狱模式]`、`版本: 32601-2`、`LKM`。下面 `SELinux 状态: 宽容模式` 是预期结果。*

![](superuser.jpg)

*「超级用户」页能正常列出授权应用。这页要读 ksud 和内核模块之间的数据，能渲染出来就说明通信是通的。*

![](manager-settings2.jpg)

*设置页。`传统 SU 命令支持` 默认启用，`adb shell su -c ...` 能直接拿到 `u:r:ksu:s0` 就是靠它。*

![](manager-settings.jpg)

*模块页是空的。这次只验证 late-load 核心栈，没带任何第三方模块。*

```bash
$ adb shell "grep -i kernelsu /proc/modules"
kernelsu 212992 0 - Live 0x0000000000000000 (OE)

$ adb shell "su -c id"
uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0

$ adb shell "su -c '/data/adb/ksud --version'"
ksud 3.3.0 (uapi: 2)
```

连着调了七八次 `su`，都是 `uid=0`。

## 踩坑记录

复现的人大概更需要这部分。

### USB ADB 连不上

设备管理器里 `ADB Interface` 状态是「OK」，绑的微软 WinUSB：

```
ADB Interface | USB\VID_339B&PID_107D&MI_02 | WINUSB / WinUsb Device
```

新版 platform-tools 的 `libadbusb` 后端就是枚举不到它。重启 adb server、杀进程、换 backend 都试过，`adb devices` 一直是空的。

改走无线调试：`adb pair <ip>:<配对端口> <6位码>`，再 `adb connect <ip>:<连接端口>`。两个端口每次打开无线调试都会变，mDNS 会同时报出两条 `_adb-tls-connect._tcp`，只有一个连得上。

### 5037 被别的 adb 占了

`adb server-status` 里的 `executable_absolute_path` 指向 Escrcpy 目录。它自带的 adb 是 37.0.0，比官方版旧，但先抢到了端口。退掉 Escrcpy，`taskkill /F /IM adb.exe`，再启官方 adb。

Huawei HiSuite 的服务也在后台跑，会抢设备，不用的话一起停掉。

### 管理器要降级

平板原来装的是 KernelSU v3.3.1（32680）。模块明明加载成功，管理器却显示「未安装」。管理器是拿 `ksud` 的 uapi 版本判断状态的，新版要的版本对不上。

换成 v3.3.0（32601），降级得先卸：

```bash
adb uninstall me.weishu.kernelsu
adb install -r -g KernelSU_v3.3.0_32601-release.apk
```

装完打开，顶上有条「发现新版本 32680，点击升级」，别点，升回去又变未安装。

### 没有构建环境

仓库自带 PowerShell 脚本，我这边没有 `pwsh`，也没有 `make`。最后装了 Android NDK r28c，直接调 `clang.exe` 手动编的。

### Git Bash 会改路径

Windows 下 Git Bash 把 `/data/local/tmp/...` 转成 `C:/Program Files/Git/data/local/tmp/...`，`adb push` 直接失败。带设备路径的命令都要加 `MSYS_NO_PATHCONV=1`。

## 风险

### 失败就得重启

exploit 进 permissive 阶段之后不会还原 `boot_id` 指针。模块加载失败又没重启的话，`/proc/sys/kernel/random/boot_id` 指向的是已经释放的内核内存，随时崩。日志里写得很直接：

```
[-] sysctl: *** boot_id REMAINS HIJACKED — ctl.data dangles to freed kernel
    memory if the KSU module load aborts; a reboot is MANDATORY
```

### SELinux 会停在 permissive

这是官方验证过的路径（`@ENFORCE@=0`），`Enforce=1` 没做过独立回归。permissive 下 SELinux 不再拦任何越权访问，这个状态本身比 root 更危险。装完东西就重启回干净状态，别拿它当日常机用。

### 失败长什么样

多数情况是硬复位。内核 panic，或者 HISEC 发现 CFI 不匹配，直接重启。不是砖，等它起来就行。

另一种是停在 `sysctl stage failed`，系统假死：画面正常，开不了新应用，ANR 弹窗刷屏，只能长按电源键。

日志里那个 `mcast fire: ret=-1 errno=99`（EADDRNOTAVAIL）看着吓人，实测不影响结果。

## 永久 root 走不通

这个问题所有人都会问，所以单独说一下。

用 root 读过引导链状态：

```
ro.boot.verifiedbootstate  = green      # AVB 验证通过
ro.boot.vbmeta.device_state = locked    # 锁定
ro.boot.flash.locked       = 1          # flash 锁定
ro.boot.veritymode         = enforcing  # dm-verity 强制
ro.oem_unlock_supported    = 1          # 硬件支持 OEM 解锁
sys.oem_unlock_allowed     = 0          # 系统不允许
```

引导链完整，`xbl` / `abl` / `tz` / `hyp` / `vbmeta_a` / `vbmeta_b` 都在，A/B 双槽。`abl_a` 是个完整 ELF，没压缩也没加密，但字符串段读不出来，`strings` 一个跟 unlock 相关的都抓不到。

`devinfo` 前 16 字节：

```
41 4e 44 52 4f 49 44 2d 42 4f 4f 54 21 01 01 00
 A  N  D  R  O  I  D  -  B  O  O  T  ! 01 01 00
```

`ANDROID-BOOT!` 魔数加版本字段，后面的解锁标志位是 0。

所以「解 BL 刷 Magisk」这条路在这台机器上不存在。三层原因：

荣耀 CN 版早就停发解锁码了，平板 9 更没例外。有些机型能执行 `fastboot flashing unlock`，但那只会清数据，锁还在。

强解（LK/XBL 补丁）只有特定机型有公开案例。比如荣耀 Magic8 Pro Air（LDY-AN00，联发科 MT6993）有人做过 LK 补丁，A/B 双槽验证过，fastboot 报 `FB LockState: UNLOCKED`，但作者自己也写了，这改的只是上报值，OEM/TEE 那边的 `USER LockState` 还是 LOCKED，写错一个字节就砖。而且那是联发科平台，跟 SM6450 的引导链完全两套东西。

EDL（9008）也进不去。高通 EDL 需要机型对应的 firehose programmer，一个签名过的 `.mbn`，荣耀从来不放。SM6450 的 programmer 公开渠道找不到，付费的基本是骗局。没有 programmer 进不了 EDL，也就没法从底层重刷引导链。

| 方案 | 可行性 | 代价 |
| --- | --- | --- |
| 官方解锁码 | 不提供 | — |
| 强解 LK / XBL 补丁 | 无该平台公开方案 | 砖机风险极高 |
| EDL 9008 重刷 | 无 firehose programmer | 拿不到 |
| 内核提权（本文） | 已实测 | 每次重启重来 |

## 能自动化的部分

真正的持久化要写分区，做不到。但可以做到每次开机自动重来一遍，人工成本压到接近零。

无线调试的配对密钥是存在 `/data/misc/adb/adb_keys` 里的，我确认过重启后那 3 条记录还在。只要无线调试开关不关（`adb_wifi_enabled=1` 已经写进 settings），重启后直接 `adb connect` 就能连，不用重新配对。

exploit 是静态链接的 aarch64 二进制，加载器是 shell 脚本，adb 一通，一条命令就能把整条链重新走一遍，60 到 90 秒。

代价是每次都在赌 UAF。它是竞态，不是百分百成功，失败就是一次硬重启，然后重来。

我写了个脚本，插电、连 adb、跑一条命令，剩下等结果。在不碰分区的前提下，这差不多是极限了。

它算自动化，不算持久化。真正开机即 root 的方案在这个硬件上不存在，除非哪天有人逆出 SM6450 的 XBL 签名校验，或者搞到 firehose programmer。

## 验证范围

跑通的：

- 内核 `5.10.252-android12-9-ga431fb50f9a2`，MagicOS `8.0.0.191C00E185R3P4`
- 配置项是从 `/proc/config.gz` 实读的
- KASLR 泄漏、sysctl 劫持、cred 替换全部落地
- `kernelsu.ko` 加载成功，208/208 符号解析
- `su -c id` 稳定返回 `uid=0`
- 管理器正常显示越狱模式

没验证的：

- `Enforce=1`，也就是结束后恢复 SELinux enforcing
- 任何第三方 KernelSU 模块
- 别的固件版本、别的型号（HEY2-W19 柔光版、HEY2-AN00 蜂窝版都没测）
- 跨开机的长期稳定性

判断标准只看 `uname -r` 的完整哈希。移植版文档写的目标固件是 `R2P4`，我这台是 `R3P4`，内核哈希一致所以能跑。反过来说，`uname -r` 一变，结构体偏移就可能整体错位。偏移错位不报错，是静默崩溃。

## 最后

这次折腾下来，感觉最明显的是通用利用真的死了。

CFI 加 HISEC 这套组合，意味着任何不按本机内核实测偏移构造的间接调用都会被判定成攻击然后复位。一个工具通吃所有机型的时代结束了，现在每个型号、每个固件版本都得单独适配。攻击成本被抬得很高。

另外就是临时 root 其实没被当回事。它确实不持久，但它能让你读引导链状态、确认这台机器到底能不能解锁、验证某个方案是不是骗局。这些信息本身就值钱。在没有永久方案的时候，能用一次和完全不能用，差得不是一点半点。

本文所有操作都在自有设备上完成。这些方法会导致设备异常重启或数据丢失，别在非授权设备上试。

## 参考

- CVE-2026-43499，MITRE CVE Program
- Nebula Security，GhostLock / IonStack 技术报告（2026-07-07）
- `vexpaer/honor-pad9-ghostlock`（HEY2-W09 设备移植）
- `yakidango-official/GhostLock-H80GT` v0.3.1（模块与用户态来源）
- KernelSU 官方 v3.3.0（versionCode 32601）
- Android NDK r28c，clang 19.0.1
