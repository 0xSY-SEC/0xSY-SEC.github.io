---
title: "荣耀平板 9 免解 BL 临时 Root：CVE-2026-43499 的一次设备级适配"
date: 2026-12-09
draft: false
description: "在 bootloader 锁死、厂商不提供解锁码的荣耀平板 9 上，用 GhostLock 拿到一次开机内的 root，并把一整条链上的坑踩完。"
summary: "荣耀平板 9（HEY2-W09，骁龙 6 Gen 1）bootloader 不可解锁，官方也不给解锁码。本文记录用 CVE-2026-43499（GhostLock）在这台机器上完成临时 root 的全过程：内核配置怎么对上、设备专属偏移为什么绕不开、CFI 和模块签名怎么处理，以及实测中遇到的每一个环境问题。"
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

## 先说结论

这台荣耀平板 9（HEY2-W09 / HNHEY2-Q，骁龙 6 Gen 1 / SM6450）拿到 root 了，条件是：

- **不解 BL**，bootloader 全程锁定；
- **不刷机**，boot / super / vbmeta 一个字节都没写；
- **重启即失效**，root 只活在这一次开机里。

管理器显示 `工作中 [越狱模式]`、`LKM`、`版本 32601-2`，`su -c id` 返回 `uid=0(root)`，SELinux 域是 `u:r:ksu:s0`。

![](about.jpg)

*实测设备：荣耀平板 9，型号 HEY2-W09，版本号 8.0.0.191(C00E185R3P4)，Android 14。处理器一栏荣耀官方写的是「第一代骁龙 6 移动平台」，也就是 SM6450。*

先说清楚这不是什么：它不是「一键 root」，不是通用方案，换一台机器、换一个固件版本就直接失效。它的价值在于证明一件事——**即使 BL 锁死，内核层的本地提权仍然可以绕过这道门**，只要厂商没把那个内核补丁打上。

## 先把编号纠正过来

我第一次听到这个漏洞时记成了「43399」。查了一圈才发现：

| 编号 | 实际内容 | 能不能用 |
| --- | --- | --- |
| CVE-2026-**43399** | Linux `drm/amdgpu` 引用泄漏 | 不能 |
| CVE-2024-43399 | MobSF 的 Zip Slip 路径穿越 | 不能 |
| CVE-2025-43399 | Apple iOS/macOS 信息泄露 | 不能 |
| CVE-2026-**43499** | Linux rtmutex UAF（GhostLock） | **这个才是** |

编号差一位，方向就完全错了。

## 漏洞本身：一个活了 15 年的锁 bug

CVE-2026-43499，代号 **GhostLock**，是 Linux 内核实时互斥锁（rtmutex）子系统里的 use-after-free，根因在 `kernel/locking/rtmutex.c` 的 `remove_waiter()`。

这个函数有个隐含假设：**被清理的等待者一定属于当前正在执行的任务**，所以出队时用的是 `current`。

但在 `futex_requeue()` 调 `rt_mutex_start_proxy_lock()` 做代理锁回滚时，`waiter->task` 根本不是 `current`。于是：

1. rbtree 出队时没持有 `waiter->task->pi_lock`；
2. 目标任务的 `pi_blocked_on` 没被清空；
3. waiter 结构已经释放，任务还留着指向它的指针；
4. 堆喷复用这块内存，伪造 waater 结构；
5. PI 链调整时的 rbtree 重平衡，就往受控地址写受控值了。

这条 bug 从 2011 年的 Linux 2.6.39 一直活到 2026 年。修复方式是 `remove_waiter()` 改用 `waiter::task` 替代 `current`，各分支的修复线是 5.10.261 / 5.15.212 / 6.1.175 / 6.6.140 / 6.12.86 / 6.18.27。

内核自带的 lockdep 查不出来——它只检查锁的持有状态，不检查清理的对象对不对。

对 Android 来说最要命的一点是：**它只要求内核打开 `CONFIG_FUTEX_PI=y`**。而 futex 优先级继承是 `pthread_mutex` PI 属性的底层依赖，绝大多数厂商内核默认都开着。

## 为什么这台平板能被挑中

从设备的 `/proc/config.gz` 直接读，四个关键项全部对上：

```
CONFIG_FUTEX_PI=y            ← 漏洞唯一硬性前提，满足
CONFIG_KALLSYMS_ALL=y        ← 能给模块解析 52 万行符号
CONFIG_CFI_CLANG=y           ← 有 CFI，是障碍但能绕
CONFIG_MODULE_SIG_FORCE=y    ← 强制模块签名，得先临时关掉
```

`CONFIG_MODULE_SIG_FORCE=y` 意味着内核拒绝加载未签名模块。所以整条链必须先在内存里把 `sig_enforce` 翻成 0，晚加载完 `kernelsu.ko` 再翻回 1。

`CONFIG_CFI_CLANG=y` 才是真正麻烦的地方：编译器生成的间接调用带 CFI 类型哈希，荣耀的 HISEC 把不匹配当成攻击，直接**硬复位设备**。所以移植版把 83 个内核函数全部走裸汇编跳板，一个 C 函数指针都不敢用。

**这就解释了为什么网上那些「一键 root 工具」在这台机器上跑不通**——它们带的是别人机型的内核 profile，偏移对不上，CFI 哈希对不上，一跑就复位。

## 攻击链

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

几个值得单独说的细节。

**KASLR 怎么泄的。** `nf_log_register()` 会把 `nfulnl_logger` 的地址写进静态的 `loggers[][]` 数组。静态镜像里这槽是 0，跑起来是实际链接地址，一比就能精确算出 slide。本次实测 `slide=0x1f4a400000`。

**任意读写怎么来的。** `sysctl_bootid` 是 16 字节缓冲区，它的 `ctl_table` 项在 `random_table + 0x100`。把 `ctl.data` 改成任意内核地址，读 `/proc/sys/kernel/random/boot_id` 就能读出 16 字节内核内存。

写的时候目标选 `buffer + 3` 而不是 `buffer + 0`——这样 rb_erase 的次级 8 字节存储还落在缓冲区和它紧邻的尾部，不会破坏相邻数据。这种细节决定了利用稳不稳。

**模块怎么过签名校验的。** `load_ko` 读 `/proc/kallsyms`（此时 `kptr_restrict` 已临时置 0），把 208 个未定义符号逐个解析、改写为 `SHN_ABS`，再 `init_module(flags=0)`。用 `flags=0` 而不是 `MODULE_INIT_IGNORE_*`，是因为这个内核上 IGNORE 标志会走 `try_to_force_load()` 可能静默失败，而该模块的 `__versions` 为空，走 flags-only vermagic 比较就过了。

实测日志：

```
[*] undefined symbols to resolve: 208
[*] resolved 208/208 from /proc/kallsyms
[*] patched 208 symbols to SHN_ABS; 0 unresolved
[+] module loaded OK!
kernelsu 212992 0 - Live 0x... (OE)
```

## 实测结果

![](manager-main.jpg)

*KernelSU 管理器主页。绿色状态卡 `工作中 [越狱模式]`、`版本: 32601-2`、`LKM` 三项同时成立，说明内核模块确实驻留在内存里。下方 `SELinux 状态: 宽容模式` 是预期结果。*

![](superuser.jpg)

*「超级用户」页能正常加载授权应用列表。这个页面依赖 ksud 和内核模块之间的完整通信，能渲染出来本身就是模块功能完整的旁证。*

![](manager-settings2.jpg)

*设置页。`传统 SU 命令支持` 为默认启用，这是 `adb shell su -c ...` 能直接拿到 `u:r:ksu:s0` 的原因。*

![](manager-settings.jpg)

*模块页是空的——正常。这次只验证了 late-load 核心栈，没有随包提供任何第三方模块。*

命令行验证：

```bash
$ adb shell "grep -i kernelsu /proc/modules"
kernelsu 212992 0 - Live 0x0000000000000000 (OE)

$ adb shell "su -c id"
uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0

$ adb shell "su -c '/data/adb/ksud --version'"
ksud 3.3.0 (uapi: 2)
```

连调多次 `su` 都稳定返回 `uid=0`。

## 踩过的坑

这部分可能比漏洞本身对复现的人更有用。

### USB ADB 根本连不上

设备管理器里 `ADB Interface` 状态是「OK」，绑的是微软 WinUSB 驱动：

```
ADB Interface | USB\VID_339B&PID_107D&MI_02 | WINUSB / WinUsb Device
```

但新版 platform-tools 的 `libadbusb` 后端就是枚举不到它。重启 adb server、杀进程、换 backend，全试过，`adb devices` 永远是空的。

最后走**无线调试**：`adb pair <ip>:<配对端口> <6位码>`，再 `adb connect <ip>:<连接端口>`。

两个端口每次打开无线调试都会变；mDNS 会同时报出两个 `_adb-tls-connect._tcp`，只有一个能连上。

### adb server 被别的软件抢了

`adb server-status` 显示的 `executable_absolute_path` 指向 Escrcpy 目录——它自带的 adb（37.0.0）占着 5037 端口，比官方版还旧。退掉 Escrcpy，`taskkill /F /IM adb.exe`，再启官方 adb 才行。

Huawei HiSuite 的服务也在跑，会抢设备，不用的先停掉。

### 管理器版本必须降级

平板里原来装的是 KernelSU v3.3.1（32680）。模块明明加载了，管理器却显示「未安装」——因为管理器按 `ksud` 的 uapi 版本判断状态，新版要的 uapi 对不上。

必须换成 v3.3.0（32601）。降级要先卸载：

```bash
adb uninstall me.weishu.kernelsu
adb install -r -g KernelSU_v3.3.0_32601-release.apk
```

装上之后再打开管理器，顶部会挂一条「发现新版本 32680，点击升级」——**别点**，升上去又变回未安装。

### 构建环境

仓库自带 PowerShell 脚本，但这台机器没有 `pwsh`，也没有 `make`。最后是装了 Android NDK r28c，直接调 `clang.exe` 手工编。

### Git Bash 的路径转换

Windows 下 Git Bash 会把 `/data/local/tmp/...` 转成 `C:/Program Files/Git/data/local/tmp/...`，`adb push` 直接失败。所有带设备路径的命令都得加 `MSYS_NO_PATHCONV=1`。

## 风险：几个必须说清楚的点

### 失败就必须重启

exploit 进 permissive 阶段之后**不会还原** `boot_id` 指针。如果模块加载失败又没重启，`/proc/sys/kernel/random/boot_id` 就指向已释放的内核内存，系统随时会崩。日志里写得很直白：

```
[-] sysctl: *** boot_id REMAINS HIJACKED — ctl.data dangles to freed kernel
    memory if the KSU module load aborts; a reboot is MANDATORY
```

### SELinux 会留在 permissive

这条是官方验证过的路径（`@ENFORCE@=0`），`Enforce=1` 没做过独立回归测试。permissive 意味着 SELinux 不再拦任何越权访问——**这个影响比 root 本身更大**。装完东西就重启回干净状态，别拿 permissive 的机器当日常机。

### 失败长什么样

最常见的是硬复位——内核 panic，或者 HISEC 检测到 CFI 不匹配，直接重启。不是砖，重启回来就好。

另一种是停在 `sysctl stage failed`，系统假死：画面正常，但开不了新应用，ANR 弹窗刷屏，只能长按电源键。

日志里还有个 `mcast fire: ret=-1 errno=99`（EADDRNOTAVAIL），实测不影响成功。

## 关于「永久 root」

这块得单独讲，因为它是所有人第一个会问的问题。

**先看硬件条件**，我在这台机器上用 root 读了引导链状态：

```
ro.boot.verifiedbootstate  = green      # AVB 验证通过
ro.boot.vbmeta.device_state = locked    # 设备锁状态：锁定
ro.boot.flash.locked       = 1          # flash 锁定
ro.boot.veritymode         = enforcing  # dm-verity 强制
ro.oem_unlock_supported    = 1          # 硬件支持 OEM 解锁
sys.oem_unlock_allowed     = 0          # 但系统不允许
```

引导链是完整的：`xbl` / `abl` / `tz` / `hyp` / `vbmeta_a` / `vbmeta_b` 全都在，A/B 双槽。`abl_a` 分区是一个完整的 ELF，不是压缩包也不是加密块——但它的字符串是加密的，`strings` 一个 unlock 相关的都读不出来。

`devinfo` 分区前 16 字节：

```
41 4e 44 52 4f 49 44 2d 42 4f 4f 54 21 01 01 00
 A  N  D  R  O  I  D  -  B  O  O  T  !  01 01 00
```

这是 `ANDROID-BOOT!` 魔数加版本字段，后面的解锁标志位是 0。

**结论是：这台机器走不了「解 BL 刷 Magisk」那条路。**

原因有三层：

1. **荣耀 CN 版官方不提供解锁码。** 荣耀 2018 年就停了 BL 解锁码申请，平板 9 更没有例外。某些机型能执行 `fastboot flashing unlock`，但那只会清数据，不会真解锁。
2. **强解（LK/XBL 补丁）只在特定机型上有公开案例。** 比如荣耀 Magic8 Pro Air（LDY-AN00，联发科 MT6993）有人做过 LK 补丁，A/B 双槽验证、fastboot 报 `FB LockState: UNLOCKED`，但作者自己也写清楚了：**这只改了上报值，OEM/TEE 的 `USER LockState` 依然是 LOCKED**，写错一个字节就直接砖。而且那是联发科平台，和这台高通 SM6450 的引导链完全不是一回事。
3. **EDL（9008）这条路也堵着。** 高通 EDL 需要机型对应的 firehose programmer（签名过的 `.mbn`），荣耀从来不放。SM6450 的 programmer 公开渠道找不到，付费渠道也基本是骗局。没有 programmer 就进不去 EDL，进不去就没法从底层重刷引导链。

所以现在的现实是：

| 方案 | 可行性 | 代价 |
| --- | --- | --- |
| 官方解锁码 | ❌ 不提供 | — |
| 强解 LK / XBL 补丁 | ❌ 无该平台公开方案 | 砖机风险极高 |
| EDL 9008 重刷 | ❌ 无 firehose programmer | 拿不到 |
| **内核提权（本文方案）** | ✅ 已实测 | 每次重启重来 |

## 那能不能「变相持久化」

严格意义上的持久化需要写分区，做不到。但可以做到**「每次开机自动重新 root」**，把人工成本降到接近零：

- **无线调试的配对密钥是持久的。** 我确认过 `/data/misc/adb/adb_keys` 里有 3 条记录，重启后还在。所以只要无线调试开关不关（`adb_wifi_enabled=1` 已经写进 settings），重启后电脑直接 `adb connect` 就能连上，不用重新配对。
- **整条链可以在设备端自动跑。** exploit 二进制是静态链接的 aarch64，加载器是 shell 脚本，只要 adb 一连上，一条命令就能重新走完整条链，大约 60–90 秒。
- 代价是每次都要赌一次 UAF——它是竞态，不是 100% 成功。失败就是一次硬重启，重来。

我写了个脚本，插上电、连上 adb、跑一条命令，剩下就是等。这已经是我能给出的、在不碰分区前提下的最优解。

**注意**：这条路只能算「自动化」，不是「持久化」。真正意义上的持久 root（开机即 root、不依赖 PC）在这个硬件上不存在可行路径，除非哪天有人逆出 SM6450 的 XBL 签名校验或者搞到 firehose programmer。

## 边界在哪

已经验证过的：

- 内核 `5.10.252-android12-9-ga431fb50f9a2`，MagicOS `8.0.0.191C00E185R3P4`
- 配置项从 `/proc/config.gz` 实读，不是猜的
- exploit 自编译跑通，KASLR 泄漏、sysctl 劫持、cred 替换全部落地
- `kernelsu.ko` 加载成功，208/208 符号解析
- `su -c id` 稳定返回 `uid=0`
- 管理器正常显示越狱模式

没有验证的：

- `Enforce=1`（结束后恢复 SELinux enforcing）
- 任何第三方 KernelSU 模块
- 其他固件版本、其他型号（HEY2-W19 柔光版、HEY2-AN00 蜂窝版都没测）
- 跨开机的长期稳定性

再强调一次判定标准：**只看 `uname -r` 的完整哈希**。移植版文档写的目标固件是 `R2P4`，我这台是 `R3P4`，但内核哈希完全一致，所以照跑成功。反过来，只要 `uname -r` 变了，结构体偏移就可能整体错位——而偏移错位不会报错，是静默崩溃。

## 写在最后

这次适配让我印象最深的不是漏洞本身，而是**厂商加固把「通用利用」彻底杀死了**。

CFI + HISEC 的组合意味着：任何不按本机内核实测偏移构造的间接调用都会触发硬复位。这直接把「一个工具通吃所有机型」的时代终结了，每个型号、每个固件版本都得单独做适配。对攻击者来说成本极高，对防守方来说这是目前最有效的一类缓解措施。

另一个感受是：**临时 root 的价值被低估了**。它不能持久，但它能让你读引导链状态、确认硬件到底能不能解锁、验证某个方案是不是骗局——这些信息本身就值钱。在没有永久方案的前提下，「能用一次」和「完全不能用」之间差着一整个量级。

最后，本文所有操作均在自有设备上完成。文中的方法会导致设备异常重启或数据丢失，请勿在非授权设备上尝试。

## 参考

- CVE-2026-43499，MITRE CVE Program
- Nebula Security，GhostLock / IonStack 技术报告（2026-07-07）
- `vexpaer/honor-pad9-ghostlock`（HEY2-W09 设备移植）
- `yakidango-official/GhostLock-H80GT` v0.3.1（模块与用户态来源）
- KernelSU 官方 v3.3.0（versionCode 32601）
- Android NDK r28c，clang 19.0.1
