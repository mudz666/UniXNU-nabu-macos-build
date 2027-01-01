由4N写的README，目前正在修bug中，等什么时候可以日用了再来写一下README（

# UniXNU-nabu-macos

**Xiaomi Pad 5（`nabu`，Qualcomm SM8150 / Snapdragon 860，ARMv8.2）** 原生 **macOS 27.3（`26C5035r`，XNU `12377.121.6`，`arm64e`，4KB 页）** 移植仓库，基于 [**UniXNU**](https://github.com/UniXNU/UniXNU) 构建。

> **状态概览**：Phase 1（4KB 页 + 纯软件 PAC 引导内核）已通过 CI 并在**真机上成功启动至 XNU 内核**，原厂预链接 `com.apple.kec.corecrypto` 在软件 PAC 模拟下通过全部 **18/18 FIPS 自检（121 ms）**。当前已合入嵌套 `AUTDA_DIVERSIFIED` 异常修复与 ARMv8.3+/8.4+/8.5+/SHA3 指令模拟（`1314535`），待开展 Boot Test #2；存储、显示、触摸、GPU 等外设将于 Phase 2 起逐步迁入。

---

## 核心技术突破：ARMv8.2 纯软件 PAC 捕获与模拟

Apple 原厂 macOS 27.3（`26C5035r`）内核与预链接 kext 均为 **`arm64e`** 架构，广泛使用 **ARMv8.3 `FEAT_PAuth`（指针认证，PAC）** 以及多项 ARMv8.3+ / 8.4+ / 8.5+ / SHA3 指令。而 SM8150（Kryo 485）属于 **ARMv8.2**，硬件上不具备 `FEAT_PAuth`。

本仓库在 [`patches/xnu-macos27/nabu-arm82-sw-pac.patch`](patches/xnu-macos27/nabu-arm82-sw-pac.patch) 中实现了一套纯 ARMv8.2 的 **Software PAC Trap-and-Emulate** 机制（`HAS_SOFT_PAC=1`、`HAS_NATIVE_PAC=0`）：

- **EL1 快速路径 + 异常捕获模拟**：在不修改 Apple 二进制、不破坏代码签名的前提下，原样运行原厂 `arm64e` 预链接 kext。
- **PAC 全系列指令语义覆盖**：涵盖 `PAC*`、`AUT*`、`XPAC*`、`PACGA` 等核心操作，并针对异常向量表与 `SP0` 回退路径完成现场保护与恢复（含 `ml_addrperm_pacga` 去别名与 `AUTDA_DIVERSIFIED` 嵌套异常修复）。
- **延伸指令与系统寄存器模拟**：同步模拟 **ARMv8.3+ / 8.4+ / 8.5+ / SHA3** 特性中的 `EOR3`、`BCAX`、`DIT`、`SB` 及相关系统寄存器访问，避免未实现指令触发未定义异常中断启动。

---

## 真机 Bring-Up 进度（基于实测证据）

### Phase 1：可启动 4KB SW-PAC 内核与 Payload — 已真机验证

- **CI 构建全绿**（`nabu_macos_4k_defconfig`，`steps=kernel payload`）：
  - 对接 Apple `26C5035r` kernelcache：**0 prelink 冲突**、**0 未解析 closure 引用**、**0 桩函数（stubbed functions）**。
- **Xiaomi Pad 5 (`nabu`) 首次真机启动验证**：
  - 启动链路：`Mu-Silicium UEFI` → `UniXNU.efi` → `DarwinBoot.efi` → `Darwin Kernel Version 25.9.0`。
  - 通过 `vc-text=1` 与 GOP 帧缓冲（`0x9c000000`，1600×2560 32bpp）在屏幕直接输出内核日志。
  - 4KB 虚拟内存与 **5 GiB** 连续托管内存（`memory@c0000000`）初始化完成，**8 核全部上线**。
  - **原厂预链接 Apple `com.apple.kec.corecrypto` 在纯软件 PAC 下通过全部 18/18 FIPS 自检（`all tests PASSED (121 ms)`）**。
- **Boot Test #2 就绪**：
  - 提交 `1314535` 已修复 Phase 1 首启暴露的异常向量内嵌套 `AUTDA_DIVERSIFIED` 捕获问题，并补齐 `DIT` / `SB` / `EOR3` / `BCAX` 及相关系统寄存器模拟。

### Phase 2+：计划中（macOS 27.3 尚未启用）

- **存储**：SM8150 UFS 驱动（`ShengUfs` / 适配）
- **调试与输入**：USB CDC-ACM 虚拟串口（`NabuUsbCaptureCdc`）、NT36523 触摸屏
- **显示**：GOP 帧缓冲显示（`build-gop-legacy-display-27.py`）
- **根文件系统**：APFS `owner-root` / `userdata`
- **图形加速**：Adreno 640 Metal（`AdrenoMetal`）
- **外设与电源**：Wi-Fi、蓝牙、音频、电源管理

---

## 关键文件与目录结构

| 路径 | 说明 |
| --- | --- |
| [`board.toml`](board.toml) | 设备配置（含 `macos-27.3-26C5035r` 的 OS override、T6050 / `Mac17,11` 标识与启动参数） |
| [`configs/nabu_macos_4k_defconfig`](configs/nabu_macos_4k_defconfig) | Phase 1 macOS 27.3（4KB 页 + `CONFIG_XNU_ARM82_SW_PAC=y`）内核 defconfig |
| [`dts/nabu-macos.dts`](dts/nabu-macos.dts) | Phase 1 macOS 27.3 板级设备树（5 GiB 内存窗口、GOP `0x9c000000` 与 GPU ZAP 保留区） |
| [`patches/xnu-macos27/`](patches/xnu-macos27/) | macOS 27.3 XNU 补丁序列：`nabu-arm82-sw-pac.patch`、`nabu-macos27-hook-stubs.patch`、`nabu-kernel-stack-shift.patch` 及 pre-OS 兼容补丁 `sheng-platform-power.patch` |
| `configs/nabu_*`、`dts/nabu.dts`、`patches/xnu/` | 上游继承的 iPadOS 17.7（`21H16`）配置、设备树与内核补丁（作为历史参考保留） |
| `ufs/`、`usb/`、`gpu/`、`platform/`、`userprobe/`、`vendor/` | 原 iPadOS 17.7（`21H16`）板级硬件代码，保留供 Phase 2 向 macOS 27.3 迁移参考 |
| `porting.toml` / `components.toml` / `feeds.toml` | 组件清单与原 iPadOS 17.7 移植记录 |
| `scripts/` / `source-ci/` | 构建脚本与 CI 装配脚本 |

---

## 构建方式与合规声明

### 构建

需要 macOS 环境、**Xcode 26.6** 工具链及用户自备的 Apple macOS 27.3（`26C5035r`）IPSW 输入。通过 UniXNU 编排构建：

```bash
./unixnu defconfig nabu_macos_4k_defconfig --os macos-27
./unixnu build kernel
./unixnu build payload
```

### 合规声明

本仓库严格遵守 Apple 软件许可要求：**不存储、不包含、也不分发任何 Apple IPSW、kernelcache 或专有固件 blob**。所有 Apple 系统镜像与厂商固件均需由用户在本地自行合法获取并作为构建输入。

---

## 致谢与许可

### 致谢

- [**UniXNU/UniXNU**](https://github.com/UniXNU/UniXNU) — 上游跨平台 XNU 构建与启动框架
- [**zzweiqing/UniXNU-nabu**](https://github.com/zzweiqing/UniXNU-nabu) — Xiaomi Pad 5 (`nabu`) 硬件基础与 iPadOS 17.7（`21H16`）移植参考
- [**UniXNU/UniXNU-sheng**](https://github.com/UniXNU/UniXNU-sheng) — macOS 27.3（`26C5035r`）移植参考

### 许可

本项目基于 **BSD-2-Clause-Patent** 许可证开源，详见 [`LICENSE`](LICENSE)。
