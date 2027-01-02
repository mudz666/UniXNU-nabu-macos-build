# UniXNU-nabu-macos

**Xiaomi Pad 5（`nabu`，8GB/256GB，Qualcomm SM8150 / Snapdragon 860，Adreno 640，ARMv8.2）** 原生 **macOS 27.3（`26C5035r`，XNU `12377.121.6`，`arm64e`，4KB 页）** 移植仓库，基于 [**UniXNU**](https://github.com/UniXNU/UniXNU) 构建。

> **当前状态（Run [`53267277205`](https://github.com/mudz666/UniXNU-nabu-macos-build/actions/runs/53267277205)，Commit `45948ac2404393b40871571b821c4d4e2d8e7aa8` 真机实测）**：
> 已从早期内核启动推进至**可稳定进入 macOS 27.3 图形桌面并持久化保存用户数据**的阶段。`corecrypto` 18/18 FIPS、SM8150 UFS 持久化 APFS `Data` 卷、**SM8150 DPU 5.0 零拷贝直扫（0 SMMU fault / 0 回退）**、Adreno 640 `m2vk`（Turnip）桌面合成、NT36523 触摸、电源/音量实体键、KTZ8866 背光亮度调节、PM8150 电池遥测、**USB CDC 实时串口**、**USB Host + PM8150B DRP 自动 VBUS 枚举 HID 外设**以及 **`NABULOG2` 持久化日志回读**均已通过真机验证；同时下方如实列出了帧率瓶颈、USB DRP 角色抖动与未接入外设等已知限制。

---

## 真机验证成果（Run `53267277205` / Commit `45948ac`）

| 模块 | 状态 | 真机实测结果 |
| --- | --- | --- |
| CPU / 内存 / SW-PAC | 已真机验证 | 8 核 Kryo 485 SMP（`cpus=8`），4KB 页，7 GiB 可用内存窗口（8 GB DRAM）；纯软件 PAC 模拟运行原厂 `arm64e` 预链接 kext，`corecrypto` 18/18 FIPS 自检通过（121 ms） |
| 存储（SM8150 UFS） | 已真机验证 | 独立 GPT 分区 `nabu_system`（`sda36`，111 GiB）承载只读系统卷与 85 GiB 持久化 APFS `Data` 卷（实测 `xid 2362` 接续自动登录与用户数据保留），完整隔离 Android `userdata`（`sda31`）与 `nabu_esp`（`sda35`） |
| 显示（DPU 5.0 零拷贝） | 已真机验证 | `dpu-scanout=2`，`apps_smmu` CB2 接管就绪（`smmu_state=0x80000002`）；首帧 `first DPU map → submit → flip → poll → latch ok` 一次性通过，**0 SMMU fault / 0 失败 / 0 CPU 拷贝回退**（`transfers=0, fallback=0`） |
| GPU（Adreno 640 `m2vk`） | 已真机验证 | `WindowServer`、`Finder`、`MenuBarAgent`、`NotificationCenter` 全链路 Mesa Turnip / `metal2vulkan` 合成；60 Hz 下 `8,604/8,604`、120 Hz 下 `5,625/5,625` GPU 命令缓冲零积压退休 |
| 触摸与实体按键 | 已真机验证 | NT36523 触控（通过 `scripts/inject-nabu-touch-adt.py` 注入本机固件，`nabu-rotate=0` 竖屏 1:1 坐标）与 `NabuButtons` 电源/音量键均经 `AppleUserHIDEventDriver` 正常工作 |
| 背光与电池 | 已真机验证 | KTZ8866 背光（`init_level=1331`）系统亮度滑块实测可调；PM8150 电池遥测（电量百分比/电压/电流/充放电状态）正常显示，正常执行 `systemHalt()` 关机 |
| USB CDC 实时串口 | 已真机验证 | `nabu-usb-cdc-log=1` 稳定枚举主机 `COM3`（`VID_1D6B&PID_0104`），连续回传 480+ KB 实时内核日志 |
| USB Host + 自动 VBUS | 已真机验证（存在抖动） | `nabu-usb=1 nabu-usb-vbus=2`：DWC3 xHCI + SMMU SID `0x140` + PM8150B DRP 自动供电（`vbus=1`）成功枚举 `AppleUserUSBHostHIDDevice` 并由 `AppleUserHIDEventDriver` 接管（存在角色抖动，见已知限制） |
| 持久化日志（UFS） | 已真机验证 | `nabu-ufs-log=1` 在 `nabu_system` 尾部保留区双槽提交 `NABULOG2`，TWRP 下经 `tools/nabu_ufs_log.py` 只读导出并校验 CRC 通过（`sequence=447`，216,033 B，`lost=351`） |

### 两次关键真机对照实测

- **`dpu5-cdc`（60 Hz + USB CDC 实时串口 + `-v`）**：
  - 连续稳定运行 13+ 分钟（`tick=160`），累计 **`swaps=2433`、`dpu_flips=2433`、`dpu_maps=9235`、`dpu_fail=0`、`dpu_late=0`、`transfers=0`、`fallback=0`**。
  - 5 秒心跳窗口峰值 **26.4 fps**（缓存命中、`1.1 maps/flip`），GPU **`8,604/8,604`** 全部正常退休，无黑屏、无死机。
- **`dpu5-host`（120 Hz + USB Host + 自动 VBUS，关闭 `-v` 与 CDC 轮询）**：
  - `NabuDpu5Backend: started 1600x2560 @ 120Hz` → `first latch ok fr=8704/8704 fsr=0x400`，累计 **`swaps=3600`**（`transfers=0, fallback=0`），GPU **`5,625/5,625`** 全部退休。
  - 正常关机并落盘持久化日志（`systemHalt()` → `vfs_unmountall` → `CPU halted`，无 panic、无 SMMU fault）。

---

## 核心技术实现

### 1. ARMv8.2 纯软件 PAC 捕获与模拟

Apple 原厂 macOS 27.3（`26C5035r`）内核与预链接 kext 均为 `arm64e`，而 SM8150（Kryo 485）属于 ARMv8.2，不具备硬件 `FEAT_PAuth`。[`patches/xnu-macos27/nabu-arm82-sw-pac.patch`](patches/xnu-macos27/nabu-arm82-sw-pac.patch) 在 `HAS_SOFT_PAC=1`、`HAS_NATIVE_PAC=0` 下实现纯软件 PAC Trap-and-Emulate，覆盖 `PAC*`、`AUT*`、`XPAC*`、`PACGA` 及 `EOR3` / `BCAX` / `DIT` / `SB` 与相关系统寄存器模拟，无需修改 Apple 二进制即可运行原厂预链接 kext。

### 2. SM8150 DPU 5.0 零拷贝直扫与 `apps_smmu` CB2 接管

[`package/NabuDpu5Backend.cpp`](package/NabuDpu5Backend.cpp) 基于 `NativeDpuBackendOps`（ABI v2）接管 SM8150 双路 `VIG0+VIG1 -> LM0+LM1 -> CTL0 -> INTF1+INTF2` 扫描管线，配合 [`scripts/build-nabu-macos27-storage.py`](scripts/build-nabu-macos27-storage.py) 中的 `apps_smmu` CB2（SIDs `0x800/0xc00`）统一寄存器镜像校验与失败保护（异常时清除 bit 31，禁止回落至 SM8550 CTL 偏移）。

### 3. 互斥 USB 双模式与 `NABULOG2` 持久化诊断

SM8150 单 DWC3 控制器在运行期互斥支持：
- **从机诊断模式**：`nabu-usb=0 nabu-usb-vbus=0 nabu-usb-cdc-log=1 nabu-usb-cdc-log-init=1 nabu-usb-cdc-log-smmu=1`（[`usb/NabuUsbCaptureCdc.cpp`](usb/NabuUsbCaptureCdc.cpp)）。
- **主机外设模式**：`nabu-usb=1 nabu-usb-vbus=2`（[`package/NabuUsbXhci.cpp`](package/NabuUsbXhci.cpp)，xHCI + SMMU SID `0x140` + PM8150B DRP 自动 VBUS）。
- **独立持久化日志**：`nabu-ufs-log=1`（[`ufs/NabuLogMac27.h`](ufs/NabuLogMac27.h)）在 `nabu_system` 尾部保留区写入双槽 CRC 校验快照，Host 模式下无 CDC 串口仍可通过 [`tools/nabu_ufs_log.py`](tools/nabu_ufs_log.py) 只读提取。

---

## 已知限制与待解决事项

- **桌面帧率瓶颈（重点待优化）**：
  - 60 Hz 实测 `dpu_maps=9235 / dpu_flips=2434`（平均约 **3.8 次** 16 MiB SMMU 重映射/帧）；缓存命中时可达 26.4 fps，频繁重映射时降至 3–9 fps。
  - 叠加 SW-PAC 模拟开销、动态航拍壁纸视频解码（`WallpaperAerials` / `VTDecoderXPCService`）、`iconservicesagent` 偶发 Turnip `ERROR_OUT_OF_DEVICE_MEMORY` 以及部分小组件超时重启，体感仍偏卡顿。
- **USB Host DRP 角色抖动**：
  - `nabu-usb-vbus=2` 在连接外接 HID 设备期间出现约 **9 次** `role=host (vbus=1)` ↔ `role=charger (snk=0x01/0x04, src=0x28, misc=0xc9, vbus=0)` 切换，并伴随偶发 `stage4 SPMI read reg=0x0b/0x40/0x06 err sts=0x9`，导致外接设备反复断连重枚举。
- **横屏显示未支持**：
  - 当前 DPU5 直扫管线按面板原生竖屏 `1600×2560` 实现；`nabu-rotate=270` 仅旋转触摸屏坐标，尚未实现开机默认横屏显示。
- **Wi-Fi 需要用户自备厂商固件**：
  - WCN3990 / MPSS 驱动已集成，启动时读取 `/private/var/ngpu/fw/modem.mbn` 与 `/private/var/ngpu/fw/wlanmdsp.mbn`（缺失时报 `rc=2`）。需由用户从本机原厂分区合法提取后方可使用。
- **蓝牙 / 音频 / 传感器（SSC）尚未硬件接入**：
  - 仓库中已提交 HCI 传输、PCM 固定点衰减与 SSC 解码模块及主机单元测试，但尚未接入 SM8150 硬件总线与 macOS 系统服务。
- **部署注意事项**：
  - CI 产物中的 `kernel.macho.adt`（18,608 B）不含专有 NT36523 触控固件，部署时需使用 [`scripts/inject-nabu-touch-adt.py`](scripts/inject-nabu-touch-adt.py) 将本机固件注入生成 215,572 B ADT。
  - 切换新 CI 运行包时，需保持 `unixnu.toml` 的 `initrd` 指向与已有持久化 `Data` 卷 seed 匹配的 `scratch-data.img`，否则 `NativeRamBlock` 会安全保留原卷并临时从新 seed 启动（报 `header 3`）。

---

## 关键文件与目录结构

| 路径 | 说明 |
| --- | --- |
| [`board.toml`](board.toml) | 板级配置（`macos-27.3-26C5035r` override、T6050 / `Mac17,11` 标识与默认启动参数） |
| [`porting.toml`](porting.toml) | 唯一真实移植记录（含 `source`/`host`/`device` 证据与已知限制） |
| [`configs/nabu_macos_4k_defconfig`](configs/nabu_macos_4k_defconfig) | macOS 27.3（4KB 页 + `CONFIG_XNU_ARM82_SW_PAC=y`）内核配置 |
| [`dts/nabu-macos.dts`](dts/nabu-macos.dts) | macOS 27.3 设备树（内存窗口、GOP `0x9c000000`、ZAP 与 `wcn3990` 节点） |
| [`package/`](package/) | macOS 27.3 板级驱动：DPU5 后端与探测、背光、电池、按键、xHCI、MPSS/Wi-Fi、蓝牙/PCM/SSC 模块 |
| [`platform/`](platform/) | 触控（`NabuTouch.cpp`）、心跳、显示扫描交接等板级实现 |
| [`usb/`](usb/) | USB CDC-ACM 实时串口驱动（`NabuUsbCaptureCdc.cpp`） |
| [`ufs/`](ufs/) | `NABULOG2` 持久化日志格式与 macOS 27 UFS 写入器 |
| [`gpu/`](gpu/) | Adreno 640 驱动、缓存策略与 HakiOS 传输测试代码 |
| [`patches/xnu-macos27/`](patches/xnu-macos27/) | macOS 27.3 XNU 补丁（SW-PAC、hook 桩、栈偏移、ramoops 镜像等） |
| [`scripts/`](scripts/) | 归档构建脚本及本机触控固件注入工具 `inject-nabu-touch-adt.py` |
| [`tools/`](tools/) | 本地 DPAPI 解密、UFS 日志提取、桌面日志分析及主机回归测试 |
| [`.github/workflows/`](.github/workflows/) | macOS 27.3 内核/Payload 与 `NativeAdrenoMetal` CI 构建工作流 |

---

## 构建与合规声明

### 构建

内核与 Payload 构建运行于 macOS 环境（GitHub Actions `build-nabu-macos27.yml`），使用 Xcode 26.6 工具链与用户自备的 Apple macOS 27.3（`26C5035r`）IPSW 输入：

```bash
./unixnu defconfig nabu_macos_4k_defconfig --os macos-27
./unixnu build kernel
./unixnu build payload
```

本地主机侧可运行记录校验与 Python/C++ 回归测试，并使用 `tools/decrypt_nabu.py` 在本机 DPAPI 账户下解密验证 CI 加密包。

### 合规声明

本仓库严格遵守 Apple 软件许可与隐私安全要求：**不存储、不包含、也不分发任何 Apple IPSW、kernelcache、专有厂商固件、私钥、解密部署包、ESP/GPT 镜像或设备序列号**。所有 Apple 系统镜像与厂商固件均需由用户在本地自行合法获取。

---

## 致谢与许可

- [**UniXNU/UniXNU**](https://github.com/UniXNU/UniXNU) — 上游跨平台 XNU 构建与启动框架
- [**zzweiqing/UniXNU-nabu**](https://github.com/zzweiqing/UniXNU-nabu) — Xiaomi Pad 5 (`nabu`) 硬件基础与 iPadOS 17.7（`21H16`）移植参考
- [**UniXNU/UniXNU-sheng**](https://github.com/UniXNU/UniXNU-sheng) — macOS 27.3（`26C5035r`）移植参考

本项目基于 **BSD-2-Clause-Patent** 许可证开源，详见 [`LICENSE`](LICENSE)。
