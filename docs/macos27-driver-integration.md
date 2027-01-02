# 小米平板 5 macOS 27.3 驱动接入

本页说明源码接入和主机测试。真机结论以 `porting.toml` 相应区域及其系统版本为准。参考仓库主线固定到 [f13daed9](https://github.com/buhuo666/xiaomi-pad5-nabu-ipad-os/tree/f13daed969a573c8b95f51b1144946480f25573f)。各移植文件保留了 BSD-2-Clause-Patent 标识及来源。

## A640 传输层

参考分支的 `NativeAdrenoAbiVersion` 为 1，方法 18、19、20 分别用于 CPU 映射、取消映射和查询提交能力。本地 v2 用同样的编号执行 Note、SubmitManifest、GetSurfaceGen。不要将两份头文件互换。

`gpu/hakios/` 以 MIT 许可的 `nabu_transport004.cpp` 为基础，改用本地 v2 结构、IOKit 直接调用、映射令牌、固定提交记录和 32 位完成时间戳。初始化仅接受 A640 和已启用的一致性内存。CI 目标为 `libNabuHakios.a`，尚缺原生 Metal 前端、AIR/NIR/IR3 编译链及完整插件的构建和验证。主机测试使用模拟设备，无硬件访问。

## 启动菜单

默认保留 `gpu_default=m2v`，不填 `hakios_pair` 时沿用原流程。`cpu` 与 `compile_only` 模式不生成第二个入口。此处的 HakiOS 指 [A640 原生路线](https://github.com/buhuo666/xiaomi-pad5-nabu-ipad-os/tree/15156c9d5699f5f5ba52dfc30bf9a310e10fea9d/experiments/hakios)，上游面向其他 Adreno 型号的 NativeMetal 插件不能直接替用。

接入点是 UniXNU [payload.py](https://github.com/bmbmm-114514/UniXNU/blob/57e9a774ebf29fe4c57be36959ac9d8af4306e96/scripts/unixnu/payload.py) 写出菜单后、生成 FAT 卷之前。合格的第二套产物生成 `HakiOS/kernel.macho` 和同名配套文件，与 `Payloads/kernel.macho` 共用启动参数和数据种子。两者使用相同的封装后内核、ADT、根策略和 A640 ABI。菜单默认入口由 CI 选择，每次启动可以手选另一项。安装、重启与关机入口保持原样。

### 原生插件产物约定

当前仓库还缺能直接生成原生插件的 macOS 构建任务。下列步骤仅适用于已有受信任的、经过目标内核验证的 macOS 27.3 arm64e / 4 KB 原生构建。清单和包结构检查不能证明内核接口、签名或硬件兼容。

1. 在独立目录放置配套的 `kernel.macho.gpuaddon` 与 `kernel.macho.trustcache`。前者为 NGPUADD2，含 GPUBundles 下的 NativeAdrenoMetal.bundle 及发布标记。后者须覆盖设备原有依赖及本次原生插件。不要把 iPadOS 二进制或现有 Turnip 插件改名代用。
2. 在同一源码版本运行 `python3 tools/nabu_gpu_menu.py manifest PAIR_DIR --kernel SEALED_KERNEL --plugin-abi PLUGIN_BUILD_HEADER`，生成 `nabu-abi.json` 并输出清单摘要。只在已核实该构建使用本机 A640 ABI、目标系统和页大小时生成。工具不会签名或生成信任缓存。
3. 工作流读取同仓库的 `nabu-hakios-macos27` 产物，期望以上三个文件位于根目录。`hakios_pair` 接收运行编号、英文冒号和可信来源的清单 SHA-256。仅使用符合仓库发布限制的构建输入。不要提交或公开上传专有文件。
4. 下载失败、摘要不符或第二套产物未通过打包检查时，查看日志的 `requested`、`selected` 和 `reason`。此时仅保留原入口。剩余空间不足以容纳两套文件及 4 MiB 预留空间时，打包阶段也会回退。

此流程在打包时检查。设备上文件损坏、插件初始化挂起或启动后崩溃尚无自动恢复机制。必须保留可从菜单选择的原始 m2vk 路径。未验证的输入不要用于设备启动。

## 外设边界

- 电池驱动在 `nabu-battery=1` 下只读 PM8150。检查 `CycleCount`、`NabuLearnedCapacityMah`、`NabuRtcSeconds`。RTC 低字节回绕会重读，不修改系统时钟。SDAM 历史记录约五分钟刷新一次，不调充电电流。
- USB CDC 与主机模式互斥。依次检查枚举、取消配置、重新配置、断开重连。CDC 用于日志，文件服务仍需另行接入。
- 触摸保持原始按下的控制器 ID，第二根手指不接管拖动。验证交替抬指、旋转、按键读失败、按键松开和固件恢复。
- Wi-Fi 在关联和刚联网的 15 秒内避免离开工作信道。分别验证 2.4 GHz 和 5 GHz 的 DHCP、DNS、HTTPS，尤其检查信道 149。
- 蓝牙 HCI 接收、传感器 SSC 协议、PCM 衰减目前只有独立模块与测试。尚需分别对接 UART 控制器、SLPI 服务和经过功放保护验证的音频设备。未发布虚拟设备来代替实测。

## 本地检查

```sh
python3 tools/test_nabu_gpu_menu.py
c++ -std=c++17 -Wall -Wextra -Werror tools/test_nabu_hakios.cpp gpu/hakios/nabu_transport.cpp -o /tmp/test_nabu_hakios
/tmp/test_nabu_hakios
c++ -std=c++17 -Wall -Wextra -Werror tools/test_nabu_power.cpp -o /tmp/test_nabu_power
/tmp/test_nabu_power
c++ -std=c++17 -Wall -Wextra -Werror tools/test_nabu_protocols.cpp -o /tmp/test_nabu_protocols
/tmp/test_nabu_protocols
```

源码验证和主机结果不提升设备完成等级。真机写入、分区、刷机及重启需要当次明确授权。
