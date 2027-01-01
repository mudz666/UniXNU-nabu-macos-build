# Xiaomi Pad 5 (`nabu`, SM8150) 移植原生 macOS 27.3（路线 B：ARMv8.2 软件 PAC 模拟）技术方案

> 工作区位置：`/home/bm/AI agent/Antigravity/rom/macOS-nabu/UniXNU-nabu-macos`（与 `GooglebookOS` 完全物理隔离，零影响现有系统）  
> 核心技术路径：**UniXNU `macos-27.3-26C5035r`（arm64e + 4KB 页）+ SM8150 ARMv8.2 软件 PAC 模拟引擎（`patches/xnu-macos27/nabu-arm82-sw-pac.patch`）**

---

## 1. 为什么路线 B 在 SM8150 上可行？

- `UniXNU` 上游的 `macos-27.3-26C5035r` 使用 **`arm64e`**（ARMv8.3 PAC），而小米平板 5 的 **SM8150（Kryo 485）是 ARMv8.2-A**，硬件支持 ARMv8.1（PAN/LSE/VHE）但缺少 `FEAT_PAuth`。
- 关键突破口：
  1. **Hint 空间 PAC 指令零开销**：`PACIASP` / `AUTIASP` / `PACIBSP` / `AUTIBSP` / `XPACLRI` 在 ARMv8.2 硬件上天然按 **NOP 全速执行、0 陷入开销**；
  2. **EL1 非 Hint PAC 指令零递归纯汇编模拟**：在 `osfmk/arm64/locore.s` 的 `el1_sp0_synchronous_vector_long` 和 `el1_sp1_synchronous_vector_long` 最入口处（`CHECK_EXCEPTION_STACK` 之前，保护 `x18`）挂载纯 ARMv8.2 汇编快路径 `Larm82_sw_pac_el1`——零 C 调用、零锁、零 PAC 指令，彻底消除 `-arch arm64e` 内核代码（包括 `sleh.c`、`SPSel=1` 路径、kext）执行 `RETAB` / `BLRAA` / `BRAA` / `PAC*` / `AUT*` / `XPAC*` / `PACGA` / `LDRA*` 时的无限递归崩溃；
  3. **EL0 用户态 5 大类完整模拟**：`osfmk/arm64/sleh.c` 的 `handle_uncategorized()` 负责 EL0（并保留 `copyin_kern()` 兜底），不破坏任何苹果代码签名与 `dyld_shared_cache`；
  4. **内核热点零陷入**：
     - `pexpert/pexpert/arm64/BCM2837.h`：`HAS_APPLE_PAC=1, HAS_NATIVE_PAC=0, HAS_SOFT_PAC=1`（关闭 `native-pac-keys.patch` 与 `native-pac-arm64-user-jop.patch` 中的所有 ARMv8.3 密钥寄存器读写和 `SCTLR_PAC_KEYS_ENABLED` 写入）；
     - `osfmk/arm64/proc_reg.h`：`HAS_SOFT_PAC` 下 `SCTLR_PAC_KEYS_DEFAULT = 0`，防止 `start.s` 向 SM8150 写入 RES0 位导致启动自检死循环；
     - `osfmk/arm64/asm.h`（`ARM64_STACK_EPILOG`）、`osfmk/arm64/cswitch.s`（`cswitch_epilogue` / `Call_continuation`）、`osfmk/arm64/locore.s`（8 处 `pacia`/`autia`/`braa`/`blraa`/`retab`）全部在 `HAS_SOFT_PAC` 下退化为纯 `ret`/`br`/`blr`/nop；
     - `osfmk/arm64/machine_routines_asm.s`：新增纯 ARMv8.0 ALU 宏 `SW_PACGA` 替代全部 12 处 `pacga`（包括 `SPSel=1` 上执行的 `COMPUTE_THREAD_STATE_HASH`、`ml_addrperm_pacga`、`ptrauth_utils_sign_blob_generic`）。

---

## 2. 静态审计已修复的关键缺陷（2026-12-27）

1. **`XPACI` / `XPACD` 掩码缺陷**：原掩码 `0xFFFFC000` 遗漏 bit 14，无法匹配 `XPACI`（`0xDAC143E0`）/ `XPACD`（`0xDAC147E0`）；已修正为 `0xFFFF8000` + `op <= 0x11` 且 `op >= 0x08` 时校验 `Rn == 31`。已通过 `clang -march=armv8.3-a` + `llvm-objdump` 全部 35 条 PAC 指令命中、19 条非 PAC 指令零误伤验证。
2. **EL1 递归异常与 `SPSel=1` 崩溃**：原补丁仅在 C 函数 `handle_uncategorized()` 中模拟，且未拦截 `el1_sp1_synchronous_vector_long`；现已新增 `Larm82_sw_pac_el1` 纯 ARMv8.2 汇编快路径并通过 `clang -march=armv8.2-a` 汇编校验与零 PAC 指令检查。
3. **TBI0 用户态数据指针保护**：区分 `SW_PAC_CANON_INST` 与 `SW_PAC_CANON_DATA`，EL0 数据指针保留 bits `[63:56]` TBI 标签。
4. **`SW_PACGA` 别名一致性**：`machine_routines_asm.s`、`locore.s` 与 `sleh.c` 三处使用逐比特一致的无别名依赖哈希公式。
5. **`board.toml` 配置隔离**：将原顶层 iPadOS 17.7（`21H16`）专有段（`[ipsw]`、`[userdata.windows]`、`[kernel.prelink]`、`chip_id = "8010"`、`ipad_identity`、`root_match_volume_uuid`）迁移至 `[os_overrides."ipados-17.7-21H16".*]`，避免覆盖 `UniXNU/profiles/os/macos-27.3-26C5035r/profile.toml`；补全 `macos-27.3-26C5035r` 的 `components.include`（移除未选中的 `SoftwareAES` 和不存在的 `build-gop-legacy-display-27.py`），并设置 `chip_id = "6050"`、`vmm-present = 1`、`kernel-ctrr-to-be-enabled = 0`、`kern.maxvnodes = 32768`。
6. **`nabu_macos_4k_defconfig` 阶段 1 自洽**：修正 `CONFIG_XNU_CRYPTO_BOOTSTRAP="prelinked"`，关闭阶段 2 才接入的 `NATIVE_UFS` / `NATIVE_RAM_BLOCK` / `OWNER_*` / `NATIVE_LEGACY_DISPLAY` / `NATIVE_ADRENO`（消除 `build-xnu-4k-baseline.sh` 对 `libAdreno740.a`、`libShengUfs.a`、`libNativeLegacyDisplay.late.a` 及 `XNU_NATIVE_AES=1` 的阻断校验）。
7. **补丁零偏移校验**：移除过期副本 `patches/xnu/nabu-arm82-sw-pac.patch`；基于真实 `apple-oss-distributions/xnu` 标签 `xnu-12377.121.6` 叠加 `arch:arm64e` 与 `os:macos-27.3-26C5035r` 全量相关补丁后，`git apply --check` 与 `patch -p1 --dry-run --fuzz=0` 均以 0 偏移、0 冲突通过。

---

## 3. 推进里程碑

1. **阶段 1（云端验证编译 — 当前）**：
   - 在 `bmbmm-114514/UniXNU` 上运行 `.github/workflows/macos.yml`（`macos-26` + Xcode `26.6`）：
     ```bash
     gh workflow run macos.yml -R bmbmm-114514/UniXNU \
       -f device_repository=bmbmm-114514/UniXNU-nabu-macos \
       -f device_ref=main \
       -f defconfig=nabu_macos_4k_defconfig \
       -f steps=kernel \
       -f os=macos-27 \
       -f xcode=26.6
     ```
   - 目标：跑通 `xnu-12377.121.6` + `macos-27.3-26C5035r` + `corecrypto-14` + `libpthread` + `ArmDTPlatform` + `ArmCpu` + `HAS_SOFT_PAC=1` 的 **arm64e 4K 内核全量编译链接（0 错误）**。
   - 备注：GitHub-hosted `macos-26` 免费池高峰期可能出现约 15 分钟未分配 runner 的队列超时（`runner_name=""`, `conclusion=cancelled`），并非代码错误，错峰重触发即可。
2. **阶段 2（预链接与 Payload）**：
   - `steps=kernel` 变绿后推进 `steps=kernel payload`（提取 `UniversalMac_27.3_26C5035r_Restore.ipsw` 的 kernelcache、DeviceTree 与 trustcache，完成 `XnuPrelink` 预链接；payload 步骤需要设置 repository secret `UNIXNU_UNIQUE_CHIP_ID`）。
   - 同步为 SM8150 macOS 27.3 接入存储（`ShengUfs` / `RamBlock`）、显示（`GopFramebuffer` / `LegacyDisplay`）与 `Adreno 640` 后端。
3. **阶段 3（实机 ESP 启动与串口/屏幕日志观测）**：
   - 需物理连接设备后执行：在不破坏现有 Android/Googlebook OS 系统的前提下备份 GPT 与 ESP，部署 `UniXNU.efi` + `DarwinBoot.efi` + `Payloads/`（`kernel.macho` + `.adt` + `.trustcache`），观测 XNU 早期日志与 ARMv8.2 SW-PAC 在真实 SM8150 上首次放行 `arm64e` kext 与 `launchd`。
