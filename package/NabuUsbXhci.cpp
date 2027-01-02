// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu, SM8150) USB-C Host controller driver (NabuUsbXhci : AppleUSBXHCI)
// for macOS 27.3 (26C5035r, arm64e, 4K).
//
// Gated by boot-arg `nabu-usb=1` (and optional `nabu-usb-vbus=1` for PM8150B 5V OTG boost).
// Strictly fail-safe: any hardware or IOKit failure logs `NabuUsb:` and exits cleanly
// without panicking or blocking macOS boot.

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOFilterInterruptEventSource.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

#include "NabuUsbSmmu.h"
#include "NabuSpmi.h"
#include "OriginalUsbXhciABI.h"

extern kmod_info_t g_kernel_kmod_info;
extern "C" void nabu_usb_static_init(void) __asm__("__GLOBAL__sub_I_NabuUsbXhci.cpp");

extern "C" int armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *),
                                 void *arg, uint32_t *count, uint64_t *last)
    __attribute__((weak_import));
extern "C" void armcpu_spi_mask(uint32_t intid, bool masked) __attribute__((weak_import));
extern "C" volatile uint32_t armdt_platform_pm_tree __attribute__((weak_import));

extern "C" volatile int nabu_usb_state = 0;

namespace {

static inline void barrier() {
    __asm__ volatile("dsb sy" ::: "memory");
}

struct MmioRegion {
    IOMemoryMap *map = nullptr;
    volatile uint32_t *va = nullptr;

    void release() {
        if (map) {
            map->release();
            map = nullptr;
        }
        va = nullptr;
    }
};

static bool mapMmio(MmioRegion &out, uint64_t phys, uint64_t size) {
    IODeviceMemory *mem = IODeviceMemory::withRange(phys, size);
    if (!mem) return false;
    IOMemoryMap *map = mem->map(kIOMapInhibitCache);
    mem->release();
    if (!map) return false;
    out.map = map;
    out.va = reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());
    return out.va != nullptr;
}

static inline uint32_t rd32(const MmioRegion &r, uint32_t off) {
    return r.va[off / 4];
}

static inline void wr32(const MmioRegion &r, uint32_t off, uint32_t val) {
    r.va[off / 4] = val;
    barrier();
}

static inline void wrMask32(const MmioRegion &r, uint32_t off, uint32_t mask, uint32_t val) {
    uint32_t reg = r.va[off / 4];
    reg = (reg & ~mask) | (val & mask);
    r.va[off / 4] = reg;
    barrier();
    (void)r.va[off / 4];
}

static inline uint64_t readReg64LoHi(const volatile uint32_t *at) {
    const uint64_t lo = at[0];
    return lo | (static_cast<uint64_t>(at[1]) << 32);
}

static inline bool platformPowerTree() {
    return &armdt_platform_pm_tree && armdt_platform_pm_tree != 0u;
}

// ---------------------------------------------------------------------------
// SM8150 Hardware Constants
// ---------------------------------------------------------------------------
constexpr uint64_t kGccBase = 0x00100000ull;
constexpr uint64_t kGccSize = 0x00090000ull;
constexpr uint32_t kGdscUsb30Prim = 0x0f004u;
constexpr uint32_t kGccQusb2PhyPrimBcr = 0x12000u;
constexpr uint32_t kGccBranchClks[6] = {
    0x0f010u,  // GCC_USB30_PRIM_MASTER_CBCR
    0x0f014u,  // GCC_USB30_PRIM_SLEEP_CBCR
    0x0f018u,  // GCC_USB30_PRIM_MOCK_UTMI_CBCR
    0x0f078u,  // GCC_CFG_NOC_USB3_PRIM_AXI_CBCR
    0x0f07cu,  // GCC_AGGRE_USB3_PRIM_AXI_CBCR
    0x8c028u,  // GCC_USB3_SEC_CLKREF_CBCR (usb_1 xo refclk in sm8150.dtsi)
};

constexpr uint32_t kUsbSid = 0x140u;

constexpr uint64_t kHsPhyBase = 0x088e2000ull;
constexpr uint64_t kHsPhySize = 0x00001000ull;

constexpr uint64_t kQscratchPage = 0x0a6f8000ull;
constexpr uint32_t kQscratchOff = 0x800u;
constexpr uint64_t kQscratchSize = 0x1000ull;

constexpr uint64_t kDwc3Base = 0x0a600000ull;
constexpr uint64_t kDwc3Size = 0x00010000ull;
constexpr uint64_t kXhciWindowSize = 0x00008000ull;
constexpr uint32_t kUsbIrqIntid = 165u;  // GIC_SPI 133 (32 + 133 = 165), level-high

// SM8150 SPMI PMIC Arbiter v5
constexpr uint64_t kSpmiCoreBase = 0x0c440000ull;
constexpr uint64_t kSpmiCoreSize = 0x00002000ull;
constexpr uint64_t kSpmiCnfgBase = 0x0c40a000ull;
constexpr uint64_t kSpmiCnfgSize = 0x00026000ull;
constexpr uint64_t kSpmiObsBase = 0x0e600000ull;
constexpr uint64_t kSpmiObsSize = 0x00100000ull;
constexpr uint64_t kSpmiChnlsBase = 0x0c600000ull;
constexpr uint16_t kOtgPpid = 0x211u;   // PM8150B USID 0x2, OTG peripheral 0x1100
constexpr uint16_t kTypecPpid = 0x215u; // PM8150B USID 0x2, TYPEC peripheral 0x1500

// Persistent MMIO / DMA state for active xHCI controller
MmioRegion gXhciRegs;
MmioRegion gSmmuRegs;
uint32_t gSmmuBank = 0;
uint32_t gSmmuPages = 0;
IOBufferMemoryDescriptor *gSmmuL1Table = nullptr;
volatile bool gHostRoleActive = false;
volatile bool gHostPowerForced = false;
volatile uint64_t gXhciLastDbAbs = 0;
volatile uint32_t gUsbIrqCount = 0;
volatile uint32_t gSecPolls = 0;
volatile uint32_t gSecProgress = 0;

// Persistent PM8150B SPMI state for nabu-usb-vbus=2 (autonomous Type-C DRP auto-role)
MmioRegion gDrpObs;
MmioRegion gDrpOtgRw;
uint16_t gDrpOtgApid = 0xffffu;
uint16_t gDrpTypecApid = 0xffffu;
bool gDrpActive = false;
int gDrpLastRole = -1;  // 0=none, 1=charger, 2=host
int gDrpLastVbus = -1;

// ---------------------------------------------------------------------------
// Stage 1: SM8150 GCC Clocks & USB30_PRIM_GDSC
// ---------------------------------------------------------------------------
bool stage1GccClocks(MmioRegion &gcc) {
    if (!mapMmio(gcc, kGccBase, kGccSize)) {
        IOLog("NabuUsb: stage1 failed to map GCC 0x%llx\n", kGccBase);
        return false;
    }

    uint32_t gdscr = rd32(gcc, kGdscUsb30Prim);
    if ((gdscr & (1u << 31)) == 0u) {
        wr32(gcc, kGdscUsb30Prim, gdscr & ~1u);  // Clear SW_COLLAPSE
        for (unsigned i = 0; i < 500; ++i) {
            gdscr = rd32(gcc, kGdscUsb30Prim);
            if (gdscr & (1u << 31)) break;
            IODelay(100);
        }
    }
    if ((gdscr & (1u << 31)) == 0u) {
        IOLog("NabuUsb: stage1 USB30_PRIM_GDSC failed to power on (gdscr=0x%x)\n", gdscr);
        return false;
    }

    unsigned haltedMask = 0;
    for (unsigned i = 0; i < 6; ++i) {
        const uint32_t off = kGccBranchClks[i];
        uint32_t val = rd32(gcc, off);
        if ((val & (1u << 31)) || !(val & 1u)) {
            wr32(gcc, off, val | 1u);  // CLK_ENABLE
            for (unsigned t = 0; t < 200; ++t) {
                val = rd32(gcc, off);
                if ((val & (1u << 31)) == 0u) break;
                IODelay(50);
            }
            if (val & (1u << 31)) {
                haltedMask |= (1u << i);
                IOLog("NabuUsb: stage1 clk 0x%x still halted (val=0x%x)\n", off, val);
            }
        }
    }
    IOLog("NabuUsb: stage1 GCC ok gdscr=0x%x haltedMask=0x%x\n", gdscr, haltedMask);
    // Master clock (index 0) must be running to access DWC3 registers safely.
    if (haltedMask & 1u) return false;
    return true;
}

// ---------------------------------------------------------------------------
// Stage 2: apps_smmu (0x15000000) SID 0x140 Stage-1 WB-IS Identity Context
// ---------------------------------------------------------------------------
constexpr uint32_t kCbSctlr = 0x000u;
constexpr uint32_t kCbTcr2 = 0x010u;
constexpr uint32_t kCbTtbr0 = 0x020u;
constexpr uint32_t kCbTtbr1 = 0x028u;
constexpr uint32_t kCbTcr = 0x030u;
constexpr uint32_t kCbMair0 = 0x038u;
constexpr uint32_t kCbMair1 = 0x03cu;
constexpr uint32_t kCbFsr = 0x058u;
constexpr uint32_t kCbTlbiAsid = 0x610u;
constexpr uint32_t kCbTlbSync = 0x7f0u;
constexpr uint32_t kCbTlbStatus = 0x7f4u;

bool stage2SmmuIdentity() {
    if (!mapMmio(gSmmuRegs, nabu_usb::smmu::kBase, nabu_usb::smmu::kWindow)) {
        IOLog("NabuUsb: stage2 failed to map apps_smmu\n");
        return false;
    }

    auto readSmmu = [&](uint32_t off) -> uint32_t { return rd32(gSmmuRegs, off); };
    nabu_usb::smmu::Info info = {};
    if (!nabu_usb::smmu::read_info(readSmmu, &info, nabu_usb::smmu::kWindow)) {
        IOLog("NabuUsb: stage2 unsupported apps_smmu geometry idr0=0x%x idr1=0x%x idr2=0x%x\n",
              info.idr0, info.idr1, info.idr2);
        return false;
    }

    // Track banks referenced by valid SMRs, and check if SID 0x140 already has an SMR.
    uint64_t usedBanks[2] = {};
    uint32_t slot = 0xffffffffu;
    bool reusedSmr = false;
    for (uint32_t i = 0; i < info.num_smr; ++i) {
        const uint32_t smr = readSmmu(nabu_usb::smmu::kSmrBase + 4u * i);
        if ((smr & nabu_usb::smmu::kSmrValid) == 0u) {
            if (slot == 0xffffffffu) slot = i;
            continue;
        }
        const uint32_t s2cr = readSmmu(nabu_usb::smmu::kS2crBase + 4u * i);
        const uint32_t id = smr & nabu_usb::smmu::kSmrIdMask;
        const uint32_t mask = (smr & nabu_usb::smmu::kSmrMaskMask) >> nabu_usb::smmu::kSmrMaskShift;
        if (((kUsbSid ^ id) & nabu_usb::smmu::stream_id_mask(info) & ~mask) == 0u) {
            if (mask != 0u) {
                IOLog("NabuUsb: stage2 SID 0x%x hits masked SMR[%u]=0x%x, refusing\n", kUsbSid, i, smr);
                return false;
            }
            slot = i;
            reusedSmr = true;
            IOLog("NabuUsb: stage2 reusing existing exact SMR[%u] for SID 0x%x (old S2CR=0x%x)\n",
                  i, kUsbSid, s2cr);
        } else if (((s2cr & nabu_usb::smmu::kS2crTypeMask) >> nabu_usb::smmu::kS2crTypeShift) ==
                   nabu_usb::smmu::kS2crTypeTrans) {
            const uint32_t b = s2cr & nabu_usb::smmu::kS2crCbndxMask;
            if (b < 128u) usedBanks[b / 64u] |= 1ull << (b % 64u);
        }
    }
    if (slot == 0xffffffffu) {
        IOLog("NabuUsb: stage2 no free SMR in apps_smmu (num_smr=%u)\n", info.num_smr);
        return false;
    }

    // Pick highest unused context bank (never bank 0). Prefer completely clean reset bank first.
    uint32_t bank = 0xffffffffu;
    for (uint32_t b = info.num_cb; b-- > 1u;) {
        if ((usedBanks[b / 64u] >> (b % 64u)) & 1ull) continue;
        const uint32_t cbOff = nabu_usb::smmu::context_offset(info.global_pages, b);
        const uint32_t sctlr = readSmmu(cbOff + kCbSctlr);
        const uint32_t cbar = readSmmu(nabu_usb::smmu::kCbarBase + 4u * b);
        const uint32_t cba2r = readSmmu(nabu_usb::smmu::kCba2rBase + 4u * b);
        if (sctlr == 0u && cbar == 0u && cba2r == 0u) {
            bank = b;
            break;
        }
    }
    if (bank == 0xffffffffu) {
        for (uint32_t b = info.num_cb; b-- > 1u;) {
            if ((usedBanks[b / 64u] >> (b % 64u)) & 1ull) continue;
            const uint32_t cbOff = nabu_usb::smmu::context_offset(info.global_pages, b);
            if ((readSmmu(cbOff + kCbSctlr) & 1u) == 0u) {
                bank = b;
                break;
            }
        }
    }
    if (bank == 0xffffffffu) {
        IOLog("NabuUsb: stage2 no free context bank in apps_smmu (num_cb=%u)\n", info.num_cb);
        return false;
    }

    // Allocate 4 KiB-aligned L1 page table with 1 GiB identity block entries for 0..16 GiB.
    gSmmuL1Table = IOBufferMemoryDescriptor::withOptions(
        static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous),
        4096, 4096);
    if (!gSmmuL1Table || gSmmuL1Table->prepare() != kIOReturnSuccess) {
        IOLog("NabuUsb: stage2 failed to allocate 4K L1 page table\n");
        OSSafeReleaseNULL(gSmmuL1Table);
        return false;
    }
    uint64_t *l1 = static_cast<uint64_t *>(gSmmuL1Table->getBytesNoCopy());
    bzero(l1, 4096);
    // 1 GiB block descriptors: OA = i<<30, AF=1 (bit 10), SH=3 Inner Shareable (bits 9:8),
    // AP[2:1]=01 RW unpriv/priv (bit 6), AttrIndx=0 (MAIR[0]=0xFF Normal WB-RWA), Block=0b01.
    for (uint64_t i = 0; i < 64; ++i) {
        l1[i] = (i << 30) | (1ull << 10) | (3ull << 8) | (1ull << 6) | 1ull;
    }
    for (uintptr_t at = reinterpret_cast<uintptr_t>(l1);
         at < reinterpret_cast<uintptr_t>(l1) + 4096; at += 64) {
        __asm__ volatile("dc cvac, %0" :: "r"(at) : "memory");
    }
    barrier();

    const uint64_t tablePa = gSmmuL1Table->getPhysicalSegment(0, nullptr, 0);
    if (!tablePa || (tablePa & 0xfffu)) {
        IOLog("NabuUsb: stage2 invalid L1 table PA 0x%llx\n", tablePa);
        return false;
    }

    const uint32_t oas = (info.idr2 >> 4) & 7u;
    volatile uint32_t *cb = gSmmuRegs.va + nabu_usb::smmu::context_offset(info.global_pages, bank) / 4;

    // Disable bank first if needed, then configure AArch64 Stage-1 WB-IS identity context.
    cb[kCbSctlr / 4] = 0u;
    barrier();
    wr32(gSmmuRegs, nabu_usb::smmu::kCba2rBase + 4u * bank, nabu_usb::smmu::kCba2rVa64);
    wr32(gSmmuRegs, nabu_usb::smmu::kCbarBase + 4u * bank,
         (nabu_usb::smmu::kCbarTypeS1TransS2Bypass << nabu_usb::smmu::kCbarTypeShift) |
         (0xfu << 12) | (3u << 8));
    cb[kCbTcr2 / 4] = oas | (7u << 15);
    // T0SZ=28 (36-bit / 64 GiB starting at L1), IRGN0=WB-WA, ORGN0=WB-WA, SH0=IS, EPD1=1, TG0=4K
    cb[kCbTcr / 4] = 28u | (1u << 8) | (1u << 10) | (3u << 12) | (1u << 23);
    cb[kCbTtbr0 / 4] = static_cast<uint32_t>(tablePa);
    cb[kCbTtbr0 / 4 + 1] = static_cast<uint32_t>(tablePa >> 32);
    cb[kCbTtbr1 / 4] = 0u;
    cb[kCbTtbr1 / 4 + 1] = 0u;
    cb[kCbMair0 / 4] = 0xffu;  // Attr0 = Normal WB-RWA
    cb[kCbMair1 / 4] = 0u;
    barrier();

    cb[kCbTlbiAsid / 4] = 0u;
    cb[kCbTlbSync / 4] = 0u;
    barrier();
    for (unsigned i = 0; i < 1000 && (cb[kCbTlbStatus / 4] & 1u); ++i) IODelay(10);

    cb[kCbFsr / 4] = cb[kCbFsr / 4];
    // M=1, TRE=1, AFE=1, CFRE=1, ASIDPNE=1 (CFCFG=0, CFIE=0, SHCFG=0)
    cb[kCbSctlr / 4] = 1u | (1u << 1) | (1u << 2) | (1u << 5) | (1u << 12);
    barrier();

    // S2CR: TYPE=0 (translate), SHCFG=0 (from transaction/CB), CBNDX=bank
    wr32(gSmmuRegs, nabu_usb::smmu::kS2crBase + 4u * slot, bank & 0xffu);
    wr32(gSmmuRegs, nabu_usb::smmu::kSmrBase + 4u * slot, nabu_usb::smmu::kSmrValid | kUsbSid);
    wr32(gSmmuRegs, 0x0060u, 0u);  // TLBIALLNSNH (flush any stale ABL mapping for reused SMR)
    wr32(gSmmuRegs, 0x0070u, 0u);  // TLBGSYNC
    for (unsigned i = 0; i < 1000 && (rd32(gSmmuRegs, 0x0074u) & 1u); ++i) IODelay(10);

    gSmmuBank = bank;
    gSmmuPages = info.global_pages;

    const uint32_t rbSctlr = cb[kCbSctlr / 4];
    const uint32_t rbS2cr = rd32(gSmmuRegs, nabu_usb::smmu::kS2crBase + 4u * slot);
    const uint32_t rbSmr = rd32(gSmmuRegs, nabu_usb::smmu::kSmrBase + 4u * slot);
    const bool ok = ((rbSctlr & 1u) != 0u) && ((rbS2cr & 0xffu) == bank) &&
                    (rbSmr == (nabu_usb::smmu::kSmrValid | kUsbSid));
    IOLog("NabuUsb: stage2 SMMU SID=0x%x smr[%u]=0x%x(reused=%u) s2cr=0x%x bank=%u sctlr=0x%x l1=0x%llx ok=%u\n",
          kUsbSid, slot, rbSmr, reusedSmr ? 1u : 0u, rbS2cr, bank, rbSctlr, tablePa, ok ? 1u : 0u);
    return ok;
}

// ---------------------------------------------------------------------------
// Stage 3: SM8150 Synopsys Femto v2 HS PHY + QSCRATCH + DWC3 Host Init
// ---------------------------------------------------------------------------
bool stage3PhyAndDwc3(const MmioRegion &gcc) {
    MmioRegion hsPhy, qscratch, dwc3;
    if (!mapMmio(hsPhy, kHsPhyBase, kHsPhySize) ||
        !mapMmio(qscratch, kQscratchPage, kQscratchSize) ||
        !mapMmio(dwc3, kDwc3Base, kDwc3Size)) {
        IOLog("NabuUsb: stage3 failed to map PHY/QSCRATCH/DWC3\n");
        hsPhy.release();
        qscratch.release();
        dwc3.release();
        return false;
    }

    // Pulse GCC_QUSB2PHY_PRIM_BCR (0x12000) to reset HS PHY cleanly
    wr32(gcc, kGccQusb2PhyPrimBcr, 1u);
    IODelay(150);
    wr32(gcc, kGccQusb2PhyPrimBcr, 0u);
    IODelay(50);

    // Synopsys Femto v2 HS PHY init (matches Linux drivers/phy/qualcomm/phy-qcom-snps-femto-v2.c)
    wrMask32(hsPhy, 0x94u, 1u << 1, 1u << 1);                // CFG0: UTMI_PHY_CMN_CTRL_OVERRIDE_EN
    wrMask32(hsPhy, 0x50u, 1u << 1, 1u << 1);                // UTMI_CTRL5: POR=1
    wrMask32(hsPhy, 0x54u, 0x70u, 0u);                       // HS_PHY_CTRL_COMMON0: FSEL=0 (19.2 MHz)
    wrMask32(hsPhy, 0x58u, 1u << 5, 1u << 5);                // HS_PHY_CTRL_COMMON1: PLLBTUNE=1
    wrMask32(hsPhy, 0xa0u, 0x3u, 0x2u);                      // REFCLK_CTRL: REFCLK_SEL_DEFAULT (0x2)
    wrMask32(hsPhy, 0x58u, 1u << 4, 1u << 4);                // HS_PHY_CTRL_COMMON1: VBUSVLDEXTSEL0=1
    wrMask32(hsPhy, 0x60u, 1u << 0, 1u << 0);                // HS_PHY_CTRL1: VBUSVLDEXT0=1
    wrMask32(hsPhy, 0x5cu, 1u << 0, 1u << 0);                // HS_PHY_CTRL_COMMON2: VREGBYPASS=1
    wrMask32(hsPhy, 0x64u, (1u << 3) | (1u << 2), (1u << 3) | (1u << 2));  // CTRL2: SUSPEND_N_SEL|SUSPEND_N
    wrMask32(hsPhy, 0x3cu, 1u << 0, 1u << 0);                // UTMI_CTRL0: SLEEPM=1
    wrMask32(hsPhy, 0x54u, 1u << 2, 0u);                     // HS_PHY_CTRL_COMMON0: SIDDQ=0
    wrMask32(hsPhy, 0x50u, 1u << 1, 0u);                     // UTMI_CTRL5: POR=0
    wrMask32(hsPhy, 0x64u, 1u << 3, 0u);                     // HS_PHY_CTRL2: SUSPEND_N_SEL=0
    wrMask32(hsPhy, 0x94u, 1u << 1, 0u);                     // CFG0: UTMI_PHY_CMN_CTRL_OVERRIDE_EN=0
    IOSleep(2);

    // QSCRATCH: select UTMI clock (HS-only) and clear device VBUS override (HS + SS)
    const uint32_t qGenCfg = kQscratchOff + 0x08u;
    const uint32_t qHsPhyCtrl = kQscratchOff + 0x10u;
    const uint32_t qSsPhyCtrl = kQscratchOff + 0x30u;
    wrMask32(qscratch, qGenCfg, 1u << 8, 1u << 8);           // PIPE_UTMI_CLK_DIS=1
    IODelay(200);
    wrMask32(qscratch, qGenCfg, 0x9u, 0x9u);                 // PIPE_UTMI_CLK_SEL | PIPE3_PHYSTATUS_SW
    IODelay(200);
    wrMask32(qscratch, qGenCfg, 1u << 8, 0u);                // PIPE_UTMI_CLK_DIS=0
    IODelay(200);
    wrMask32(qscratch, qSsPhyCtrl, 1u << 24, 0u);            // LANE0_PWR_PRESENT=0
    wrMask32(qscratch, qHsPhyCtrl, (1u << 28) | (1u << 20), 0u);

    // Verify DWC3 core responds
    const uint32_t gsnpsid = rd32(dwc3, 0xc120u);
    if (gsnpsid == 0u || gsnpsid == 0xffffffffu) {
        IOLog("NabuUsb: stage3 invalid DWC3 GSNPSID=0x%x\n", gsnpsid);
        hsPhy.release();
        qscratch.release();
        dwc3.release();
        return false;
    }

    // DWC3 soft reset + PHY reset
    wr32(dwc3, 0xc110u, rd32(dwc3, 0xc110u) | (1u << 11));   // GCTL.CORESOFTRESET=1
    wr32(dwc3, 0xc200u, rd32(dwc3, 0xc200u) | (1u << 31));   // GUSB2PHYCFG0.PHYSOFTRST=1
    wr32(dwc3, 0xc2c0u, rd32(dwc3, 0xc2c0u) | (1u << 31));   // GUSB3PIPECTL0.PHYSOFTRST=1
    IOSleep(30);
    wr32(dwc3, 0xc200u, rd32(dwc3, 0xc200u) & ~(1u << 31));  // GUSB2PHYCFG0.PHYSOFTRST=0
    wr32(dwc3, 0xc2c0u, rd32(dwc3, 0xc2c0u) & ~(1u << 31));  // GUSB3PIPECTL0.PHYSOFTRST=0
    IOSleep(30);
    wr32(dwc3, 0xc110u, rd32(dwc3, 0xc110u) & ~(1u << 11));  // GCTL.CORESOFTRESET=0

    // Disable U2/U3 PHY suspend and LPM quirks
    wr32(dwc3, 0xc200u, rd32(dwc3, 0xc200u) & ~((1u << 6) | (1u << 8)));   // clear SUSPHY | ENBLSLPM
    wr32(dwc3, 0xc2c0u, rd32(dwc3, 0xc2c0u) & ~((1u << 17) | (1u << 27))); // clear SUSPHY | UX_EXIT_PX

    // DWC3 Host quirks (matching QcomDwc3.cpp applyDwc3HostQuirks + Linux dwc3/core.c):
    // GUCTL1: L1_SUSPEND_THRLD (bit 8), PARKMODE_DISABLE_SS (bit 16), PARKMODE_DISABLE_HS (bit 17),
    //         and EL_23 inter-packet gap (bits 23:21 = 1) on DWC_usb31 >= 1.70a.
    uint32_t guctl1 = rd32(dwc3, 0xc11cu);
    guctl1 |= (1u << 8) | (1u << 16) | (1u << 17);
    const uint32_t dwcVer = rd32(dwc3, 0xc1a0u);
    if ((gsnpsid >> 16) == 0x3331u && dwcVer >= 0x3137302au && dwcVer != 0xffffffffu) {
        guctl1 = (guctl1 & ~(7u << 21)) | (1u << 21);
    }
    wr32(dwc3, 0xc11cu, guctl1);
    // GUCTL: SPRSCTRLTRANSEN (bit 17) — required for reliable USB 2.0/1.1 EP0 control transfers
    wr32(dwc3, 0xc12cu, rd32(dwc3, 0xc12cu) | (1u << 17));
    // GFLADJ: 30 MHz frame length adjustment (0x20 + SDBND_SEL)
    wr32(dwc3, 0xc630u, (rd32(dwc3, 0xc630u) & ~0x3fu) | 0x20u | (1u << 7));

    // Set PRTCAPDIR=1 (Host) and DSBLCLKGTNG=1
    uint32_t gctl = rd32(dwc3, 0xc110u);
    gctl = (gctl & ~(3u << 12)) | (1u << 12) | 1u;
    wr32(dwc3, 0xc110u, gctl);
    IOSleep(20);

    // Wait for xHCI USBSTS.CNR (bit 11) to clear
    const uint32_t caplen = rd32(dwc3, 0x00u) & 0xffu;
    const uint32_t hcs1 = rd32(dwc3, 0x04u);
    uint32_t usbsts = 0xffffffffu;
    if (caplen >= 0x20u && caplen <= 0x100u && !(caplen & 3u)) {
        for (unsigned i = 0; i < 100; ++i) {
            usbsts = rd32(dwc3, caplen + 0x04u);
            if ((usbsts & (1u << 11)) == 0u) break;
            IOSleep(5);
        }
    }
    IOLog("NabuUsb: stage3 DWC3 GSNPSID=0x%x CAPLEN=0x%x HCSPARAMS1=0x%x GCTL=0x%x GUCTL1=0x%x GUCTL=0x%x U2PHY=0x%x USBSTS=0x%x\n",
          gsnpsid, caplen, hcs1, rd32(dwc3, 0xc110u), rd32(dwc3, 0xc11cu), rd32(dwc3, 0xc12cu), rd32(dwc3, 0xc200u), usbsts);

    hsPhy.release();
    qscratch.release();
    dwc3.release();
    return (caplen >= 0x20u && caplen <= 0x100u);
}

// ---------------------------------------------------------------------------
// Stage 4: PM8150B 5V OTG VBUS Boost via SM8150 SPMI Arbiter v5 (fail-open)
// ---------------------------------------------------------------------------
bool spmiReadByteV5(const MmioRegion &obs, uint16_t apid, uint8_t regOff, uint8_t &outVal) {
    NabuSpmi::Transaction transaction;
    if (!transaction) return false;
    const uint32_t ch = 0x80u * apid;  // EE 0 observer channel
    const uint32_t cmd = (1u << 27) | (static_cast<uint32_t>(regOff) << 4) | 0u;  // EXT_READL, bc=0 (1 byte)
    wr32(obs, ch + 0x00u, cmd);
    for (unsigned t = 0; t < 2000; ++t) {
        const uint32_t sts = rd32(obs, ch + 0x08u);
        if (sts & 1u) {
            if (sts & 0xeu) {
                IOLog("NabuUsb: stage4 SPMI read reg=0x%02x err sts=0x%x\n", regOff, sts);
                return false;
            }
            outVal = static_cast<uint8_t>(rd32(obs, ch + 0x18u) & 0xffu);
            return true;
        }
        IODelay(1);
    }
    IOLog("NabuUsb: stage4 SPMI read reg=0x%02x timeout\n", regOff);
    return false;
}

bool spmiWriteByteV5(const MmioRegion &rwCh, uint8_t regOff, uint8_t val) {
    NabuSpmi::Transaction transaction;
    if (!transaction) return false;
    wr32(rwCh, 0x10u, val);  // WDATA0
    const uint32_t cmd = (0u << 27) | (static_cast<uint32_t>(regOff) << 4) | 0u;  // EXT_WRITEL, bc=0 (1 byte)
    wr32(rwCh, 0x00u, cmd);
    for (unsigned t = 0; t < 2000; ++t) {
        const uint32_t sts = rd32(rwCh, 0x08u);
        if (sts & 1u) {
            if (sts & 0xeu) {
                IOLog("NabuUsb: stage4 SPMI write reg=0x%02x val=0x%02x err sts=0x%x\n", regOff, val, sts);
                return false;
            }
            return true;
        }
        IODelay(1);
    }
    IOLog("NabuUsb: stage4 SPMI write reg=0x%02x timeout\n", regOff);
    return false;
}

void pollTypecDrp() {
    if (!gDrpActive || !gDrpObs.va || !gDrpOtgRw.va) return;
    uint8_t snk = 0, src = 0, misc = 0;
    if (!spmiReadByteV5(gDrpObs, gDrpTypecApid, 0x06u, snk) ||
        !spmiReadByteV5(gDrpObs, gDrpTypecApid, 0x08u, src) ||
        !spmiReadByteV5(gDrpObs, gDrpTypecApid, 0x0bu, misc)) {
        return;
    }
    const bool snkPresent = (snk & 0x0fu) != 0u;  // Rp (Source/Charger attached)
    const bool srcPresent = (src & 0x0fu) != 0u;  // Rd (Sink/Peripheral attached)
    const bool wantVbus = srcPresent && !snkPresent;
    const int role = wantVbus ? 2 : (snkPresent ? 1 : 0);
    const int vbusInt = wantVbus ? 1 : 0;

    if (vbusInt != gDrpLastVbus) {
        uint8_t otgEn = 0;
        if (spmiReadByteV5(gDrpObs, gDrpOtgApid, 0x40u, otgEn)) {
            const uint8_t next = wantVbus ? static_cast<uint8_t>(otgEn | 1u)
                                          : static_cast<uint8_t>(otgEn & ~1u);
            if (next != otgEn && !spmiWriteByteV5(gDrpOtgRw, 0x40u, next)) return;
        } else {
            return;
        }
        gDrpLastVbus = vbusInt;
    }
    if (role != gDrpLastRole) {
        gDrpLastRole = role;
        const char *roleStr = (role == 2) ? "host" : (role == 1 ? "charger" : "none");
        IOLog("NabuUsb: typec role=%s snk=0x%02x src=0x%02x misc=0x%02x vbus=%u\n",
              roleStr, snk, src, misc, wantVbus ? 1u : 0u);
    }
}

void stage4PmicOtgVbus() {
    unsigned vbusMode = 0;
    if (!PE_parse_boot_argn("nabu-usb-vbus", &vbusMode, sizeof vbusMode) ||
        (vbusMode != 1u && vbusMode != 2u)) {
        IOLog("NabuUsb: stage4 OTG VBUS skipped (nabu-usb-vbus=%u)\n", vbusMode);
        return;
    }

    MmioRegion core, cnfg, obs, rwCh;
    if (!mapMmio(core, kSpmiCoreBase, kSpmiCoreSize) ||
        !mapMmio(cnfg, kSpmiCnfgBase, kSpmiCnfgSize) ||
        !mapMmio(obs, kSpmiObsBase, kSpmiObsSize)) {
        IOLog("NabuUsb: stage4 failed to map SPMI arbiter, continuing fail-open\n");
        core.release();
        cnfg.release();
        obs.release();
        return;
    }

    uint32_t apidCount = rd32(core, 0x0004u) & 0x7ffu;
    if (apidCount > 512u) apidCount = 512u;

    int foundApid = -1;
    uint32_t foundOwner = 0xffu;
    int typecApid = -1;
    uint32_t typecOwner = 0xffu;
    for (uint32_t apid = 0; apid < apidCount; ++apid) {
        const uint32_t mapOff = 0x900u + 4u * apid;
        if (mapOff >= kSpmiCoreSize) break;
        const uint32_t regval = rd32(core, mapOff);
        if (!regval) continue;
        const uint16_t ppid = static_cast<uint16_t>((regval >> 8) & 0xfffu);
        const uint32_t owner = rd32(cnfg, 0x700u + 4u * apid) & 0x7u;
        if (ppid == kOtgPpid && (foundApid < 0 || owner == 0u)) {
            foundApid = static_cast<int>(apid);
            foundOwner = owner;
        } else if (ppid == kTypecPpid && (typecApid < 0 || owner == 0u)) {
            typecApid = static_cast<int>(apid);
            typecOwner = owner;
        }
    }

    if (vbusMode == 2u) {
        // Autonomous Type-C DRP mode: PM8150B detects both chargers (Rp) and peripherals (Rd).
        // Clear OTG_EN_SRC_CFG bit 1 (SW control of OTG_EN), set TYPEC_MODE_CFG_REG (0x1544) = 0x00 (DRP),
        // and dynamically toggle OTG_EN (0x1140) in the 500 ms worker loop.
        if (foundApid >= 0 && foundOwner == 0u && typecApid >= 0) {
            const uint16_t otgApid = static_cast<uint16_t>(foundApid);
            const uint16_t tapid = static_cast<uint16_t>(typecApid);
            if (mapMmio(gDrpOtgRw, kSpmiChnlsBase + 0x10000ull * static_cast<uint64_t>(otgApid), 0x10000ull)) {
                uint8_t srcCfg = 0, srcAfter = 0;
                if (spmiReadByteV5(obs, otgApid, 0x53u, srcCfg)) {
                    (void)spmiWriteByteV5(gDrpOtgRw, 0x53u, static_cast<uint8_t>(srcCfg & ~(1u << 1)));
                    (void)spmiReadByteV5(obs, otgApid, 0x53u, srcAfter);
                }
                uint8_t modeBefore = 0, modeAfter = 0;
                (void)spmiReadByteV5(obs, tapid, 0x44u, modeBefore);
                bool tok = false;
                if (typecOwner == 0u &&
                    mapMmio(rwCh, kSpmiChnlsBase + 0x10000ull * static_cast<uint64_t>(tapid), 0x10000ull)) {
                    tok = spmiWriteByteV5(rwCh, 0x44u, 0x01u);  // TYPEC_DISABLE_CMD
                    IODelay(200);
                    tok = tok && spmiWriteByteV5(rwCh, 0x44u, 0x00u);  // Autonomous DRP
                    (void)spmiReadByteV5(obs, tapid, 0x44u, modeAfter);
                    rwCh.release();
                }
                gDrpObs = obs;
                obs.map = nullptr;
                obs.va = nullptr;
                gDrpOtgApid = otgApid;
                gDrpTypecApid = tapid;
                gDrpActive = true;
                IOLog("NabuUsb: stage4 PM8150B DRP auto-role otgApid=%u typecApid=%u 0x1153:0x%02x->0x%02x 0x1544:0x%02x->0x%02x(%u)\n",
                      otgApid, tapid, srcCfg, srcAfter, modeBefore, modeAfter, tok ? 1u : 0u);
                pollTypecDrp();
            }
        } else {
            IOLog("NabuUsb: stage4 DRP unavailable (otgApid=%d owner=%u typecApid=%d), continuing fail-open\n",
                  foundApid, foundOwner, typecApid);
        }
        rwCh.release();
        obs.release();
        cnfg.release();
        core.release();
        return;
    }

    if (foundApid < 0) {
        IOLog("NabuUsb: stage4 SPMI PPID 0x%03x not found (apids=%u), continuing\n", kOtgPpid, apidCount);
    } else if (foundOwner != 0u) {
        IOLog("NabuUsb: stage4 SPMI PPID 0x%03x apid=%d owner=%u (!= APPS EE0), continuing fail-open\n",
              kOtgPpid, foundApid, foundOwner);
    } else if (!mapMmio(rwCh, kSpmiChnlsBase + 0x10000ull * static_cast<uint64_t>(foundApid), 0x10000ull)) {
        IOLog("NabuUsb: stage4 failed to map SPMI RW channel apid=%d, continuing\n", foundApid);
    } else {
        uint8_t srcCfg = 0, otgEn = 0;
        const uint16_t apid = static_cast<uint16_t>(foundApid);
        bool ok1 = spmiReadByteV5(obs, apid, 0x53u, srcCfg);
        bool ok2 = ok1 && spmiWriteByteV5(rwCh, 0x53u, static_cast<uint8_t>(srcCfg & ~(1u << 1)));
        bool ok3 = spmiReadByteV5(obs, apid, 0x40u, otgEn);
        bool ok4 = ok3 && spmiWriteByteV5(rwCh, 0x40u, static_cast<uint8_t>(otgEn | 1u));
        uint8_t srcAfter = 0, otgAfter = 0;
        (void)spmiReadByteV5(obs, apid, 0x53u, srcAfter);
        (void)spmiReadByteV5(obs, apid, 0x40u, otgAfter);
        IOLog("NabuUsb: stage4 PM8150B OTG VBUS apid=%u 0x1153:0x%02x->0x%02x(%u) 0x1140:0x%02x->0x%02x(%u)\n",
              apid, srcCfg, srcAfter, ok2 ? 1u : 0u, otgEn, otgAfter, ok4 ? 1u : 0u);
    }
    rwCh.release();

    // Also configure PM8150B Type-C peripheral (0x1500, PPID 0x215) to EN_SRC_ONLY (Rp on CC1/CC2)
    // so USB-C hubs/adapters/keyboards recognize Host/DFP after unplugging from host PC (fail-open).
    if (typecApid >= 0) {
        const uint16_t tapid = static_cast<uint16_t>(typecApid);
        uint8_t miscBefore = 0, modeBefore = 0, modeAfter = 0;
        (void)spmiReadByteV5(obs, tapid, 0x0bu, miscBefore);
        (void)spmiReadByteV5(obs, tapid, 0x44u, modeBefore);
        bool tok = false;
        if (typecOwner == 0u &&
            mapMmio(rwCh, kSpmiChnlsBase + 0x10000ull * static_cast<uint64_t>(tapid), 0x10000ull)) {
            tok = spmiWriteByteV5(rwCh, 0x44u, 0x01u);  // TYPEC_DISABLE_CMD
            IODelay(200);
            tok = tok && spmiWriteByteV5(rwCh, 0x44u, 0x04u);  // EN_SRC_ONLY (Source Rp)
            (void)spmiReadByteV5(obs, tapid, 0x44u, modeAfter);
            rwCh.release();
        }
        IOLog("NabuUsb: stage4 PM8150B TYPEC apid=%u owner=%u 0x150b=0x%02x 0x1544:0x%02x->0x%02x(%u)\n",
              tapid, typecOwner, miscBefore, modeBefore, modeAfter, tok ? 1u : 0u);
    }

    rwCh.release();
    obs.release();
    cnfg.release();
    core.release();
}

}  // namespace

// ---------------------------------------------------------------------------
// Stage 5: Provider Nub (IOPlatformDevice) + NabuUsbXhci : AppleUSBXHCI
// ---------------------------------------------------------------------------
class NabuUsbNub;
static NabuUsbNub *volatile gActiveNub = nullptr;
static bool gSpiAttached = false;

class NabuUsbNub : public IOPlatformDevice {
    OSDeclareDefaultStructors(NabuUsbNub)
    IOInterruptAction action = nullptr;
    OSObject *target = nullptr;
    void *refcon = nullptr;
    bool enabled = false;

    static void primaryIrq(void *) {
        NabuUsbNub *self = gActiveNub;
        __atomic_fetch_add(&gUsbIrqCount, 1u, __ATOMIC_RELAXED);
        if (self && self->action) {
            self->action(self->target, self->refcon, self, 0);
        }
    }

    void syncMask() {
        if (gActiveNub == this && &armcpu_spi_mask) {
            armcpu_spi_mask(kUsbIrqIntid, !enabled);
        }
    }

public:
    static void setActive(NabuUsbNub *nub) {
        if (&armcpu_spi_mask) armcpu_spi_mask(kUsbIrqIntid, true);
        gActiveNub = nub;
        __asm__ volatile("dmb ish" ::: "memory");
        if (nub) nub->syncMask();
    }

    IOReturn getInterruptType(int source, int *type) override {
        if (source != 0 || !type) return kIOReturnNoInterrupt;
        *type = kIOInterruptTypeLevel;
        return kIOReturnSuccess;
    }

    IOReturn registerInterrupt(int source, OSObject *owner, IOInterruptAction handler, void *context) override {
        if (source != 0 || !handler) return kIOReturnNoInterrupt;
        if (action) return kIOReturnNoResources;
        if (!&armcpu_spi_attach || !&armcpu_spi_mask) return kIOReturnUnsupported;
        target = owner;
        refcon = context;
        action = handler;
        enabled = false;
        __asm__ volatile("dmb ish" ::: "memory");
        if (!gSpiAttached) {
            if (armcpu_spi_attach(kUsbIrqIntid, false, primaryIrq, nullptr, nullptr, nullptr) != kIOReturnSuccess) {
                action = nullptr;
                return kIOReturnNoResources;
            }
            gSpiAttached = true;
        }
        syncMask();
        return kIOReturnSuccess;
    }

    IOReturn unregisterInterrupt(int source) override {
        if (source != 0) return kIOReturnNoInterrupt;
        enabled = false;
        syncMask();
        action = nullptr;
        target = nullptr;
        refcon = nullptr;
        return kIOReturnSuccess;
    }

    IOReturn enableInterrupt(int source) override {
        if (source != 0) return kIOReturnNoInterrupt;
        enabled = true;
        syncMask();
        return kIOReturnSuccess;
    }

    bool isIrqEnabled() const { return enabled; }

    IOReturn disableInterrupt(int source) override {
        if (source != 0) return kIOReturnNoInterrupt;
        enabled = false;
        syncMask();
        return kIOReturnSuccess;
    }
};

OSDefineMetaClassAndStructors(NabuUsbNub, IOPlatformDevice)

class NabuUsbXhci : public AppleUSBXHCI {
    OSDeclareDefaultStructors(NabuUsbXhci)
#if defined(QCOM_DWC3_HAS_XHCI_INTR_HOOKS)
    IOTimerEventSource *secondaryTimer = nullptr;
    IOFilterInterruptEventSource *secondaryIsoSource = nullptr;
    uint64_t lastActivityAbs = 0;
    uint64_t idleWindowAbs = 0;
    volatile uint32_t secAttached = 0;

    bool isControllerActive() {
        if (getPowerState() == 3) return true;
        if (!__atomic_load_n(&gHostPowerForced, __ATOMIC_ACQUIRE) || !gXhciRegs.va) return false;
        const uint32_t capLen = gXhciRegs.va[0] & 0xffu;
        if (capLen < 0x20u || capLen > 0x100u || (capLen & 3u)) return false;
        const volatile uint32_t *op = gXhciRegs.va + capLen / 4;
        return ((op[0] & 1u) != 0u) && ((op[1] & 1u) == 0u);
    }

    static bool secondaryIsoFilter(OSObject *owner, IOFilterInterruptEventSource *) {
        auto *host = static_cast<NabuUsbXhci *>(owner);
        if (!host || host->isInactive() || !gHostRoleActive || !gXhciRegs.va || !host->isControllerActive()) {
            return false;
        }
        return false;
    }

    static void secondaryIsoAction(OSObject *owner, IOInterruptEventSource *source, int count) {
        auto *host = static_cast<NabuUsbXhci *>(owner);
        if (!host || host->isInactive() || !gHostRoleActive || !gXhciRegs.va || !host->isControllerActive()) {
            return;
        }
        host->AppleUSBXHCI::isochronousInterrupt(source, count);
    }

    static void secondaryTimerAction(OSObject *owner, IOTimerEventSource *timer) {
        auto *host = static_cast<NabuUsbXhci *>(owner);
        if (!host || host->isInactive() || !__atomic_load_n(&host->secAttached, __ATOMIC_ACQUIRE)) return;
        bool progress = false;
        if (gXhciRegs.va && gHostRoleActive && host->isControllerActive()) {
            progress = host->serviceSecondaryInterrupts();
        }
        if (!host->isInactive() && __atomic_load_n(&host->secAttached, __ATOMIC_ACQUIRE) && timer) {
            const uint64_t now = mach_absolute_time();
            if (progress) host->lastActivityAbs = now;
            const uint64_t dbAbs = __atomic_load_n(&gXhciLastDbAbs, __ATOMIC_ACQUIRE);
            const uint64_t latest = dbAbs > host->lastActivityAbs ? dbAbs : host->lastActivityAbs;
            const bool fast = latest != 0ull && now >= latest && (now - latest) < host->idleWindowAbs;
            if (fast) timer->setTimeoutUS(100);
            else timer->setTimeoutMS(4);
        }
    }

    bool serviceSecondaryInterrupts() {
        const volatile uint32_t *regs = gXhciRegs.va;
        if (!regs || !gHostRoleActive) return false;
        __atomic_fetch_add(&gSecPolls, 1u, __ATOMIC_RELAXED);
        const uint32_t runtimeOffset = regs[0x18 / 4] & ~31u;
        const uint32_t count = (regs[1] >> 8) & 0x7ffu;
        if (runtimeOffset < 0x20u || runtimeOffset > 0x8000u - 0x80u || count < 2u) return false;
        const volatile uint32_t *normal = regs + (runtimeOffset + 0x40u) / 4;
        const volatile uint32_t *iso = regs + (runtimeOffset + 0x60u) / 4;
        const bool normalReady = (normal[2] & 0xffffu) != 0u;
        const bool isoReady = count > 2u && (iso[2] & 0xffffu) != 0u;
        const uint64_t normalBefore = normalReady ? readReg64LoHi(normal + 6) : 0ull;
        const uint64_t isoBefore = isoReady ? readReg64LoHi(iso + 6) : 0ull;

        if (isoReady && secondaryIsoSource) {
            secondaryIsoFilter(this, secondaryIsoSource);
            secondaryIsoAction(this, secondaryIsoSource, 0);
        }
        if (normalReady) {
            uint64_t passBefore = normalBefore;
            for (uint32_t pass = 0; pass < 16u; ++pass) {
                AppleUSBXHCI::ioInterrupt(nullptr, 0);
                const uint64_t passAfter = readReg64LoHi(normal + 6);
                if (!((passBefore ^ passAfter) & ~15ull) && !(normal[0] & 1u)) break;
                passBefore = passAfter;
            }
        }
        const uint64_t normalAfter = normalReady ? readReg64LoHi(normal + 6) : 0ull;
        const uint64_t isoAfter = isoReady ? readReg64LoHi(iso + 6) : 0ull;
        const bool moved = (((normalBefore ^ normalAfter) & ~15ull) != 0ull) ||
                           (((isoBefore ^ isoAfter) & ~15ull) != 0ull);
        if (moved) __atomic_fetch_add(&gSecProgress, 1u, __ATOMIC_RELAXED);
        return moved;
    }
#endif

public:
#if defined(QCOM_DWC3_HAS_XHCI_INTR_HOOKS)
    bool start(IOService *provider) override {
        if (!AppleUSBXHCI::start(provider)) return false;
        nanoseconds_to_absolutetime(20000000ULL, &idleWindowAbs);
        lastActivityAbs = mach_absolute_time();
        IOWorkLoop *loop = getWorkLoop();
        secondaryIsoSource = IOFilterInterruptEventSource::filterInterruptEventSource(
            this, secondaryIsoAction, secondaryIsoFilter, nullptr, 2);
        secondaryTimer = IOTimerEventSource::timerEventSource(this, secondaryTimerAction);
        if (!loop || !secondaryIsoSource || !secondaryTimer ||
            loop->addEventSource(secondaryIsoSource) != kIOReturnSuccess ||
            loop->addEventSource(secondaryTimer) != kIOReturnSuccess) {
            if (secondaryTimer && secondaryTimer->getWorkLoop()) {
                secondaryTimer->getWorkLoop()->removeEventSource(secondaryTimer);
            }
            if (secondaryIsoSource && secondaryIsoSource->getWorkLoop()) {
                secondaryIsoSource->getWorkLoop()->removeEventSource(secondaryIsoSource);
            }
            OSSafeReleaseNULL(secondaryTimer);
            OSSafeReleaseNULL(secondaryIsoSource);
            __atomic_store_n(&secAttached, 0u, __ATOMIC_RELEASE);
            AppleUSBXHCI::stop(provider);
            return false;
        }
        __atomic_store_n(&secAttached, 1u, __ATOMIC_RELEASE);
        secondaryTimer->setTimeoutMS(4);
        return true;
    }

    void stop(IOService *provider) override {
        __atomic_store_n(&secAttached, 0u, __ATOMIC_RELEASE);
        if (secondaryTimer) {
            secondaryTimer->disable();
            secondaryTimer->cancelTimeout();
            if (IOWorkLoop *loop = secondaryTimer->getWorkLoop()) loop->removeEventSource(secondaryTimer);
            OSSafeReleaseNULL(secondaryTimer);
        }
        if (secondaryIsoSource) {
            secondaryIsoSource->disable();
            if (IOWorkLoop *loop = secondaryIsoSource->getWorkLoop()) loop->removeEventSource(secondaryIsoSource);
            OSSafeReleaseNULL(secondaryIsoSource);
        }
        AppleUSBXHCI::stop(provider);
    }

    IOReturn ringDoorbell(uint32_t slot, uint32_t target) override {
        if (slot != 0u && !platformPowerTree() && gXhciRegs.va) {
            const uint32_t capLen = gXhciRegs.va[0] & 0xffu;
            if (capLen >= 0x20u && capLen <= 0x100u && !(capLen & 3u)) {
                volatile uint32_t *op = gXhciRegs.va + capLen / 4;
                const uint32_t p1 = op[0x400 / 4];
                const uint32_t p2 = op[0x410 / 4];
                if (((p1 & 3u) == 3u) && (((p1 >> 5) & 0xfu) == 3u)) {
                    op[0x400 / 4] = (p1 & 0x0e00c200u) | (1u << 16);
                    barrier();
                    IODelay(200);
                }
                if (((p2 & 3u) == 3u) && (((p2 >> 5) & 0xfu) == 3u)) {
                    op[0x410 / 4] = (p2 & 0x0e00c200u) | (1u << 16);
                    barrier();
                    IODelay(200);
                }
            }
        }
        __asm__ volatile("dmb oshst" ::: "memory");
        const IOReturn result = AppleUSBXHCI::ringDoorbell(slot, target);
        if (result == kIOReturnSuccess && gXhciRegs.va) {
            const uint32_t base = gXhciRegs.va[0x14 / 4] & ~3u;
            const uint32_t slots = gXhciRegs.va[1] & 0xffu;
            if (slot <= slots && base >= 0x20u && base <= 0x7ffcu - slot * 4u) {
                (void)gXhciRegs.va[base / 4 + slot];
            }
            __atomic_store_n(&gXhciLastDbAbs, mach_absolute_time(), __ATOMIC_RELEASE);
        }
        return result;
    }
#endif

    uint32_t XHCI_DESIRED_POWER() override { return 3u; }

#if defined(XHCI_READ32)
    uint32_t XHCI_READ32(void *base, uint32_t offset) override {
        volatile uint32_t *at = reinterpret_cast<volatile uint32_t *>(static_cast<uint8_t *>(base) + offset);
        return *at;
    }
#endif

    uint64_t XHCI_READ64(void *base, uint32_t offset) override {
        volatile uint32_t *at = reinterpret_cast<volatile uint32_t *>(static_cast<uint8_t *>(base) + offset);
        const uint64_t low = at[0];
        return low | (static_cast<uint64_t>(at[1]) << 32);
    }

#if defined(XHCI_WRITE32)
    void XHCI_WRITE32(void *base, uint32_t offset, uint32_t value) override {
        volatile uint32_t *at = reinterpret_cast<volatile uint32_t *>(static_cast<uint8_t *>(base) + offset);
        const uint32_t rel = (static_cast<uint32_t>(reinterpret_cast<uintptr_t>(base)) + offset) & 0x3fffu;
        uint32_t finalVal = value;
        // Guard against idle U3 port suspend when no platform power tree is present
        if (!platformPowerTree() && (rel == 0x420u || rel == 0x430u)) {
            const uint32_t oldVal = *at;
            const bool activeConn = (oldVal & 3u) == 3u;
            const bool reqU3 = ((value & (1u << 9)) != 0u) && ((value & (1u << 16)) != 0u) &&
                               (((value >> 5) & 0xfu) == 3u);
            if (activeConn && reqU3) {
                finalVal = value & ~(1u << 16);
            }
        }
        *at = finalVal;
        barrier();
    }
#endif

    void XHCI_WRITE64(void *base, uint32_t offset, uint64_t value) override {
        // DWC3 write-64-hi-lo-quirk: write high 32 bits before low 32 bits.
        volatile uint32_t *at = reinterpret_cast<volatile uint32_t *>(static_cast<uint8_t *>(base) + offset);
        at[1] = static_cast<uint32_t>(value >> 32);
        barrier();
        at[0] = static_cast<uint32_t>(value);
        barrier();
    }
};

OSDefineMetaClassAndStructors(NabuUsbXhci, AppleUSBXHCI)

namespace {

constexpr const char *kNabuPmForcedKey = "nabu-usb-pm-forced";

static bool attachNubPower(NabuUsbNub *nub) {
    static IOPMPowerState kStates[2] = {
        {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
        {1, kIOPMDeviceUsable | kIOPMPowerOn, kIOPMPowerOn, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    };
    if (!nub) return false;
    IOPMrootDomain *root = nullptr;
    for (unsigned tries = 0; tries < 40 && !root; ++tries) {
        root = IOService::getPMRootDomain();
        if (!root) IOSleep(100);
    }
    IOService *pmParent = root ? static_cast<IOService *>(root) : IOService::getPlatform();
    if (!pmParent) return false;
    nub->PMinit();
    pmParent->joinPMtree(nub);
    if (nub->registerPowerDriver(nub, kStates, 2) == kIOReturnSuccess) {
        nub->makeUsable();
        nub->changePowerStateTo(1);
        nub->changePowerStateToPriv(1);
        for (unsigned w = 0; w < 20 && nub->getPowerState() < 1; ++w) IOSleep(10);
    }
    return root != nullptr;
}

static void walkHostTreePower(IOService *parent, unsigned depth) {
    if (!parent || depth > 16u) return;
    OSIterator *it = parent->getChildIterator(gIOServicePlane);
    if (!it) return;
    while (OSObject *obj = it->getNextObject()) {
        IOService *svc = OSDynamicCast(IOService, obj);
        if (!svc || svc->isInactive() || svc->metaCast("IOUserClient")) continue;
        const bool hasPm = (svc->getProperty("IOPowerManagement") != nullptr);
        if (svc->metaCast("AppleUSBHostPort")) {
            if (hasPm && (!svc->getProperty(kNabuPmForcedKey) || svc->getPowerState() < 3)) {
                svc->makeUsable();
                (void)svc->changePowerStateTo(3);
                (void)svc->changePowerStateToPriv(3);
                if (!svc->getProperty(kNabuPmForcedKey)) {
                    if (svc->getPowerState() < 3) {
                        (void)svc->powerStateWillChangeTo(kIOPMPowerOn, 3, svc);
                        (void)svc->setPowerState(3, svc);
                        (void)svc->powerStateDidChangeTo(kIOPMPowerOn, 3, svc);
                    }
                    svc->setProperty(kNabuPmForcedKey, kOSBooleanTrue);
                }
            }
        } else if (svc->metaCast("IOUSBHostDevice")) {
            if (hasPm && svc->getPowerState() < 2) {
                svc->makeUsable();
                (void)svc->changePowerStateTo(2);
                (void)svc->changePowerStateToPriv(2);
                if (!svc->getProperty(kNabuPmForcedKey)) {
                    (void)svc->powerStateDidChangeTo(kIOPMPowerOn, 3, parent);
                    (void)svc->setPowerState(2, svc);
                    svc->setProperty(kNabuPmForcedKey, kOSBooleanTrue);
                }
            }
        } else if (svc->metaCast("AppleUSBHub") || svc->metaCast("AppleUSBHostHub")) {
            if (hasPm) {
                const unsigned long targetPs = svc->maxCapabilityForDomainState(kIOPMPowerOn);
                if (targetPs > 0 && svc->getPowerState() < targetPs) {
                    svc->makeUsable();
                    (void)svc->changePowerStateTo(targetPs);
                    (void)svc->changePowerStateToPriv(targetPs);
                    if (!svc->getProperty(kNabuPmForcedKey)) {
                        (void)svc->powerStateWillChangeTo(kIOPMPowerOn, targetPs, svc);
                        (void)svc->setPowerState(targetPs, svc);
                        (void)svc->powerStateDidChangeTo(kIOPMPowerOn, targetPs, svc);
                        svc->setProperty(kNabuPmForcedKey, kOSBooleanTrue);
                    }
                }
            }
        } else if (hasPm && !svc->getProperty(kNabuPmForcedKey)) {
            const unsigned long targetPs = svc->maxCapabilityForDomainState(kIOPMPowerOn);
            if (targetPs > 0 && svc->getPowerState() < targetPs) {
                svc->makeUsable();
                (void)svc->changePowerStateTo(targetPs);
                (void)svc->changePowerStateToPriv(targetPs);
                (void)svc->powerStateWillChangeTo(kIOPMPowerOn, targetPs, svc);
                (void)svc->setPowerState(targetPs, svc);
                (void)svc->powerStateDidChangeTo(kIOPMPowerOn, targetPs, svc);
            }
            svc->setProperty(kNabuPmForcedKey, kOSBooleanTrue);
        }
        walkHostTreePower(svc, depth + 1u);
    }
    it->release();
}

static NabuUsbNub *volatile gHostNub = nullptr;
static NabuUsbXhci *volatile gHostController = nullptr;

void worker(void *, wait_result_t) {
    IOSleep(2500);
    IOLog("NabuUsb: bring-up start (SM8150 DWC3 Host)\n");

    MmioRegion gcc;
    if (!stage1GccClocks(gcc)) {
        gcc.release();
        nabu_usb_state = -1;
        thread_terminate(current_thread());
    }

    if (!stage2SmmuIdentity()) {
        gcc.release();
        nabu_usb_state = -2;
        thread_terminate(current_thread());
    }

    if (!stage3PhyAndDwc3(gcc)) {
        gcc.release();
        nabu_usb_state = -3;
        thread_terminate(current_thread());
    }
    gcc.release();

    // Stage 4: PM8150B 5V OTG VBUS boost (fail-open)
    stage4PmicOtgVbus();

    // Map persistent xHCI register window for secondary interrupter polling & diagnostics
    if (!mapMmio(gXhciRegs, kDwc3Base, kXhciWindowSize)) {
        IOLog("NabuUsb: stage5 failed to map xHCI MMIO 0x%llx\n", kDwc3Base);
        nabu_usb_state = -4;
        thread_terminate(current_thread());
    }

    // Stage 5: Load AppleUSBXHCI kext & register NabuUsbNub / NabuUsbXhci metaclasses
    const OSReturn loaded = OSKextLoadKextWithIdentifier("com.apple.driver.usb.AppleUSBXHCI");
    if (loaded != kOSReturnSuccess && loaded != kOSKextReturnStartStopError) {
        IOLog("NabuUsb: stage5 AppleUSBXHCI kext load failed (0x%x)\n", static_cast<unsigned>(loaded));
        nabu_usb_state = -5;
        thread_terminate(current_thread());
    }

    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        IOLog("NabuUsb: stage5 preModLoad failed\n");
        nabu_usb_state = -6;
        thread_terminate(current_thread());
    }
    nabu_usb_static_init();
    if (OSMetaClass::postModLoad(handle)) {
        IOLog("NabuUsb: stage5 postModLoad failed\n");
        nabu_usb_state = -7;
        thread_terminate(current_thread());
    }

    IOService *platform = IOService::getPlatform();
    NabuUsbNub *nub = OSTypeAlloc(NabuUsbNub);
    IODeviceMemory *range = IODeviceMemory::withRange(kDwc3Base, kXhciWindowSize);
    const OSObject *rangeObj = range;
    OSArray *ranges = range ? OSArray::withObjects(&rangeObj, 1) : nullptr;
    OSData *zero = OSData::withBytes("\0\0\0\0", 4);
    bool started = false;

    if (platform && nub && nub->init(nullptr) && ranges && zero) {
        nub->setDeviceMemory(ranges);
        nub->setName("usb-host0");
        nub->setProperty("bus-number", zero);
        nub->setProperty("IOPlatformMapperPresent", kOSBooleanFalse);
        nub->setProperty("kUSBWakeExtraCurrentLimit", 1000ULL, 32);

        if (nub->attach(platform)) {
            const bool pmRootJoined = attachNubPower(nub);
            IOLog("NabuUsb: stage5 nub PM pmRoot=%u pmTree=%u nubPs=%u\n",
                  pmRootJoined ? 1u : 0u, platformPowerTree() ? 1u : 0u,
                  static_cast<unsigned int>(nub->getPowerState()));
            nub->registerService();
            NabuUsbNub::setActive(nub);
            __atomic_store_n(&gHostRoleActive, true, __ATOMIC_RELEASE);

            NabuUsbXhci *host = OSTypeAlloc(NabuUsbXhci);
            if (host && host->init(nullptr) && host->attach(nub)) {
                started = host->start(nub);
                if (!started) {
                    host->detach(nub);
                } else {
                    host->retain();
                    gHostController = host;
                    gHostNub = nub;
                    host->makeUsable();
                    (void)host->changePowerStateTo(3);
                    (void)host->changePowerStateToPriv(3);
                    for (unsigned w = 0; w < 50 && host->getPowerState() < 3; ++w) IOSleep(10);
                    if (host->getPowerState() < 3) {
                        (void)host->powerStateWillChangeTo(kIOPMPowerOn, 3, host);
                        (void)host->setPowerState(3, host);
                        (void)host->powerStateDidChangeTo(kIOPMPowerOn, 3, host);
                        __atomic_store_n(&gHostPowerForced, true, __ATOMIC_RELEASE);
                    }
                    IOSleep(100);
                    if (!platformPowerTree()) walkHostTreePower(host, 0);
                }
            }
            OSSafeReleaseNULL(host);
        }
    }

    OSSafeReleaseNULL(ranges);
    OSSafeReleaseNULL(range);
    OSSafeReleaseNULL(zero);

    if (!started) {
        __atomic_store_n(&gHostRoleActive, false, __ATOMIC_RELEASE);
        NabuUsbNub::setActive(nullptr);
        if (nub) {
            nub->terminate(kIOServiceSynchronous);
            nub->PMstop();
            nub->release();
        }
        nabu_usb_state = -8;
        IOLog("NabuUsb: stage5 NabuUsbXhci start failed\n");
        thread_terminate(current_thread());
    }

    const uint32_t capLen = gXhciRegs.va[0] & 0xffu;
    const volatile uint32_t *op = gXhciRegs.va + capLen / 4;
    const uint32_t usbcmd = op[0];
    const uint32_t usbsts = op[1];
    const uint32_t portsc0 = op[0x400 / 4];
    const uint32_t portsc1 = op[0x410 / 4];
    nabu_usb_state = 1;
    IOLog("NabuUsb: xhci started USBCMD=0x%x USBSTS=0x%x PORTSC0=0x%x PORTSC1=0x%x ps=%u irqs=%u\n",
          usbcmd, usbsts, portsc0, portsc1, static_cast<unsigned int>(gHostController->getPowerState()), gUsbIrqCount);

    // Lightweight periodic host-tree power keepalive & Type-C DRP role monitor (silent in steady state)
    for (;;) {
        IOSleep(500);
        if (!gHostController || gHostController->isInactive()) break;
        if (gDrpActive) pollTypecDrp();
        if (!platformPowerTree()) walkHostTreePower(gHostController, 0);
    }
    thread_terminate(current_thread());
}

}  // namespace

extern "C" void nabu_usb_cdc_log_start(void);

extern "C" void nabu_usb_probe(void) {
    // Never start the xHCI worker or drive VBUS in diagnostic device mode.
    unsigned capture = 0;
    if (PE_parse_boot_argn("nabu-usb-cdc-log", &capture, sizeof capture) && capture == 1) {
        unsigned host = 0, vbus = 0;
        PE_parse_boot_argn("nabu-usb", &host, sizeof host);
        PE_parse_boot_argn("nabu-usb-vbus", &vbus, sizeof vbus);
        if (host || vbus) {
            IOLog("NabuUsb: conflicting USB roles, refusing controller access\n");
            return;
        }
        nabu_usb_cdc_log_start();
        return;
    }
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("nabu-usb", &enabled, sizeof enabled) || enabled != 1u) return;
    thread_t thread = nullptr;
    if (kernel_thread_start(worker, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
}
