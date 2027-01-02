// SPDX-License-Identifier: BSD-2-Clause-Patent
// SM8150 (Xiaomi Pad 5 / nabu) DPU 5.0 Hardware VBlank IRQ (GIC SPI 83 / INTID 115)
// and Auto-Discovering Double-Buffered Hardware Page-Flip for nabu-rotate=270.
//
// All register offsets verified against Linux 6.18.39 sm8150.dtsi, dpu_5_0_sm8150.h,
// dpu_hwio.h, dpu_hw_ctl.c, and dpu_hw_sspp.c.
// Strictly fail-safe: any failure cleanly falls back to software timer vsync / UEFI GOP 0x9c000000.

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include "NabuPerf.h"
#include <kern/task.h>
#include <kern/thread_call.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>

extern "C" int armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *),
                                 void *ctx, uint32_t *outCpu, uint64_t *outAffinity) __attribute__((weak_import));
extern "C" volatile uint32_t native_ufs_dpu_state __attribute__((weak_import));
extern "C" uint32_t native_ufs_dpu_map(unsigned slot, const uint64_t *pages, unsigned count) __attribute__((weak_import));
extern "C" uint32_t native_ufs_dpu_live(unsigned reg) __attribute__((weak_import));

namespace {

// ---- SM8150 MDSS / DPU 5.0 Hardware Constants ----
constexpr uint64_t kMdssPhysBase          = 0x0ae00000ULL;
constexpr uint64_t kMdssPhysSize          = 0x1000ULL;
constexpr uint64_t kMdpPhysBase           = 0x0ae01000ULL;
constexpr uint64_t kMdpPhysSize           = 0x8f000ULL;
constexpr uint64_t kVbifPhysBase          = 0x0aeb0000ULL;
constexpr uint64_t kVbifPhysSize          = 0x3000ULL;

constexpr uint32_t kMdssGicIntid          = 32u + 83u;  // GIC_SPI 83 -> INTID 115
constexpr uint32_t kMdssHwIntrStatus      = 0x010u;
constexpr uint32_t kMdssIntrMdpBit        = 1u << 0;

constexpr uint32_t kMdpIntrEn             = 0x010u;
constexpr uint32_t kMdpIntrStatus         = 0x014u;
constexpr uint32_t kMdpIntrClear          = 0x018u;
constexpr uint32_t kMdpIrqIntf1Underrun   = 1u << 26;   // INTF_1 (DSI0) UNDERRUN
constexpr uint32_t kMdpIrqIntf1Vsync      = 1u << 27;   // INTF_1 (DSI0) VSYNC
constexpr uint32_t kMdpIrqIntf2Underrun   = 1u << 28;   // INTF_2 (DSI1) UNDERRUN
constexpr uint32_t kMdpIrqIntf2Vsync      = 1u << 29;   // INTF_2 (DSI1) VSYNC

constexpr uint32_t kIntf1Base             = 0x6a800u;
constexpr uint32_t kIntf2Base             = 0x6b000u;
constexpr uint32_t kIntfTimingEn          = 0x000u;
constexpr uint32_t kIntfFrameCount        = 0x0acu;
constexpr uint32_t kIntfLineCount         = 0x0b0u;

// SM8150 SSPP registers (dpu_hw_sspp.c)
constexpr uint32_t kSsppSrcSize           = 0x00u;
constexpr uint32_t kSsppSrcXy             = 0x08u;
constexpr uint32_t kSsppOutSize           = 0x0cu;
constexpr uint32_t kSsppOutXy             = 0x10u;
constexpr uint32_t kSsppSrc0Addr          = 0x14u;
constexpr uint32_t kSsppSrc1Addr          = 0x18u;
constexpr uint32_t kSsppSrc2Addr          = 0x1cu;
constexpr uint32_t kSsppSrc3Addr          = 0x20u;
constexpr uint32_t kSsppSrcYstride0       = 0x24u;
constexpr uint32_t kSsppSrcYstride1       = 0x28u;
constexpr uint32_t kSsppSrcFormat         = 0x30u;
constexpr uint32_t kSsppSrcUnpackPattern  = 0x34u;
constexpr uint32_t kSsppSrcOpMode         = 0x38u;
constexpr uint32_t kSsppExclRecCtl        = 0x40u;
constexpr uint32_t kSsppUbwcStaticCtrl    = 0x44u;
constexpr uint32_t kSsppFetchConfig       = 0x48u;
constexpr uint32_t kSsppDangerLut         = 0x60u;
constexpr uint32_t kSsppSafeLut           = 0x64u;
constexpr uint32_t kSsppQosCtrl           = 0x6cu;
constexpr uint32_t kSsppCreqLut0          = 0x74u;
constexpr uint32_t kSsppCreqLut1          = 0x78u;
constexpr uint32_t kSsppDecimationConfig  = 0xb4u;
constexpr uint32_t kSsppSwPixExtC0Lr      = 0x100u;
constexpr uint32_t kSsppSwPixExtC0Tb      = 0x104u;
constexpr uint32_t kSsppSwPixExtC0ReqPx   = 0x108u;
constexpr uint32_t kSsppSwPixExtC1C2Lr    = 0x110u;
constexpr uint32_t kSsppSwPixExtC1C2Tb    = 0x114u;
constexpr uint32_t kSsppSwPixExtC1C2ReqPx = 0x118u;
constexpr uint32_t kSsppSwPixExtC3Lr      = 0x120u;
constexpr uint32_t kSsppSwPixExtC3Tb      = 0x124u;
constexpr uint32_t kSsppSwPixExtC3ReqPx   = 0x128u;
constexpr uint32_t kSsppTrafficShaper     = 0x130u;
constexpr uint32_t kSsppCdpCntl           = 0x134u;
constexpr uint32_t kSsppUbwcErrorStatus   = 0x138u;
constexpr uint32_t kSsppMultirectOpMode   = 0x170u;

constexpr uint32_t kSsppOpModePeOverride  = 1u << 31;  // MDSS_MDP_OP_PE_OVERRIDE
constexpr uint32_t kSsppFetchConfigReset  = 0x00000087u;
constexpr uint32_t kSm8150DangerLutLinear = 0x0000000fu; // sm8150_perf_data.danger_lut_tbl[0]
constexpr uint32_t kSm8150SafeLutLinear   = 0x0000fff8u; // sm8150_perf_data.safe_lut_tbl[0]
constexpr uint32_t kSm8150CreqLut0Linear  = 0x22223357u; // sm8150_qos_linear low 32
constexpr uint32_t kSm8150CreqLut1Linear  = 0x00112222u; // sm8150_qos_linear high 32
constexpr uint32_t kSsppQosDangerSafeEn   = 1u << 0;     // SSPP_QOS_CTRL_DANGER_SAFE_EN
constexpr uint32_t kSsppCdpLinearRt       = (1u << 0) | (1u << 3); // CDP_ENABLE | CDP_PRELOAD_AHEAD_64

// SM8150 VBIF_RT registers (dpu_hw_vbif.c, sdm845_vbif: memtype=3, qos_rp_remap_size=0x40)
constexpr uint32_t kVbifOutAxiAmemtype0   = 0x0160u;
constexpr uint32_t kVbifOutAxiAmemtype1   = 0x0164u;
constexpr uint32_t kVbifXinlQosRpRemap0   = 0x0550u;
constexpr uint32_t kVbifXinlQosLvlRemap0  = 0x0590u; // 0x550 + 0x40
constexpr uint32_t kDma2XinId             = 9u;      // sm8150_sspp[DMA2].xin_id
constexpr uint32_t kDma3XinId             = 13u;     // sm8150_sspp[DMA3].xin_id

// Premultiplied BGRA8888 (DRM_FORMAT_ARGB8888 little-endian [B,G,R,A], verified in mdp_format.c + dpu_hw_sspp.c):
//   BPC8A=3<<6 | BPC8=3<<4 | BPC8=3<<2 | BPC8=3<<0 | SRCC3_EN(BIT 8) | (bpp-1=3)<<9 | (uc-1=3)<<12 | UNPACK_TIGHT(BIT 17)
constexpr uint32_t kSsppFormatBgra8888    = 0x000237ffu;
//   C3_ALPHA(3)<<24 | C2_R_Cr(2)<<16 | C0_G_Y(0)<<8 | C1_B_Cb(1)<<0
constexpr uint32_t kSsppUnpackBgra8888    = 0x03020001u;

// SM8150 MDP_TOP clock force-on for DMA2 & DMA3 (dpu_5_0_sm8150.h)
constexpr uint32_t kMdpClkCtrlDma2Off     = 0x2bcu;
constexpr uint32_t kMdpClkCtrlDma2Bit     = 1u << 8;
constexpr uint32_t kMdpClkCtrlDma3Off     = 0x2c4u;
constexpr uint32_t kMdpClkCtrlDma3Bit     = 1u << 8;

// SM8150 DMA2 / DMA3 SSPPs & Layer Mixers LM_0 / LM_1 (dpu_5_0_sm8150.h, dpu_hw_lm.c, dpu_hw_catalog.c)
constexpr uint32_t kDma2Base              = 0x28000u;
constexpr uint32_t kDma3Base              = 0x2a000u;
constexpr uint32_t kDma2FlushBit          = 1u << 24;
constexpr uint32_t kDma3FlushBit          = 1u << 25;
constexpr uint32_t kDma2FetchBit          = 1u << 2;
constexpr uint32_t kDma3FetchBit          = 1u << 3;

constexpr uint32_t kLm0Base               = 0x44000u;
constexpr uint32_t kLmOpMode              = 0x00u;
constexpr uint32_t kLmBlendStageBase0     = 0x20u;
constexpr uint32_t kLmBlendStageStride    = 0x18u;
constexpr uint32_t kLmBlendOpOff          = 0x00u;
constexpr uint32_t kLmBlendConstAlphaOff  = 0x04u;
// Premultiplied source-over: FG_ALPHA_FG_CONST(0<<0) | BG_ALPHA_FG_PIXEL(2<<8) | BG_INV_ALPHA(1<<10)
constexpr uint32_t kLmBlendOpPremulti     = 0x00000600u;
// Opaque foreground over border: FG_ALPHA_FG_CONST(0<<0) | BG_ALPHA_BG_CONST(1<<8)
constexpr uint32_t kLmBlendOpOpaque       = 0x00000100u;
constexpr uint32_t kLmBlendConstAlphaFull = 0x00ff0000u; // fg_alpha=0xff, bg_alpha=0x00 (dpu_crtc.c)
constexpr uint32_t kCtlMixerBorderOut     = 1u << 24;    // CTL_MIXER_BORDER_OUT

static inline uint32_t lmBaseForIdx(uint32_t lm) {
    return kLm0Base + 0x1000u * lm;
}

static inline uint32_t lmFlushBitForIdx(uint32_t lm) {
    if (lm < 5u) return 1u << (6u + lm);
    if (lm == 5u) return 1u << 20;
    return 0u;
}

constexpr uint32_t kCtlFlushCtl           = 1u << 17;

constexpr uint32_t kPhysWidth             = 1600u;
constexpr uint32_t kPhysHeight            = 2560u;
constexpr uint32_t kPhysSeamX             = 800u;

constexpr uint32_t kCursorSmmuSlot        = 3u;
constexpr uint32_t kCursorMaxDim          = 256u;
constexpr uint32_t kCursorHalfBytes       = 256u * 1024u; // 256 KiB per ping-pong half (up to 256x256x4)
constexpr uint32_t kCursorBufBytes        = 2u * kCursorHalfBytes; // 512 KiB = 128 x 4K pages

// SM8150 CTL registers (dpu_hw_ctl.c)
constexpr uint32_t kCtlCount              = 6u;
constexpr uint32_t kCtlBases[kCtlCount]   = {0x1000u, 0x1200u, 0x1400u, 0x1600u, 0x1800u, 0x1a00u};
constexpr uint32_t kCtlLayerOffs[6]       = {0x00u, 0x04u, 0x08u, 0x0cu, 0x10u, 0x24u}; // LM_0..LM_5
constexpr uint32_t kCtlTop                = 0x14u;
constexpr uint32_t kCtlFlush              = 0x18u;
constexpr uint32_t kCtlLayerExtBase       = 0x40u;
constexpr uint32_t kCtlLayerExt2Base      = 0x70u;
constexpr uint32_t kCtlLayerExt3Base      = 0xa0u;
constexpr uint32_t kCtlIntfActive         = 0xf4u;
constexpr uint32_t kCtlFetchPipeActive    = 0xfcu;

constexpr uint32_t kSmmuFaultMask         = 0xc00001feU;

struct SsppSpec {
    const char *name;
    uint32_t base;
    uint32_t flushBit;
    uint32_t fetchBit;
    // Rect0 blendstage location in CTL_LAYER / CTL_LAYER_EXT / CTL_LAYER_EXT2 (dpu_hw_ctl.c)
    int8_t   r0Idx;      // 0 = CTL_LAYER (+ext in EXT), 2 = CTL_LAYER_EXT2
    uint8_t  r0Shift;
    uint8_t  r0ExtShift; // valid when r0Idx == 0
    // Rect1 blendstage location in CTL_LAYER_EXT2 / CTL_LAYER_EXT3
    int8_t   r1Idx;      // 2 = CTL_LAYER_EXT2, 3 = CTL_LAYER_EXT3
    uint8_t  r1Shift;
};

constexpr uint32_t kSsppCount = 8u;
constexpr SsppSpec kSsppSpecs[kSsppCount] = {
    {"VIG0", 0x04000u, 1u << 0,  16u, 0,  0u,  0u, 3,  0u},
    {"VIG1", 0x06000u, 1u << 1,  17u, 0,  3u,  2u, 3,  4u},
    {"VIG2", 0x08000u, 1u << 2,  18u, 0,  6u,  4u, 3,  8u},
    {"VIG3", 0x0a000u, 1u << 18, 19u, 0, 26u,  6u, 3, 12u},
    {"DMA0", 0x24000u, 1u << 11,  0u, 0, 18u, 16u, 2,  8u},
    {"DMA1", 0x26000u, 1u << 12,  1u, 0, 21u, 18u, 2, 12u},
    {"DMA2", 0x28000u, 1u << 24,  2u, 2,  0u,  0u, 2, 16u},
    {"DMA3", 0x2a000u, 1u << 25,  3u, 2,  4u,  0u, 2, 20u},
};

static inline uint32_t rd32(uintptr_t base, uint32_t off) {
    return *reinterpret_cast<volatile uint32_t *>(base + off);
}

static inline void wr32(uintptr_t base, uint32_t off, uint32_t val) {
    *reinterpret_cast<volatile uint32_t *>(base + off) = val;
    __asm__ volatile("dsb st" ::: "memory");
}

static void cleanDcacheCivac(const void *addr, uint64_t len) {
    const uint8_t *p = static_cast<const uint8_t *>(addr);
    for (uint64_t off = 0; off < len; off += 64u) {
        __asm__ volatile("dc civac, %0" :: "r"(p + off) : "memory");
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

static void cleanDcacheCvac(const void *addr, uint64_t len) {
    const uint8_t *p = static_cast<const uint8_t *>(addr);
    for (uint64_t off = 0; off < len; off += 64u) {
        __asm__ volatile("dc cvac, %0" :: "r"(p + off) : "memory");
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

// Shared MMIO mappings for MDSS (0x0ae00000, 4K), MDP (0x0ae01000, 0x8f000), VBIF_RT (0x0aeb0000, 0x3000)
struct SharedDpuMmio {
    IOMemoryMap *mdssMap;
    IOMemoryMap *mdpMap;
    IOMemoryMap *vbifMap;
    uintptr_t    mdssVa;
    uintptr_t    mdpVa;
    uintptr_t    vbifVa;
};

static SharedDpuMmio gMmio = {};

static bool ensureMdpMapped() {
    if (!gMmio.mdssVa) {
        IODeviceMemory *mem = IODeviceMemory::withRange(kMdssPhysBase, kMdssPhysSize);
        gMmio.mdssMap = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
        if (mem) mem->release();
        if (gMmio.mdssMap) gMmio.mdssVa = gMmio.mdssMap->getVirtualAddress();
    }
    if (!gMmio.mdpVa) {
        IODeviceMemory *mem = IODeviceMemory::withRange(kMdpPhysBase, kMdpPhysSize);
        gMmio.mdpMap = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
        if (mem) mem->release();
        if (gMmio.mdpMap) gMmio.mdpVa = gMmio.mdpMap->getVirtualAddress();
    }
    if (!gMmio.vbifVa) {
        IODeviceMemory *mem = IODeviceMemory::withRange(kVbifPhysBase, kVbifPhysSize);
        gMmio.vbifMap = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
        if (mem) mem->release();
        if (gMmio.vbifMap) gMmio.vbifVa = gMmio.vbifMap->getVirtualAddress();
    }
    return gMmio.mdssVa != 0 && gMmio.mdpVa != 0;
}

static void programVbifXinRt(uintptr_t vbifVa, uint32_t xinId) {
    if (!vbifVa || xinId >= 16u) return;
    // 1. VBIF_OUT_AXI_AMEMTYPE_CONF0/1: memtype = 3 (sdm845_vbif)
    const uint32_t memOff = (xinId >= 8u) ? kVbifOutAxiAmemtype1 : kVbifOutAxiAmemtype0;
    const uint32_t memShift = (xinId & 0x7u) * 4u;
    uint32_t memVal = rd32(vbifVa, memOff);
    memVal = (memVal & ~(0x7u << memShift)) | (3u << memShift);
    wr32(vbifVa, memOff, memVal);

    // 2. VBIF_XINL_QOS_RP_REMAP / LVL_REMAP: sdm845_rt_pri_lvl[] = {3, 3, 4, 4, 5, 5, 6, 6}
    static constexpr uint32_t kRtPriLvl[8] = {3u, 3u, 4u, 4u, 5u, 5u, 6u, 6u};
    const uint32_t shift = (xinId & 0x7u) * 4u;
    const uint32_t mask = 0x7u << shift;
    for (uint32_t lvl = 0; lvl < 8u; ++lvl) {
        const uint32_t regHigh = (((xinId & 0x8u) >> 3) * 4u) + (lvl * 8u);
        uint32_t rp = rd32(vbifVa, kVbifXinlQosRpRemap0 + regHigh);
        uint32_t lv = rd32(vbifVa, kVbifXinlQosLvlRemap0 + regHigh);
        rp = (rp & ~mask) | ((kRtPriLvl[lvl] << shift) & mask);
        lv = (lv & ~mask) | ((kRtPriLvl[lvl] << shift) & mask);
        wr32(vbifVa, kVbifXinlQosRpRemap0 + regHigh, rp);
        wr32(vbifVa, kVbifXinlQosLvlRemap0 + regHigh, lv);
    }
}

static void programSsppSwPixExt(uintptr_t mdpVa, uint32_t ssppBase, uint32_t w, uint32_t h) {
    const uint32_t req = ((h & 0xffffu) << 16) | (w & 0xffffu);
    wr32(mdpVa, ssppBase + kSsppSwPixExtC0Lr, 0u);
    wr32(mdpVa, ssppBase + kSsppSwPixExtC0Tb, 0u);
    wr32(mdpVa, ssppBase + kSsppSwPixExtC0ReqPx, req);
    wr32(mdpVa, ssppBase + kSsppSwPixExtC1C2Lr, 0u);
    wr32(mdpVa, ssppBase + kSsppSwPixExtC1C2Tb, 0u);
    wr32(mdpVa, ssppBase + kSsppSwPixExtC1C2ReqPx, req);
    wr32(mdpVa, ssppBase + kSsppSwPixExtC3Lr, 0u);
    wr32(mdpVa, ssppBase + kSsppSwPixExtC3Tb, 0u);
    wr32(mdpVa, ssppBase + kSsppSwPixExtC3ReqPx, req);
}

// ============================================================================
// Part A: SM8150 DPU 5.0 Hardware VBlank IRQ (GIC SPI 83 / INTID 115)
// ============================================================================
struct NabuVblankState {
    bool         initialized;
    bool         enabled;
    uint32_t     vsyncBit;
    uint32_t     intfId;
    uint32_t     intfBase;
    uint32_t     spiReadback;
    uint64_t     spiRouter;
    const char  *intfName;
    void       (*cb)(void *);
    void        *cbCtx;
    volatile uint32_t armed;
    volatile uint32_t faulted;
    volatile uint32_t spurious;
    volatile uint64_t lastAbs;
    volatile uint64_t irqCount;
    volatile uint64_t firstAbs;
    volatile uint64_t sixtyFirstAbs;
    volatile uint64_t avgHzX100;
    volatile uint32_t intervalLogged;
    thread_call_t     logCall;
};

static NabuVblankState gVblank = {};

static void vblankLogIntervalCallout(thread_call_param_t, thread_call_param_t) {
    const uint64_t t0 = __atomic_load_n(&gVblank.firstAbs, __ATOMIC_ACQUIRE);
    const uint64_t t1 = __atomic_load_n(&gVblank.sixtyFirstAbs, __ATOMIC_ACQUIRE);
    if (t1 <= t0) return;
    uint64_t deltaNs = 0;
    absolutetime_to_nanoseconds(t1 - t0, &deltaNs);
    const uint64_t avgUs = (deltaNs / 60ULL) / 1000ULL;
    const uint64_t msWhole = avgUs / 1000ULL;
    const uint64_t msFrac = (avgUs % 1000ULL) / 10ULL; // 2 decimal places
    const uint64_t hzX100 = avgUs ? (100000000ULL / avgUs) : 0ULL;
    __atomic_store_n(&gVblank.avgHzX100, hzX100, __ATOMIC_RELEASE);
    IOLog("NabuDpu: HW VBlank 60-frame measured interval=%llu.%02llu ms (%llu.%02llu Hz) intf=%s bit=0x%08x\n",
          (unsigned long long)msWhole, (unsigned long long)msFrac,
          (unsigned long long)(hzX100 / 100ULL), (unsigned long long)(hzX100 % 100ULL),
          gVblank.intfName ? gVblank.intfName : "?", gVblank.vsyncBit);
}

static void nabuMdssVblankIrq(void *ctx) {
    NabuVblankState *st = static_cast<NabuVblankState *>(ctx);
    if (!st || !st->enabled || !gMmio.mdssVa || !gMmio.mdpVa) return;
    if (__atomic_load_n(&st->faulted, __ATOMIC_ACQUIRE) != 0u) return;

    const uint32_t mdssSt = rd32(gMmio.mdssVa, kMdssHwIntrStatus);
    if ((mdssSt & kMdssIntrMdpBit) == 0u) {
        if (__atomic_fetch_add(&st->spurious, 1u, __ATOMIC_RELAXED) > 50000u) {
            __atomic_store_n(&st->faulted, 1u, __ATOMIC_RELEASE);
            wr32(gMmio.mdpVa, kMdpIntrEn, rd32(gMmio.mdpVa, kMdpIntrEn) & ~st->vsyncBit);
        }
        return;
    }

    const uint32_t mdpSt = rd32(gMmio.mdpVa, kMdpIntrStatus);
    if ((mdpSt & st->vsyncBit) != 0u) {
        wr32(gMmio.mdpVa, kMdpIntrClear, st->vsyncBit);
        const uint64_t now = mach_absolute_time();
        __atomic_store_n(&st->lastAbs, now, __ATOMIC_RELEASE);
        const uint64_t n = __atomic_fetch_add(&st->irqCount, 1ull, __ATOMIC_RELAXED) + 1ull;
        if (n == 1ull) {
            __atomic_store_n(&st->firstAbs, now, __ATOMIC_RELEASE);
        } else if (n == 61ull) {
            __atomic_store_n(&st->sixtyFirstAbs, now, __ATOMIC_RELEASE);
            if (__atomic_exchange_n(&st->intervalLogged, 1u, __ATOMIC_ACQ_REL) == 0u && st->logCall) {
                thread_call_enter(st->logCall);
            }
        }
        void (*cb)(void *) = __atomic_load_n(&st->cb, __ATOMIC_ACQUIRE);
        void *cbCtx = __atomic_load_n(&st->cbCtx, __ATOMIC_ACQUIRE);
        if (cb) cb(cbCtx);
        return;
    }

    if (__atomic_fetch_add(&st->spurious, 1u, __ATOMIC_RELAXED) > 50000u) {
        __atomic_store_n(&st->faulted, 1u, __ATOMIC_RELEASE);
        wr32(gMmio.mdpVa, kMdpIntrEn, rd32(gMmio.mdpVa, kMdpIntrEn) & ~st->vsyncBit);
    }
}

static bool initVblankOnce() {
    if (gVblank.initialized) return gVblank.enabled;
    gVblank.initialized = true;

    uint32_t vblankArg = 0;
    PE_parse_boot_argn("dpu-vblank", &vblankArg, sizeof(vblankArg));
    if (vblankArg == 0u) {
        IOLog("NabuDpu: HW VBlank disabled (dpu-vblank=0)\n");
        return false;
    }
    if (!&armcpu_spi_attach) {
        IOLog("NabuDpu: armcpu_spi_attach unavailable, HW VBlank disabled\n");
        return false;
    }
    if (!ensureMdpMapped()) {
        IOLog("NabuDpu: failed to map MDSS/MDP MMIO, HW VBlank disabled\n");
        return false;
    }

    const uint32_t intf1En = rd32(gMmio.mdpVa, kIntf1Base + kIntfTimingEn);
    const uint32_t intf2En = rd32(gMmio.mdpVa, kIntf2Base + kIntfTimingEn);
    const uint32_t intf1Fc = rd32(gMmio.mdpVa, kIntf1Base + kIntfFrameCount);
    const uint32_t intf2Fc = rd32(gMmio.mdpVa, kIntf2Base + kIntfFrameCount);
    const uint32_t intf1Lc = rd32(gMmio.mdpVa, kIntf1Base + kIntfLineCount);
    const uint32_t intf2Lc = rd32(gMmio.mdpVa, kIntf2Base + kIntfLineCount);
    IOLog("NabuDpu: INTF_1 en=%u fc=%u lc=%u | INTF_2 en=%u fc=%u lc=%u\n",
          intf1En & 1u, intf1Fc, intf1Lc, intf2En & 1u, intf2Fc, intf2Lc);

    if (intf1En & 1u) {
        gVblank.vsyncBit = kMdpIrqIntf1Vsync;
        gVblank.intfId = 1u;
        gVblank.intfBase = kIntf1Base;
        gVblank.intfName = "INTF_1(DSI0)";
    } else if (intf2En & 1u) {
        gVblank.vsyncBit = kMdpIrqIntf2Vsync;
        gVblank.intfId = 2u;
        gVblank.intfBase = kIntf2Base;
        gVblank.intfName = "INTF_2(DSI1)";
    } else {
        IOLog("NabuDpu: no active DSI INTF timing engine, HW VBlank disabled\n");
        return false;
    }

    // Ensure VSYNC bit starts masked and cleared before attaching IRQ.
    const uint32_t curEn = rd32(gMmio.mdpVa, kMdpIntrEn);
    wr32(gMmio.mdpVa, kMdpIntrEn, curEn & ~(kMdpIrqIntf1Vsync | kMdpIrqIntf2Vsync));
    wr32(gMmio.mdpVa, kMdpIntrClear, kMdpIrqIntf1Vsync | kMdpIrqIntf2Vsync);

    gVblank.logCall = thread_call_allocate(&vblankLogIntervalCallout, nullptr);

    const int rc = armcpu_spi_attach(kMdssGicIntid, false, nabuMdssVblankIrq, &gVblank,
                                     &gVblank.spiReadback, &gVblank.spiRouter);
    if (rc != 0) {
        IOLog("NabuDpu: armcpu_spi_attach(INTID %u) failed rc=%d, HW VBlank disabled\n", kMdssGicIntid, rc);
        return false;
    }

    gVblank.enabled = true;
    IOLog("NabuDpu: HW VBlank attached INTID=%u (SPI 83) %s bit=0x%08x spiRb=0x%x router=0x%llx\n",
          kMdssGicIntid, gVblank.intfName, gVblank.vsyncBit,
          gVblank.spiReadback, (unsigned long long)gVblank.spiRouter);
    return true;
}

// ============================================================================
// Part B: SM8150 DPU 5.0 Auto-Discovering Triple-Buffered Page-Flip
// ============================================================================
constexpr uint32_t kMaxActivePipes = 4u;
constexpr uint32_t kMaxActiveCtls  = 6u;
constexpr unsigned kFlipBufCount   = 3u;

struct DiscoveredPipe {
    uint32_t specIdx;
    uint32_t base;
    uint32_t flushBit;
    uint32_t origAddr;
    uint32_t pipeOffset; // origAddr - gopBase
    uint32_t srcSize;
    uint32_t stride;
};

struct DiscoveredCtl {
    uint32_t ctlIdx;
    uint32_t base;
    uint32_t flushMask;
};

struct NabuDpu5FlipState {
    bool                       attempted;
    bool                       ready;
    bool                       faulted;
    bool                       smmuPendingLogged;
    uint32_t                   failCode;
    uint64_t                   savedGopBase;
    uint64_t                   savedGopBytes;
    uint64_t                   savedGopRowBytes;
    uint32_t                   pipeCount;
    DiscoveredPipe             pipes[kMaxActivePipes];
    uint32_t                   ctlCount;
    DiscoveredCtl              ctls[kMaxActiveCtls];
    IOBufferMemoryDescriptor  *bufDesc[kFlipBufCount];
    IOMemoryMap               *wcMap[kFlipBufCount];
    volatile void             *bufVa[kFlipBufCount];
    bool                       isWc[kFlipBufCount];
    uint32_t                   iova[kFlipBufCount];
    uint64_t                   bufBytes;
    int                        front;
    int                        latchedBuf;
    uint64_t                   lastCommitFrame;
    uint64_t                   flipCount;
    uint32_t                   origDesktopHwStage;
    uint32_t                   desktopHwStage;
    uint32_t                   leftLm;
    uint32_t                   rightLm;
    uint32_t                   rightDesktopOutXy;
    bool                       sourceSplit;
    bool                       dma23UsedByDesktop;
    bool                       ctlUsesFetchActive; // DPU 5.0 (SM8150) does NOT use CTL_FETCH_PIPE_ACTIVE unless already non-zero
};

static NabuDpu5FlipState gFlip = {};

// ============================================================================
// Part C: SM8150 DPU 5.0 Independent Hardware Cursor Layer (DMA2/DMA3 + LM_0/LM_1)
// ============================================================================
struct NabuDpu5CursorState {
    bool                       attempted;
    bool                       ready;
    bool                       faulted;
    bool                       visible;
    bool                       hasPixels;
    bool                       isWc;
    uint32_t                   hwStage;       // CTL_LAYER_EXT2 stage value (desktopHwStage + 1, e.g. 2 or 3)
    uint32_t                   lmBlendOff;    // 0x20 + 0x18 * (hwStage - 2)
    IOBufferMemoryDescriptor  *bufDesc;
    IOMemoryMap               *wcMap;
    volatile void             *bufVa;
    uint32_t                   iova;
    uint32_t                   ping;
    uint32_t                   rotW;
    uint32_t                   rotH;
    uint32_t                   rotStride;
    uint64_t                   updateCount;
    uint64_t                   moveCount;
};

static NabuDpu5CursorState gCursor = {};

static uint32_t readPipeStageInLm(uintptr_t mdpVa, uint32_t ctlBase, uint32_t lm, const SsppSpec &spec) {
    uint32_t val = 0u;
    if (spec.r0Idx == 0) {
        const uint32_t l0 = rd32(mdpVa, ctlBase + kCtlLayerOffs[lm]);
        const uint32_t l1 = rd32(mdpVa, ctlBase + kCtlLayerExtBase + 4u * lm);
        val = ((l0 >> spec.r0Shift) & 0x7u) | (((l1 >> spec.r0ExtShift) & 0x1u) << 3);
    } else if (spec.r0Idx == 2) {
        const uint32_t l2 = rd32(mdpVa, ctlBase + kCtlLayerExt2Base + 4u * lm);
        val = (l2 >> spec.r0Shift) & 0xfu;
    }
    if (val != 0u) return val;
    if (spec.r1Idx == 2) {
        const uint32_t l2 = rd32(mdpVa, ctlBase + kCtlLayerExt2Base + 4u * lm);
        val = (l2 >> spec.r1Shift) & 0xfu;
    } else if (spec.r1Idx == 3) {
        const uint32_t l3 = rd32(mdpVa, ctlBase + kCtlLayerExt3Base + 4u * lm);
        val = (l3 >> spec.r1Shift) & 0xfu;
    }
    return val;
}

static bool setPipeStageInLm(uintptr_t mdpVa, uint32_t ctlBase, uint32_t lm, const SsppSpec &spec, uint32_t newStage) {
    if (spec.r0Idx == 0) {
        const uint32_t l0Off = ctlBase + kCtlLayerOffs[lm];
        const uint32_t l1Off = ctlBase + kCtlLayerExtBase + 4u * lm;
        uint32_t l0 = rd32(mdpVa, l0Off);
        uint32_t l1 = rd32(mdpVa, l1Off);
        const uint32_t cur = ((l0 >> spec.r0Shift) & 0x7u) | (((l1 >> spec.r0ExtShift) & 0x1u) << 3);
        if (cur != 0u) {
            l0 = (l0 & ~(0x7u << spec.r0Shift)) | ((newStage & 0x7u) << spec.r0Shift);
            l1 = (l1 & ~(0x3u << spec.r0ExtShift)) | (((newStage >> 3) & 0x1u) << spec.r0ExtShift);
            wr32(mdpVa, l0Off, l0);
            wr32(mdpVa, l1Off, l1);
            return true;
        }
    } else if (spec.r0Idx == 2) {
        const uint32_t l2Off = ctlBase + kCtlLayerExt2Base + 4u * lm;
        uint32_t l2 = rd32(mdpVa, l2Off);
        if (((l2 >> spec.r0Shift) & 0xfu) != 0u) {
            l2 = (l2 & ~(0xfu << spec.r0Shift)) | ((newStage & 0xfu) << spec.r0Shift);
            wr32(mdpVa, l2Off, l2);
            return true;
        }
    }
    if (spec.r1Idx == 2) {
        const uint32_t l2Off = ctlBase + kCtlLayerExt2Base + 4u * lm;
        uint32_t l2 = rd32(mdpVa, l2Off);
        if (((l2 >> spec.r1Shift) & 0xfu) != 0u) {
            l2 = (l2 & ~(0xfu << spec.r1Shift)) | ((newStage & 0xfu) << spec.r1Shift);
            wr32(mdpVa, l2Off, l2);
            return true;
        }
    } else if (spec.r1Idx == 3) {
        const uint32_t l3Off = ctlBase + kCtlLayerExt3Base + 4u * lm;
        uint32_t l3 = rd32(mdpVa, l3Off);
        if (((l3 >> spec.r1Shift) & 0xfu) != 0u) {
            l3 = (l3 & ~(0xfu << spec.r1Shift)) | ((newStage & 0xfu) << spec.r1Shift);
            wr32(mdpVa, l3Off, l3);
            return true;
        }
    }
    return false;
}

static uint64_t currentDpuFrameCount() {
    if (gMmio.mdpVa && gVblank.intfBase) {
        return static_cast<uint64_t>(rd32(gMmio.mdpVa, gVblank.intfBase + kIntfFrameCount));
    }
    return __atomic_load_n(&gVblank.irqCount, __ATOMIC_ACQUIRE);
}

static bool ctlReferencesSspp(uintptr_t mdpVa, uint32_t ctlBase, const SsppSpec &spec) {
    // 1. Check CTL_FETCH_PIPE_ACTIVE (+0xFC) on DPU 5.0+
    const uint32_t fetchActive = rd32(mdpVa, ctlBase + kCtlFetchPipeActive);
    if (fetchActive & (1u << spec.fetchBit)) return true;

    // 2. Check CTL_LAYER / EXT / EXT2 / EXT3 across all 6 Layer Mixers (LM_0..LM_5)
    for (uint32_t lm = 0; lm < 6u; ++lm) {
        const uint32_t l0 = rd32(mdpVa, ctlBase + kCtlLayerOffs[lm]);
        const uint32_t l1 = rd32(mdpVa, ctlBase + kCtlLayerExtBase + 4u * lm);
        const uint32_t l2 = rd32(mdpVa, ctlBase + kCtlLayerExt2Base + 4u * lm);
        const uint32_t l3 = rd32(mdpVa, ctlBase + kCtlLayerExt3Base + 4u * lm);

        // Rect 0
        if (spec.r0Idx == 0) {
            if (((l0 >> spec.r0Shift) & 0x7u) != 0u) return true;
            if (((l1 >> spec.r0ExtShift) & 0x3u) != 0u) return true;
        } else if (spec.r0Idx == 2) {
            if (((l2 >> spec.r0Shift) & 0xfu) != 0u) return true;
        }

        // Rect 1
        if (spec.r1Idx == 2) {
            if (((l2 >> spec.r1Shift) & 0xfu) != 0u) return true;
        } else if (spec.r1Idx == 3) {
            if (((l3 >> spec.r1Shift) & 0xfu) != 0u) return true;
        }
    }
    return false;
}

static void freeFlipBuffers() {
    for (unsigned i = 0; i < kFlipBufCount; ++i) {
        if (gFlip.wcMap[i]) {
            gFlip.wcMap[i]->release();
            gFlip.wcMap[i] = nullptr;
        }
        if (gFlip.bufDesc[i]) {
            gFlip.bufDesc[i]->release();
            gFlip.bufDesc[i] = nullptr;
        }
        gFlip.bufVa[i] = nullptr;
        gFlip.isWc[i] = false;
        gFlip.iova[i] = 0;
    }
    gFlip.bufBytes = 0;
}

static bool anyCtlFlushPending() {
    if (!gMmio.mdpVa) return false;
    for (uint32_t c = 0; c < gFlip.ctlCount; ++c) {
        if ((rd32(gMmio.mdpVa, gFlip.ctls[c].base + kCtlFlush) & gFlip.ctls[c].flushMask) != 0u) {
            return true;
        }
    }
    return false;
}

static bool waitCtlFlushClear() {
    if (!anyCtlFlushPending()) return true;
    // Wait up to one 120 Hz VBlank (~8.33 ms + margin) for hardware to latch the prior
    // CTL_FLUSH so we never overwrite SSPP_SRC0_ADDR while CTL_FLUSH is armed (which
    // would split dual-SSPP left/right halves across two different buffers on a VSYNC edge).
    for (unsigned i = 0; i < 190u; ++i) {
        IODelay(50);
        if (!anyCtlFlushPending()) return true;
    }
    return false;
}

static void writePipesAndFlush(uint32_t baseIova, bool useOrig) {
    if (!gMmio.mdpVa) return;
    for (uint32_t p = 0; p < gFlip.pipeCount; ++p) {
        const uint32_t addr = useOrig ? gFlip.pipes[p].origAddr : (baseIova + gFlip.pipes[p].pipeOffset);
        wr32(gMmio.mdpVa, gFlip.pipes[p].base + kSsppSrc0Addr, addr);
    }
    __asm__ volatile("dsb sy" ::: "memory");
    for (uint32_t c = 0; c < gFlip.ctlCount; ++c) {
        wr32(gMmio.mdpVa, gFlip.ctls[c].base + kCtlFlush, gFlip.ctls[c].flushMask);
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

} // namespace

// ---- Exported C hooks for NativeLegacyDisplay.cpp ----

extern "C" int sheng_dpu_vblank_register(void (*cb)(void *), void *ctx) {
    if (!initVblankOnce()) return -1;
    __atomic_store_n(&gVblank.cbCtx, ctx, __ATOMIC_RELEASE);
    __atomic_store_n(&gVblank.cb, cb, __ATOMIC_RELEASE);
    return 0;
}

extern "C" void sheng_dpu_vblank_arm(bool enable) {
    if (!gVblank.enabled || !gMmio.mdpVa) return;
    if (__atomic_load_n(&gVblank.faulted, __ATOMIC_ACQUIRE) != 0u) return;
    // Keep HW VBlank armed for the first 65 frames so vbHz always measures true panel refresh rate.
    if (!enable && __atomic_load_n(&gVblank.irqCount, __ATOMIC_ACQUIRE) < 65ull) return;
    const uint32_t want = enable ? 1u : 0u;
    const uint32_t prev = __atomic_exchange_n(&gVblank.armed, want, __ATOMIC_ACQ_REL);
    if (prev == want) return;
    const uint32_t cur = rd32(gMmio.mdpVa, kMdpIntrEn);
    if (enable) {
        wr32(gMmio.mdpVa, kMdpIntrClear, gVblank.vsyncBit);
        wr32(gMmio.mdpVa, kMdpIntrEn, cur | gVblank.vsyncBit);
    } else {
        wr32(gMmio.mdpVa, kMdpIntrEn, cur & ~gVblank.vsyncBit);
        wr32(gMmio.mdpVa, kMdpIntrClear, gVblank.vsyncBit);
    }
}

extern "C" uint64_t sheng_dpu_vblank_last_abs(void) {
    return gVblank.enabled ? __atomic_load_n(&gVblank.lastAbs, __ATOMIC_ACQUIRE) : 0ull;
}

extern "C" bool nabu_dpu5_flip_init(uint64_t gopBase, uint64_t gopBytes, uint64_t gopRowBytes) {
    if (gFlip.attempted) return gFlip.ready && !gFlip.faulted;

    gFlip.savedGopBase = gopBase;
    gFlip.savedGopBytes = gopBytes;
    gFlip.savedGopRowBytes = gopRowBytes;

    uint32_t scanout = 0;
    PE_parse_boot_argn("dpu-scanout", &scanout, sizeof(scanout));
    if (scanout < 2u) {
        gFlip.attempted = true;
        gFlip.failCode = 2u;
        IOLog("NabuDpu: page-flip disabled (dpu-scanout=%u)\n", scanout);
        return false;
    }
    if (!&native_ufs_dpu_state || !&native_ufs_dpu_map) {
        gFlip.attempted = true;
        gFlip.failCode = 3u;
        IOLog("NabuDpu: SMMU DPU map symbols unavailable, falling back to UEFI GOP\n");
        return false;
    }
    const uint32_t smmuState = native_ufs_dpu_state;
    if ((smmuState >> 31) == 0u) {
        // Boot-order race: NativeUfs may bring up the DPU SMMU bank after NativeLegacyDisplay::startDirect().
        // Keep gFlip.attempted=false so nabu_dpu5_flip_acquire() retries lazily once SMMU is active.
        gFlip.failCode = 1u;
        if (!gFlip.smmuPendingLogged) {
            gFlip.smmuPendingLogged = true;
            IOLog("NabuDpu: SMMU DPU bank pending (state=0x%08x), deferring flip init\n", smmuState);
        }
        return false;
    }

    gFlip.attempted = true;
    if (!gopBase || !gopBytes || gopBase > 0xffffffffULL || gopBytes > (64ULL << 20)) {
        gFlip.failCode = 4u;
        IOLog("NabuDpu: invalid GOP range base=0x%llx bytes=%llu, falling back\n",
              (unsigned long long)gopBase, (unsigned long long)gopBytes);
        return false;
    }
    if (!ensureMdpMapped()) {
        gFlip.failCode = 5u;
        IOLog("NabuDpu: MDP MMIO map failed, falling back to UEFI GOP\n");
        return false;
    }

    // 1. Scan all SM8150 SSPPs for active pipe(s) scanning out UEFI GOP [gopBase, gopBase + gopBytes).
    gFlip.pipeCount = 0;
    for (uint32_t i = 0; i < kSsppCount; ++i) {
        const SsppSpec &spec = kSsppSpecs[i];
        const uint32_t srcSize = rd32(gMmio.mdpVa, spec.base + kSsppSrcSize);
        const uint32_t srcXy   = rd32(gMmio.mdpVa, spec.base + kSsppSrcXy);
        const uint32_t outSize = rd32(gMmio.mdpVa, spec.base + kSsppOutSize);
        const uint32_t addr0   = rd32(gMmio.mdpVa, spec.base + kSsppSrc0Addr);
        const uint32_t stride0 = rd32(gMmio.mdpVa, spec.base + kSsppSrcYstride0) & 0xffffu;
        if (srcSize != 0u && stride0 != 0u &&
            uint64_t(addr0) >= gopBase && uint64_t(addr0) < gopBase + gopBytes) {
            if (gFlip.pipeCount < kMaxActivePipes) {
                DiscoveredPipe &p = gFlip.pipes[gFlip.pipeCount++];
                p.specIdx    = i;
                p.base       = spec.base;
                p.flushBit   = spec.flushBit;
                p.origAddr   = addr0;
                p.pipeOffset = static_cast<uint32_t>(uint64_t(addr0) - gopBase);
                p.srcSize    = srcSize;
                p.stride     = stride0;
                IOLog("NabuDpu: SSPP[%u] %s base=0x%05x src0=0x%08x off=0x%x stride=%u src=%ux%u xy=%u,%u out=%ux%u\n",
                      gFlip.pipeCount - 1u, spec.name, spec.base, addr0, p.pipeOffset, stride0,
                      srcSize & 0xffffu, srcSize >> 16, srcXy & 0xffffu, srcXy >> 16,
                      outSize & 0xffffu, outSize >> 16);
            }
        }
    }
    if (gFlip.pipeCount == 0u) {
        gFlip.failCode = 6u;
        IOLog("NabuDpu: no active SSPP matching GOP 0x%llx..0x%llx, falling back to UEFI GOP\n",
              (unsigned long long)gopBase, (unsigned long long)(gopBase + gopBytes));
        return false;
    }

    // 2. Scan SM8150 CTL_0..5 for all active CTL(s) referencing our active SSPP(s).
    gFlip.ctlCount = 0;
    for (uint32_t c = 0; c < kCtlCount; ++c) {
        const uint32_t ctlBase = kCtlBases[c];
        uint32_t flushMask = 0;
        for (uint32_t p = 0; p < gFlip.pipeCount; ++p) {
            if (ctlReferencesSspp(gMmio.mdpVa, ctlBase, kSsppSpecs[gFlip.pipes[p].specIdx])) {
                flushMask |= gFlip.pipes[p].flushBit;
            }
        }
        if (flushMask != 0u) {
            DiscoveredCtl &dc = gFlip.ctls[gFlip.ctlCount++];
            dc.ctlIdx    = c;
            dc.base      = ctlBase;
            dc.flushMask = flushMask;
            const uint32_t ctlTop = rd32(gMmio.mdpVa, ctlBase + kCtlTop);
            const uint32_t intfAct = rd32(gMmio.mdpVa, ctlBase + kCtlIntfActive);
            const uint32_t fetchAct = rd32(gMmio.mdpVa, ctlBase + kCtlFetchPipeActive);
            IOLog("NabuDpu: CTL_%u base=0x%04x flush_mask=0x%08x ctl_top=0x%08x intf_active=0x%08x fetch_active=0x%08x\n",
                  c, ctlBase, flushMask, ctlTop, intfAct, fetchAct);
        }
    }
    if (gFlip.ctlCount == 0u) {
        gFlip.failCode = 7u;
        IOLog("NabuDpu: no active CTL references discovered SSPP(s), falling back to UEFI GOP\n");
        return false;
    }

    // 2b. Dynamically discover desktop LM_0..5 indices, blendstage, and Source-Split mode on CTL_0.
    gFlip.origDesktopHwStage = 0u;
    gFlip.desktopHwStage = 0u;
    gFlip.leftLm = 0u;
    gFlip.rightLm = 1u;
    gFlip.rightDesktopOutXy = 0u;
    gFlip.sourceSplit = false;
    gFlip.dma23UsedByDesktop = false;
    gFlip.ctlUsesFetchActive = (rd32(gMmio.mdpVa, gFlip.ctls[0].base + kCtlFetchPipeActive) != 0u);
    {
        bool foundLeft = false;
        bool foundRight = false;
        uint32_t minOff = 0xffffffffu;
        uint32_t maxOff = 0u;
        uint32_t rightPipeBase = 0u;
        for (uint32_t p = 0; p < gFlip.pipeCount; ++p) {
            const SsppSpec &spec = kSsppSpecs[gFlip.pipes[p].specIdx];
            if (spec.base == kDma2Base || spec.base == kDma3Base) {
                gFlip.dma23UsedByDesktop = true;
            }
            for (uint32_t lm = 0; lm < 6u; ++lm) {
                const uint32_t st = readPipeStageInLm(gMmio.mdpVa, gFlip.ctls[0].base, lm, spec);
                if (st == 0u) continue;
                if (st > gFlip.origDesktopHwStage) {
                    gFlip.origDesktopHwStage = st;
                }
                if (!foundLeft || gFlip.pipes[p].pipeOffset < minOff) {
                    minOff = gFlip.pipes[p].pipeOffset;
                    gFlip.leftLm = lm;
                    foundLeft = true;
                }
                if (!foundRight || gFlip.pipes[p].pipeOffset > maxOff ||
                    (gFlip.pipes[p].pipeOffset == maxOff && lm != gFlip.leftLm)) {
                    maxOff = gFlip.pipes[p].pipeOffset;
                    gFlip.rightLm = lm;
                    rightPipeBase = spec.base;
                    foundRight = true;
                }
            }
        }
        gFlip.desktopHwStage = gFlip.origDesktopHwStage;
        if (rightPipeBase != 0u) {
            gFlip.rightDesktopOutXy = rd32(gMmio.mdpVa, rightPipeBase + kSsppOutXy);
        }
        const uint32_t rightLmOpMode = rd32(gMmio.mdpVa, lmBaseForIdx(gFlip.rightLm) + kLmOpMode);
        gFlip.sourceSplit = ((rightLmOpMode & (1u << 31)) != 0u) ||
                            ((gFlip.rightDesktopOutXy & 0xffffu) >= kPhysSeamX);
        uint32_t curSt = (gFlip.desktopHwStage == 1u) ? 3u :
                         ((gFlip.desktopHwStage > 1u) ? (gFlip.desktopHwStage + 1u) : 3u);
        if (curSt < 2u) curSt = 2u;
        if (curSt > 11u) curSt = 11u;
        const uint32_t lmOff = kLmBlendStageBase0 + kLmBlendStageStride * (curSt - 2u);
        IOLog("NabuDpu: lm=%u/%u srcSplit=%u rOutXy=0x%x desktopHwStage=%u -> cursorHwStage=%u lmBlendOff=0x%x dma23Free=%u ctlFetchAct=%u\n",
              gFlip.leftLm, gFlip.rightLm, gFlip.sourceSplit ? 1u : 0u, gFlip.rightDesktopOutXy,
              gFlip.origDesktopHwStage, curSt, lmOff, gFlip.dma23UsedByDesktop ? 0u : 1u,
              gFlip.ctlUsesFetchActive ? 1u : 0u);
    }

    // 3. Allocate 3 pinned 4K-page-backed portrait buffers and map into DPU SMMU slots 0, 1, 2.
    const uint64_t bufBytes = (gopBytes + 4095ULL) & ~4095ULL;
    const uint32_t numPages = static_cast<uint32_t>(bufBytes / 4096ULL);
    uint64_t *pageList = static_cast<uint64_t *>(IOMallocData(size_t(numPages) * sizeof(uint64_t)));
    if (!pageList) {
        gFlip.failCode = 8u;
        IOLog("NabuDpu: failed to allocate page list (%u pages), falling back\n", numPages);
        return false;
    }

    const IOOptionBits allocOpts = static_cast<IOOptionBits>(kIODirectionInOut) |
                                   static_cast<IOOptionBits>(kIOMemoryMapperNone);
    bool ok = true;
    for (unsigned s = 0; s < kFlipBufCount && ok; ++s) {
        IOBufferMemoryDescriptor *desc = IOBufferMemoryDescriptor::inTaskWithOptions(
            kernel_task, allocOpts, static_cast<vm_size_t>(bufBytes), PAGE_SIZE);
        if (!desc || !desc->getBytesNoCopy()) {
            if (desc) desc->release();
            IOLog("NabuDpu: buffer[%u] alloc (%llu bytes) failed, falling back\n",
                  s, (unsigned long long)bufBytes);
            ok = false;
            break;
        }
        gFlip.bufDesc[s] = desc;

        // Zero via cached mapping, then clean+invalidate to PoC so no dirty cache lines alias WC writes.
        void *cachedVa = desc->getBytesNoCopy();
        bzero(cachedVa, static_cast<size_t>(bufBytes));
        cleanDcacheCivac(cachedVa, bufBytes);

        // Prefer Write-Combining mapping (copyRotate270BGRA is 16x16 tiled for 64-bit WC stores).
        IOMemoryMap *wc = desc->createMappingInTask(kernel_task, 0, kIOMapAnywhere | kIOMapWriteCombineCache);
        if (wc && wc->getVirtualAddress() && wc->getLength() >= bufBytes) {
            gFlip.wcMap[s] = wc;
            gFlip.bufVa[s] = reinterpret_cast<volatile void *>(wc->getVirtualAddress());
            gFlip.isWc[s] = true;
        } else {
            if (wc) wc->release();
            gFlip.bufVa[s] = cachedVa;
            gFlip.isWc[s] = false;
        }

        // Extract every 4 KiB physical page and map into SMMU DPU slot s (0, 1, 2).
        for (uint32_t pg = 0; pg < numPages; ++pg) {
            IOByteCount segLen = 0;
            const uint64_t pa = desc->getPhysicalSegment(static_cast<IOByteCount>(pg) * 4096u, &segLen, kIOMemoryMapperNone);
            if (!pa || (pa & 4095ULL) || segLen < 4096u) {
                IOLog("NabuDpu: buffer[%u] page %u invalid pa=0x%llx len=%llu\n",
                      s, pg, (unsigned long long)pa, (unsigned long long)segLen);
                ok = false;
                break;
            }
            pageList[pg] = pa;
        }
        if (!ok) break;

        const uint32_t iova = native_ufs_dpu_map(s, pageList, numPages);
        if (!iova) {
            IOLog("NabuDpu: native_ufs_dpu_map(slot=%u, pages=%u) failed, falling back\n", s, numPages);
            ok = false;
            break;
        }
        gFlip.iova[s] = iova;
    }

    IOFreeData(pageList, size_t(numPages) * sizeof(uint64_t));

    if (!ok) {
        gFlip.failCode = 9u;
        freeFlipBuffers();
        return false;
    }

    gFlip.bufBytes = bufBytes;
    gFlip.front = static_cast<int>(kFlipBufCount - 1u); // first acquire returns 0, then 1, then 2
    gFlip.latchedBuf = -1;
    gFlip.lastCommitFrame = 0;
    gFlip.flipCount = 0;
    gFlip.faulted = false;
    gFlip.failCode = 0u;
    gFlip.ready = true;
    IOLog("NabuDpu: HW triple-buffered flip READY pipes=%u ctls=%u bufs=%u bytes=%llu rowBytes=%llu pages=%u iova0=0x%08x iova1=0x%08x iova2=0x%08x wc=%u/%u/%u smmu_bank=%u\n",
          gFlip.pipeCount, gFlip.ctlCount, kFlipBufCount, (unsigned long long)bufBytes, (unsigned long long)gopRowBytes,
          numPages, gFlip.iova[0], gFlip.iova[1], gFlip.iova[2],
          gFlip.isWc[0] ? 1u : 0u, gFlip.isWc[1] ? 1u : 0u, gFlip.isWc[2] ? 1u : 0u,
          smmuState & 0xffu);
    return true;
}

extern "C" int nabu_dpu5_flip_acquire(volatile void **outVa, uint64_t *outBytes) {
    if (!gFlip.ready && !gFlip.faulted && !gFlip.attempted && gFlip.savedGopBase != 0ull) {
        if (&native_ufs_dpu_state && ((native_ufs_dpu_state >> 31) != 0u)) {
            nabu_dpu5_flip_init(gFlip.savedGopBase, gFlip.savedGopBytes, gFlip.savedGopRowBytes);
        }
    }
    if (!gFlip.ready || gFlip.faulted) return -1;
    const uint64_t curFrame = currentDpuFrameCount();
    if (gFlip.flipCount > 0ull && curFrame != gFlip.lastCommitFrame && !anyCtlFlushPending()) {
        gFlip.latchedBuf = gFlip.front;
    }
    int back = (gFlip.front + 1) % static_cast<int>(kFlipBufCount);
    // Never hand back the buffer DPU is still actively scanning out within the same VBlank.
    if (gFlip.latchedBuf >= 0 && back == gFlip.latchedBuf && gFlip.front != gFlip.latchedBuf) {
        back = (gFlip.front + 2) % static_cast<int>(kFlipBufCount);
    }
    if (!gFlip.bufVa[back] || !gFlip.iova[back]) return -1;
    if (outVa) *outVa = gFlip.bufVa[back];
    if (outBytes) *outBytes = gFlip.bufBytes;
    return back;
}

extern "C" bool nabu_dpu5_flip_commit(int bufIndex) {
    if (!gFlip.ready || gFlip.faulted || bufIndex < 0 || bufIndex >= static_cast<int>(kFlipBufCount)) return false;
    if (!gFlip.isWc[bufIndex]) {
        cleanDcacheCvac(const_cast<const void *>(reinterpret_cast<const volatile void *>(gFlip.bufVa[bufIndex])), gFlip.bufBytes);
    } else {
        __asm__ volatile("dsb sy" ::: "memory");
    }

    // Ensure prior dual-SSPP CTL_FLUSH has cleanly latched at VSYNC before updating SSPP_SRC0_ADDR.
    const uint64_t start = NabuPerf::active() ? mach_absolute_time() : 0;
    const bool clear = waitCtlFlushClear();
    if (start) NabuPerf::elapsed(NabuPerf::FlushWait, start, mach_absolute_time());
    if (!clear) {
        NabuPerf::error(NabuPerf::stats.flushTimeout);
        return false; // Never replace the addresses of a still-pending dual-pipe flip.
    }

    const uint64_t curFrame = currentDpuFrameCount();
    if (gFlip.flipCount > 0ull) {
        gFlip.latchedBuf = gFlip.front;
    }
    writePipesAndFlush(gFlip.iova[bufIndex], false);
    if (start) {
        const uint64_t now = mach_absolute_time();
        const uint64_t prev = __atomic_exchange_n(&NabuPerf::stats.lastCommit, now, __ATOMIC_RELAXED);
        NabuPerf::elapsed(NabuPerf::CommitGap, prev, now);
    }
    gFlip.front = bufIndex;
    gFlip.lastCommitFrame = curFrame;
    const uint64_t n = ++gFlip.flipCount;
    if (n == 1ull && gVblank.enabled && !__atomic_load_n(&gVblank.armed, __ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&gVblank.faulted, __ATOMIC_ACQUIRE)) {
        sheng_dpu_vblank_arm(true);
    }

    // Watch SMMU FSR on early flips (and periodically) for instant fail-safe revert to UEFI GOP.
    if (&native_ufs_dpu_live && (n <= 16ull || (n & 255ull) == 0ull)) {
        const uint32_t fsr = native_ufs_dpu_live(1u);
        if (fsr != 0xffffffffU && (fsr & kSmmuFaultMask) != 0u) {
            writePipesAndFlush(0u, true);
            gFlip.faulted = true;
            gFlip.ready = false;
            IOLog("NabuDpu: SMMU fault fsr=0x%08x on flip #%llu, reverted to UEFI GOP\n",
                  fsr, (unsigned long long)n);
            return false;
        }
        if (n == 1ull) {
            IOLog("NabuDpu: First HW page-flip committed buf=%d iova=0x%08x fsr=0x%08x\n",
                  bufIndex, gFlip.iova[bufIndex], fsr);
        }
    } else if (n == 1ull) {
        IOLog("NabuDpu: First HW page-flip committed buf=%d iova=0x%08x\n",
              bufIndex, gFlip.iova[bufIndex]);
    }
    return true;
}

extern "C" void nabu_dpu5_cursor_hide(void);

extern "C" void nabu_dpu5_flip_revert(void) {
    nabu_dpu5_cursor_hide();
    if (!gFlip.ready && !gFlip.faulted) return;
    if (gFlip.pipeCount > 0u && gFlip.ctlCount > 0u && gMmio.mdpVa) {
        writePipesAndFlush(0u, true);
    }
    gFlip.ready = false;
}

extern "C" bool nabu_dpu5_cursor_init(void) {
    if (gCursor.attempted) return gCursor.ready && !gCursor.faulted;

    uint32_t hwCur = 1u;
    PE_parse_boot_argn("nabu-hw-cursor", &hwCur, sizeof(hwCur));
    if (hwCur == 0u) {
        gCursor.attempted = true;
        IOLog("NabuDpu: HW cursor disabled (nabu-hw-cursor=0)\n");
        return false;
    }

    if (!gFlip.ready || gFlip.faulted || gFlip.ctlCount == 0u || !gMmio.mdpVa || !&native_ufs_dpu_map) {
        // Defer without latching attempted if page-flip is still waiting on SMMU bring-up.
        if (gFlip.attempted) {
            gCursor.attempted = true;
            IOLog("NabuDpu: HW cursor unavailable (flipReady=%u fault=%u ctls=%u)\n",
                  gFlip.ready ? 1u : 0u, gFlip.faulted ? 1u : 0u, gFlip.ctlCount);
        }
        return false;
    }

    gCursor.attempted = true;
    if (gFlip.dma23UsedByDesktop) {
        IOLog("NabuDpu: DMA2/DMA3 in use by desktop, HW cursor disabled\n");
        return false;
    }

    // If UEFI staged desktop pipes at DPU_STAGE_BASE (hwStage=1), promote them to DPU_STAGE_0 (hwStage=2)
    // with BORDER_OUT + opaque LM_BLEND0_OP (matching Linux dpu_crtc.c), and place cursor at DPU_STAGE_1 (hwStage=3).
    // Staging a cursor at STAGE_0 over a STAGE_BASE pipe can blank out the desktop on SM8150 DPU 5.0.
    const uint32_t lms[2] = {gFlip.leftLm, gFlip.rightLm};
    const uint32_t lmCount = (gFlip.leftLm == gFlip.rightLm) ? 1u : 2u;
    if (gFlip.origDesktopHwStage == 1u) {
        const uint32_t ctlBase = gFlip.ctls[0].base;
        for (uint32_t i = 0; i < lmCount; ++i) {
            const uint32_t lm = lms[i];
            for (uint32_t p = 0; p < gFlip.pipeCount; ++p) {
                const SsppSpec &spec = kSsppSpecs[gFlip.pipes[p].specIdx];
                if (readPipeStageInLm(gMmio.mdpVa, ctlBase, lm, spec) == 1u) {
                    setPipeStageInLm(gMmio.mdpVa, ctlBase, lm, spec, 2u);
                }
            }
            const uint32_t l0Off = ctlBase + kCtlLayerOffs[lm];
            wr32(gMmio.mdpVa, l0Off, rd32(gMmio.mdpVa, l0Off) | kCtlMixerBorderOut);
            const uint32_t lmBase = lmBaseForIdx(lm);
            wr32(gMmio.mdpVa, lmBase + kLmBlendStageBase0 + kLmBlendConstAlphaOff, kLmBlendConstAlphaFull);
            wr32(gMmio.mdpVa, lmBase + kLmBlendStageBase0 + kLmBlendOpOff, kLmBlendOpOpaque);
            wr32(gMmio.mdpVa, lmBase + kLmOpMode, rd32(gMmio.mdpVa, lmBase + kLmOpMode) | (1u << 1));
        }
        gFlip.desktopHwStage = 2u;
    }

    uint32_t curSt = (gFlip.desktopHwStage > 1u) ? (gFlip.desktopHwStage + 1u) : 3u;
    if (curSt < 3u) curSt = 3u;
    if (curSt > 11u) curSt = 11u;
    gCursor.hwStage = curSt;
    gCursor.lmBlendOff = kLmBlendStageBase0 + kLmBlendStageStride * (curSt - 2u);

    const IOOptionBits allocOpts = static_cast<IOOptionBits>(kIODirectionInOut) |
                                   static_cast<IOOptionBits>(kIOMemoryMapperNone);
    IOBufferMemoryDescriptor *desc = IOBufferMemoryDescriptor::inTaskWithOptions(
        kernel_task, allocOpts, static_cast<vm_size_t>(kCursorBufBytes), PAGE_SIZE);
    if (!desc || !desc->getBytesNoCopy()) {
        if (desc) desc->release();
        IOLog("NabuDpu: HW cursor buffer alloc (%u bytes) failed\n", kCursorBufBytes);
        return false;
    }

    void *cachedVa = desc->getBytesNoCopy();
    bzero(cachedVa, kCursorBufBytes);
    cleanDcacheCivac(cachedVa, kCursorBufBytes);

    IOMemoryMap *wc = desc->createMappingInTask(kernel_task, 0, kIOMapAnywhere | kIOMapWriteCombineCache);
    if (wc && wc->getVirtualAddress() && wc->getLength() >= kCursorBufBytes) {
        gCursor.wcMap = wc;
        gCursor.bufVa = reinterpret_cast<volatile void *>(wc->getVirtualAddress());
        gCursor.isWc = true;
    } else {
        if (wc) wc->release();
        gCursor.wcMap = nullptr;
        gCursor.bufVa = cachedVa;
        gCursor.isWc = false;
    }

    constexpr uint32_t kNumPages = kCursorBufBytes / 4096u;
    uint64_t pageList[kNumPages];
    bool ok = true;
    for (uint32_t pg = 0; pg < kNumPages; ++pg) {
        IOByteCount segLen = 0;
        const uint64_t pa = desc->getPhysicalSegment(static_cast<IOByteCount>(pg) * 4096u, &segLen, kIOMemoryMapperNone);
        if (!pa || (pa & 4095ULL) || segLen < 4096u) {
            IOLog("NabuDpu: HW cursor page %u invalid pa=0x%llx len=%llu\n",
                  pg, (unsigned long long)pa, (unsigned long long)segLen);
            ok = false;
            break;
        }
        pageList[pg] = pa;
    }

    const uint32_t iova = ok ? native_ufs_dpu_map(kCursorSmmuSlot, pageList, kNumPages) : 0u;
    if (!iova) {
        IOLog("NabuDpu: native_ufs_dpu_map(slot=%u, pages=%u) failed for HW cursor\n",
              kCursorSmmuSlot, kNumPages);
        if (gCursor.wcMap) {
            gCursor.wcMap->release();
            gCursor.wcMap = nullptr;
        }
        desc->release();
        gCursor.bufVa = nullptr;
        return false;
    }

    gCursor.bufDesc = desc;
    gCursor.iova = iova;
    gCursor.ping = 0u;
    gCursor.visible = false;
    gCursor.hasPixels = false;
    gCursor.faulted = false;

    // Force-enable DMA2 & DMA3 clocks in MDP_TOP so SSPP registers are clocked.
    wr32(gMmio.mdpVa, kMdpClkCtrlDma2Off, rd32(gMmio.mdpVa, kMdpClkCtrlDma2Off) | kMdpClkCtrlDma2Bit);
    wr32(gMmio.mdpVa, kMdpClkCtrlDma3Off, rd32(gMmio.mdpVa, kMdpClkCtrlDma3Off) | kMdpClkCtrlDma3Bit);

    // Program VBIF_RT AXI memtype=3 and RT QoS priority remap for DMA2 (xin=9) & DMA3 (xin=13).
    if (gMmio.vbifVa) {
        programVbifXinRt(gMmio.vbifVa, kDma2XinId);
        programVbifXinRt(gMmio.vbifVa, kDma3XinId);
    }

    // Mirror live desktop SSPP QoS/Fetch/CDP registers onto DMA2 & DMA3, falling back to SM8150 catalog defaults.
    uint32_t fetchCfg  = kSsppFetchConfigReset;
    uint32_t dangerLut = kSm8150DangerLutLinear;
    uint32_t safeLut   = kSm8150SafeLutLinear;
    uint32_t creqLut0  = kSm8150CreqLut0Linear;
    uint32_t creqLut1  = kSm8150CreqLut1Linear;
    uint32_t qosCtrl   = kSsppQosDangerSafeEn;
    uint32_t cdpCntl   = kSsppCdpLinearRt;
    if (gFlip.pipeCount > 0u) {
        const uint32_t dBase = gFlip.pipes[0].base;
        const uint32_t dFetch  = rd32(gMmio.mdpVa, dBase + kSsppFetchConfig);
        const uint32_t dDanger = rd32(gMmio.mdpVa, dBase + kSsppDangerLut);
        const uint32_t dSafe   = rd32(gMmio.mdpVa, dBase + kSsppSafeLut);
        const uint32_t dCreq0  = rd32(gMmio.mdpVa, dBase + kSsppCreqLut0);
        const uint32_t dCreq1  = rd32(gMmio.mdpVa, dBase + kSsppCreqLut1);
        const uint32_t dQos    = rd32(gMmio.mdpVa, dBase + kSsppQosCtrl);
        const uint32_t dCdp    = rd32(gMmio.mdpVa, dBase + kSsppCdpCntl);
        if (dFetch != 0u)  fetchCfg  = dFetch;
        if (dDanger != 0u) dangerLut = dDanger;
        if (dSafe != 0u)   safeLut   = dSafe;
        if (dCreq0 != 0u || dCreq1 != 0u) {
            creqLut0 = dCreq0;
            creqLut1 = dCreq1;
        }
        if (dQos != 0u) qosCtrl = dQos;
        if (dCdp != 0u) cdpCntl = dCdp;
    }

    // Pre-configure DMA2 & DMA3 static format, QoS, CDP, and clear any stale plane/UBWC/shaper state.
    const uint32_t dmaBases[2] = {kDma2Base, kDma3Base};
    for (uint32_t i = 0; i < 2u; ++i) {
        const uint32_t b = dmaBases[i];
        wr32(gMmio.mdpVa, b + kSsppSrc1Addr, 0u);
        wr32(gMmio.mdpVa, b + kSsppSrc2Addr, 0u);
        wr32(gMmio.mdpVa, b + kSsppSrc3Addr, 0u);
        wr32(gMmio.mdpVa, b + kSsppSrcYstride1, 0u);
        wr32(gMmio.mdpVa, b + kSsppSrcFormat, kSsppFormatBgra8888);
        wr32(gMmio.mdpVa, b + kSsppSrcUnpackPattern, kSsppUnpackBgra8888);
        wr32(gMmio.mdpVa, b + kSsppSrcOpMode, kSsppOpModePeOverride);
        wr32(gMmio.mdpVa, b + kSsppExclRecCtl, 0u);
        wr32(gMmio.mdpVa, b + kSsppUbwcStaticCtrl, 0u);
        wr32(gMmio.mdpVa, b + kSsppFetchConfig, fetchCfg);
        wr32(gMmio.mdpVa, b + kSsppDangerLut, dangerLut);
        wr32(gMmio.mdpVa, b + kSsppSafeLut, safeLut);
        wr32(gMmio.mdpVa, b + kSsppCreqLut0, creqLut0);
        wr32(gMmio.mdpVa, b + kSsppCreqLut1, creqLut1);
        wr32(gMmio.mdpVa, b + kSsppQosCtrl, qosCtrl);
        wr32(gMmio.mdpVa, b + kSsppDecimationConfig, 0u);
        wr32(gMmio.mdpVa, b + kSsppTrafficShaper, 0u);
        wr32(gMmio.mdpVa, b + kSsppCdpCntl, cdpCntl);
        wr32(gMmio.mdpVa, b + kSsppUbwcErrorStatus, 1u << 31);
        wr32(gMmio.mdpVa, b + kSsppMultirectOpMode, 0u);
    }

    // Configure discovered left/right LM blendstage for premultiplied alpha cursor overlay.
    const uint32_t color3Bit = 1u << (gCursor.hwStage - 1u);
    for (uint32_t i = 0; i < lmCount; ++i) {
        const uint32_t lmBase = lmBaseForIdx(lms[i]);
        wr32(gMmio.mdpVa, lmBase + gCursor.lmBlendOff + kLmBlendConstAlphaOff, kLmBlendConstAlphaFull);
        wr32(gMmio.mdpVa, lmBase + gCursor.lmBlendOff + kLmBlendOpOff, kLmBlendOpPremulti);
        wr32(gMmio.mdpVa, lmBase + kLmOpMode, rd32(gMmio.mdpVa, lmBase + kLmOpMode) | color3Bit);
    }

    // Clear any stale boot-time INTF_1/INTF_2 underrun status bits so live telemetry is accurate.
    wr32(gMmio.mdpVa, kMdpIntrClear, kMdpIrqIntf1Underrun | kMdpIrqIntf2Underrun);

    gCursor.ready = true;
    // Start cleanly detached from CTL_0 (also flushes any desktop stage promotion).
    nabu_dpu5_cursor_hide();

    IOLog("NabuDpu: HW cursor READY slot=%u iova=0x%08x wc=%u lm=%u/%u ss=%u dSt=%u->%u cSt=%u lmOff=0x%x qos=0x%x/0x%x/0x%x cdp=0x%x vbif=%u fetchAct=%u\n",
          kCursorSmmuSlot, gCursor.iova, gCursor.isWc ? 1u : 0u,
          gFlip.leftLm, gFlip.rightLm, gFlip.sourceSplit ? 1u : 0u,
          gFlip.origDesktopHwStage, gFlip.desktopHwStage, gCursor.hwStage, gCursor.lmBlendOff,
          dangerLut, safeLut, qosCtrl, cdpCntl, gMmio.vbifVa ? 1u : 0u, gFlip.ctlUsesFetchActive ? 1u : 0u);
    return true;
}

extern "C" bool nabu_dpu5_cursor_ready(void) {
    return gCursor.ready && !gCursor.faulted && gFlip.ready && !gFlip.faulted;
}

extern "C" void nabu_dpu5_cursor_hide(void) {
    if (!gCursor.ready || !gMmio.mdpVa || gFlip.ctlCount == 0u) return;
    const uint32_t ctlBase = gFlip.ctls[0].base;
    const uint32_t leftOff = ctlBase + kCtlLayerExt2Base + 4u * gFlip.leftLm;
    const uint32_t rightOff = ctlBase + kCtlLayerExt2Base + 4u * gFlip.rightLm;
    wr32(gMmio.mdpVa, leftOff, rd32(gMmio.mdpVa, leftOff) & ~0x000000ffu);
    if (gFlip.rightLm != gFlip.leftLm) {
        wr32(gMmio.mdpVa, rightOff, rd32(gMmio.mdpVa, rightOff) & ~0x000000ffu);
    }
    if (gFlip.ctlUsesFetchActive) {
        const uint32_t fetchAct = rd32(gMmio.mdpVa, ctlBase + kCtlFetchPipeActive) & ~(kDma2FetchBit | kDma3FetchBit);
        wr32(gMmio.mdpVa, ctlBase + kCtlFetchPipeActive, fetchAct);
    }
    __asm__ volatile("dsb sy" ::: "memory");
    const uint32_t lmFlush = lmFlushBitForIdx(gFlip.leftLm) | lmFlushBitForIdx(gFlip.rightLm) | kCtlFlushCtl;
    wr32(gMmio.mdpVa, ctlBase + kCtlFlush, lmFlush);
    __asm__ volatile("dsb sy" ::: "memory");
    gCursor.visible = false;
}

extern "C" bool nabu_dpu5_cursor_update(bool visible, const void *bgraPixels, uint32_t srcStride,
                                        uint32_t srcW, uint32_t srcH,
                                        int32_t logX, int32_t logY, uint32_t logW, uint32_t logH,
                                        bool pixelsChanged) {
    if (!gCursor.ready && !gCursor.attempted && gFlip.ready && !gFlip.faulted) {
        nabu_dpu5_cursor_init();
    }
    if (!gCursor.ready || gCursor.faulted || !gFlip.ready || gFlip.faulted || !gMmio.mdpVa || gFlip.ctlCount == 0u) {
        return false;
    }

    if (!visible || srcW == 0u || srcH == 0u || srcW > kCursorMaxDim || srcH > kCursorMaxDim || logW == 0u || logH == 0u) {
        if (gCursor.visible) {
            nabu_dpu5_cursor_hide();
        }
        return true;
    }

    if ((pixelsChanged || !gCursor.hasPixels) && bgraPixels) {
        if (srcStride < srcW * 4u) return false;
        const uint32_t rotW = srcH;
        const uint32_t rotH = srcW;
        const uint32_t rotStride = ((rotW * 4u) + 63u) & ~63u;
        if (uint64_t(rotStride) * rotH > kCursorHalfBytes) return false;

        gCursor.ping ^= 1u;
        const uint8_t *src = static_cast<const uint8_t *>(bgraPixels);
        uint8_t *dst = const_cast<uint8_t *>(reinterpret_cast<const volatile uint8_t *>(gCursor.bufVa)) +
                       (gCursor.ping ? kCursorHalfBytes : 0u);

        // Rotate 270° matching copyRotate270BGRA: src(sx, sy) -> dst(cpx = srcH - 1 - sy, cpy = sx).
        for (uint32_t sy = 0; sy < srcH; ++sy) {
            const uint32_t *srow = reinterpret_cast<const uint32_t *>(src + uint64_t(sy) * srcStride);
            const uint32_t cpx = srcH - 1u - sy;
            uint8_t *dcol = dst + uint64_t(cpx) * 4u;
            for (uint32_t sx = 0; sx < srcW; ++sx) {
                *reinterpret_cast<uint32_t *>(dcol + uint64_t(sx) * rotStride) = srow[sx];
            }
        }

        if (!gCursor.isWc) {
            cleanDcacheCvac(dst, uint64_t(rotStride) * rotH);
        } else {
            __asm__ volatile("dsb sy" ::: "memory");
        }
        gCursor.rotW = rotW;
        gCursor.rotH = rotH;
        gCursor.rotStride = rotStride;
        gCursor.hasPixels = true;
        ++gCursor.updateCount;
    } else {
        if (!gCursor.hasPixels) return false;
        ++gCursor.moveCount;
    }

    // Map logical rect (logX, logY, logW, logH) in 2560x1600 -> physical portrait rect in 1600x2560:
    //   px = 1600 - (logY + logH), py = logX, pw = logH, ph = logW
    int32_t rawPw = static_cast<int32_t>(logH);
    int32_t rawPh = static_cast<int32_t>(logW);
    if (rawPw > static_cast<int32_t>(gCursor.rotW)) rawPw = static_cast<int32_t>(gCursor.rotW);
    if (rawPh > static_cast<int32_t>(gCursor.rotH)) rawPh = static_cast<int32_t>(gCursor.rotH);

    const int32_t rawPx = static_cast<int32_t>(kPhysWidth) - (logY + static_cast<int32_t>(logH));
    const int32_t rawPy = logX;

    int32_t srcOffX = 0;
    int32_t px = rawPx;
    int32_t pxEnd = rawPx + rawPw;
    if (px < 0) {
        srcOffX = -px;
        px = 0;
    }
    if (pxEnd > static_cast<int32_t>(kPhysWidth)) {
        pxEnd = static_cast<int32_t>(kPhysWidth);
    }
    const int32_t pw = pxEnd - px;

    int32_t srcOffY = 0;
    int32_t py = rawPy;
    int32_t pyEnd = rawPy + rawPh;
    if (py < 0) {
        srcOffY = -py;
        py = 0;
    }
    if (pyEnd > static_cast<int32_t>(kPhysHeight)) {
        pyEnd = static_cast<int32_t>(kPhysHeight);
    }
    const int32_t ph = pyEnd - py;

    if (pw <= 0 || ph <= 0) {
        if (gCursor.visible) {
            nabu_dpu5_cursor_hide();
        }
        return true;
    }

    const uint32_t curAddr = gCursor.iova + (gCursor.ping ? kCursorHalfBytes : 0u);
    const bool useLeft = (px < static_cast<int32_t>(kPhysSeamX));
    const bool useRight = (px + pw > static_cast<int32_t>(kPhysSeamX));
    const uint32_t uPh = static_cast<uint32_t>(ph);
    const uint32_t ctlBase = gFlip.ctls[0].base;

    const uint32_t lmFlushBits = lmFlushBitForIdx(gFlip.leftLm) | lmFlushBitForIdx(gFlip.rightLm) | kCtlFlushCtl;
    const uint32_t waitMask = kDma2FlushBit | kDma3FlushBit | lmFlushBits;

    // Wait briefly if a prior cursor CTL_FLUSH is still armed so we never tear DMA2/DMA3 mid-VSync.
    if ((rd32(gMmio.mdpVa, ctlBase + kCtlFlush) & waitMask) != 0u) {
        for (unsigned i = 0; i < 190u; ++i) {
            IODelay(50);
            if ((rd32(gMmio.mdpVa, ctlBase + kCtlFlush) & waitMask) == 0u) break;
        }
    }

    uint32_t flushMask = lmFlushBits;
    const uint32_t leftExt2Off = ctlBase + kCtlLayerExt2Base + 4u * gFlip.leftLm;
    const uint32_t rightExt2Off = ctlBase + kCtlLayerExt2Base + 4u * gFlip.rightLm;

    if (gFlip.sourceSplit) {
        // SM8150 Source-Split (LM_OP_MODE[31]=1): SSPP_OUT_XY is in global 1600x2560 coordinates,
        // and a single SSPP (DMA2) staged on BOTH leftLm and rightLm spans the full display seamlessly
        // (matching Linux dpu_crtc.c + dpu_plane.c).
        const uint32_t uPw = static_cast<uint32_t>(pw);
        const uint32_t wh = (uPh << 16) | uPw;
        wr32(gMmio.mdpVa, kDma2Base + kSsppSrcSize, wh);
        wr32(gMmio.mdpVa, kDma2Base + kSsppSrcXy, (static_cast<uint32_t>(srcOffY) << 16) | static_cast<uint32_t>(srcOffX));
        wr32(gMmio.mdpVa, kDma2Base + kSsppOutSize, wh);
        wr32(gMmio.mdpVa, kDma2Base + kSsppOutXy, (static_cast<uint32_t>(py) << 16) | static_cast<uint32_t>(px));
        wr32(gMmio.mdpVa, kDma2Base + kSsppSrc0Addr, curAddr);
        wr32(gMmio.mdpVa, kDma2Base + kSsppSrcYstride0, gCursor.rotStride);
        wr32(gMmio.mdpVa, kDma2Base + kSsppSrcFormat, kSsppFormatBgra8888);
        wr32(gMmio.mdpVa, kDma2Base + kSsppSrcUnpackPattern, kSsppUnpackBgra8888);
        wr32(gMmio.mdpVa, kDma2Base + kSsppSrcOpMode, kSsppOpModePeOverride);
        wr32(gMmio.mdpVa, kDma2Base + kSsppMultirectOpMode, 0u);
        programSsppSwPixExt(gMmio.mdpVa, kDma2Base, uPw, uPh);
        flushMask |= kDma2FlushBit;

        const uint32_t stVal = gCursor.hwStage & 0xfu;
        wr32(gMmio.mdpVa, leftExt2Off, (rd32(gMmio.mdpVa, leftExt2Off) & ~0x000000ffu) | stVal);
        if (gFlip.rightLm != gFlip.leftLm) {
            wr32(gMmio.mdpVa, rightExt2Off, (rd32(gMmio.mdpVa, rightExt2Off) & ~0x000000ffu) | stVal);
        }
        if (gFlip.ctlUsesFetchActive) {
            uint32_t fetchAct = (rd32(gMmio.mdpVa, ctlBase + kCtlFetchPipeActive) & ~(kDma2FetchBit | kDma3FetchBit)) | kDma2FetchBit;
            wr32(gMmio.mdpVa, ctlBase + kCtlFetchPipeActive, fetchAct);
        }
    } else {
        if (useLeft) {
            const int32_t leftEnd = (px + pw < static_cast<int32_t>(kPhysSeamX)) ? (px + pw) : static_cast<int32_t>(kPhysSeamX);
            const uint32_t leftW = static_cast<uint32_t>(leftEnd - px);
            const uint32_t wh = (uPh << 16) | leftW;
            wr32(gMmio.mdpVa, kDma2Base + kSsppSrcSize, wh);
            wr32(gMmio.mdpVa, kDma2Base + kSsppSrcXy, (static_cast<uint32_t>(srcOffY) << 16) | static_cast<uint32_t>(srcOffX));
            wr32(gMmio.mdpVa, kDma2Base + kSsppOutSize, wh);
            wr32(gMmio.mdpVa, kDma2Base + kSsppOutXy, (static_cast<uint32_t>(py) << 16) | static_cast<uint32_t>(px));
            wr32(gMmio.mdpVa, kDma2Base + kSsppSrc0Addr, curAddr);
            wr32(gMmio.mdpVa, kDma2Base + kSsppSrcYstride0, gCursor.rotStride);
            wr32(gMmio.mdpVa, kDma2Base + kSsppSrcFormat, kSsppFormatBgra8888);
            wr32(gMmio.mdpVa, kDma2Base + kSsppSrcUnpackPattern, kSsppUnpackBgra8888);
            wr32(gMmio.mdpVa, kDma2Base + kSsppSrcOpMode, kSsppOpModePeOverride);
            wr32(gMmio.mdpVa, kDma2Base + kSsppMultirectOpMode, 0u);
            programSsppSwPixExt(gMmio.mdpVa, kDma2Base, leftW, uPh);
            flushMask |= kDma2FlushBit;
        }

        if (useRight) {
            const int32_t rightX = (px > static_cast<int32_t>(kPhysSeamX)) ? px : static_cast<int32_t>(kPhysSeamX);
            const uint32_t rightW = static_cast<uint32_t>((px + pw) - rightX);
            const uint32_t rSrcOffX = static_cast<uint32_t>(srcOffX + (rightX - px));
            const uint32_t wh = (uPh << 16) | rightW;
            wr32(gMmio.mdpVa, kDma3Base + kSsppSrcSize, wh);
            wr32(gMmio.mdpVa, kDma3Base + kSsppSrcXy, (static_cast<uint32_t>(srcOffY) << 16) | rSrcOffX);
            wr32(gMmio.mdpVa, kDma3Base + kSsppOutSize, wh);
            wr32(gMmio.mdpVa, kDma3Base + kSsppOutXy, (static_cast<uint32_t>(py) << 16) | static_cast<uint32_t>(rightX - static_cast<int32_t>(kPhysSeamX)));
            wr32(gMmio.mdpVa, kDma3Base + kSsppSrc0Addr, curAddr);
            wr32(gMmio.mdpVa, kDma3Base + kSsppSrcYstride0, gCursor.rotStride);
            wr32(gMmio.mdpVa, kDma3Base + kSsppSrcFormat, kSsppFormatBgra8888);
            wr32(gMmio.mdpVa, kDma3Base + kSsppSrcUnpackPattern, kSsppUnpackBgra8888);
            wr32(gMmio.mdpVa, kDma3Base + kSsppSrcOpMode, kSsppOpModePeOverride);
            wr32(gMmio.mdpVa, kDma3Base + kSsppMultirectOpMode, 0u);
            programSsppSwPixExt(gMmio.mdpVa, kDma3Base, rightW, uPh);
            flushMask |= kDma3FlushBit;
        }

        uint32_t ext2Left = rd32(gMmio.mdpVa, leftExt2Off) & ~0x0000000fu;
        if (useLeft) ext2Left |= (gCursor.hwStage & 0xfu);
        wr32(gMmio.mdpVa, leftExt2Off, ext2Left);
        if (gFlip.rightLm != gFlip.leftLm) {
            uint32_t ext2Right = rd32(gMmio.mdpVa, rightExt2Off) & ~0x000000f0u;
            if (useRight) ext2Right |= ((gCursor.hwStage & 0xfu) << 4);
            wr32(gMmio.mdpVa, rightExt2Off, ext2Right);
        }
        if (gFlip.ctlUsesFetchActive) {
            uint32_t fetchAct = rd32(gMmio.mdpVa, ctlBase + kCtlFetchPipeActive) & ~(kDma2FetchBit | kDma3FetchBit);
            if (useLeft) fetchAct |= kDma2FetchBit;
            if (useRight) fetchAct |= kDma3FetchBit;
            wr32(gMmio.mdpVa, ctlBase + kCtlFetchPipeActive, fetchAct);
        }
    }

    // Program discovered left/right LM premultiplied alpha blend registers for cursor stage.
    const uint32_t leftLmBase = lmBaseForIdx(gFlip.leftLm);
    const uint32_t rightLmBase = lmBaseForIdx(gFlip.rightLm);
    wr32(gMmio.mdpVa, leftLmBase + gCursor.lmBlendOff + kLmBlendConstAlphaOff, kLmBlendConstAlphaFull);
    wr32(gMmio.mdpVa, leftLmBase + gCursor.lmBlendOff + kLmBlendOpOff, kLmBlendOpPremulti);
    if (gFlip.rightLm != gFlip.leftLm) {
        wr32(gMmio.mdpVa, rightLmBase + gCursor.lmBlendOff + kLmBlendConstAlphaOff, kLmBlendConstAlphaFull);
        wr32(gMmio.mdpVa, rightLmBase + gCursor.lmBlendOff + kLmBlendOpOff, kLmBlendOpPremulti);
    }

    __asm__ volatile("dsb sy" ::: "memory");
    wr32(gMmio.mdpVa, ctlBase + kCtlFlush, flushMask);
    __asm__ volatile("dsb sy" ::: "memory");
    gCursor.visible = true;

    const uint64_t total = gCursor.updateCount + gCursor.moveCount;
    if (&native_ufs_dpu_live && (total <= 4ull || (total & 255ull) == 0ull)) {
        const uint32_t fsr = native_ufs_dpu_live(1u);
        if (fsr != 0xffffffffU && (fsr & kSmmuFaultMask) != 0u) {
            nabu_dpu5_cursor_hide();
            gCursor.faulted = true;
            gCursor.ready = false;
            IOLog("NabuDpu: SMMU fault fsr=0x%08x on HW cursor update #%llu, disabled HW cursor\n",
                  fsr, (unsigned long long)total);
            return false;
        }
    }
    return true;
}

extern "C" IOBufferMemoryDescriptor *nabu_dpu5_flip_get_desc(int bufIndex) {
    if (!gFlip.ready || gFlip.faulted || bufIndex < 0 || bufIndex >= static_cast<int>(kFlipBufCount)) {
        return nullptr;
    }
    return gFlip.bufDesc[bufIndex];
}

extern "C" void nabu_dpu5_format_status(char *buf, size_t bufLen) {
    if (!buf || bufLen == 0u) return;
    const uint32_t smmu = (&native_ufs_dpu_state) ? static_cast<uint32_t>(native_ufs_dpu_state) : 0u;
    const uint64_t vbIrq = __atomic_load_n(&gVblank.irqCount, __ATOMIC_ACQUIRE);
    uint64_t hzX100 = __atomic_load_n(&gVblank.avgHzX100, __ATOMIC_ACQUIRE);
    if (hzX100 == 0ull && vbIrq >= 2ull) {
        const uint64_t t0 = __atomic_load_n(&gVblank.firstAbs, __ATOMIC_ACQUIRE);
        const uint64_t t1 = __atomic_load_n(&gVblank.lastAbs, __ATOMIC_ACQUIRE);
        if (t1 > t0) {
            uint64_t deltaNs = 0;
            absolutetime_to_nanoseconds(t1 - t0, &deltaNs);
            const uint64_t avgUs = (deltaNs / (vbIrq - 1ull)) / 1000ull;
            if (avgUs > 0ull) hzX100 = 100000000ull / avgUs;
        }
    }
    const uint32_t mdpEn = gMmio.mdpVa ? rd32(gMmio.mdpVa, kMdpIntrEn) : 0u;
    const uint32_t mdpSt = gMmio.mdpVa ? rd32(gMmio.mdpVa, kMdpIntrStatus) : 0u;
    const uint32_t mdssSt = gMmio.mdssVa ? rd32(gMmio.mdssVa, kMdssHwIntrStatus) : 0u;
    const uint32_t fc = (gMmio.mdpVa && gVblank.intfBase) ? rd32(gMmio.mdpVa, gVblank.intfBase + kIntfFrameCount) : 0u;
    uint32_t lmOpL = 0u, lmOpR = 0u, bOp0 = 0u, bOp1 = 0u, ctlL0 = 0u, ctlL1 = 0u, ext2L = 0u, ext2R = 0u;
    if (gMmio.mdpVa && gFlip.ctlCount > 0u) {
        const uint32_t lBase = lmBaseForIdx(gFlip.leftLm);
        const uint32_t rBase = lmBaseForIdx(gFlip.rightLm);
        const uint32_t cBase = gFlip.ctls[0].base;
        lmOpL = rd32(gMmio.mdpVa, lBase + kLmOpMode);
        lmOpR = rd32(gMmio.mdpVa, rBase + kLmOpMode);
        bOp0  = rd32(gMmio.mdpVa, lBase + kLmBlendStageBase0 + kLmBlendOpOff);
        bOp1  = rd32(gMmio.mdpVa, lBase + kLmBlendStageBase0 + kLmBlendStageStride + kLmBlendOpOff);
        ctlL0 = rd32(gMmio.mdpVa, cBase + kCtlLayerOffs[gFlip.leftLm]);
        ctlL1 = rd32(gMmio.mdpVa, cBase + kCtlLayerOffs[gFlip.rightLm]);
        ext2L = rd32(gMmio.mdpVa, cBase + kCtlLayerExt2Base + 4u * gFlip.leftLm);
        ext2R = rd32(gMmio.mdpVa, cBase + kCtlLayerExt2Base + 4u * gFlip.rightLm);
    }
    uint32_t pxMid = 0u;
    if (gFlip.ready && gFlip.front >= 0 && gFlip.front < static_cast<int>(kFlipBufCount) &&
        gFlip.bufVa[gFlip.front] && gFlip.pipeCount > 0u) {
        const uint64_t off = (uint64_t(kPhysHeight / 2u) * gFlip.pipes[0].stride) + (uint64_t(kPhysWidth / 2u) * 4u);
        if (off + 4u <= gFlip.bufBytes) {
            pxMid = *reinterpret_cast<const volatile uint32_t *>(
                reinterpret_cast<const volatile uint8_t *>(gFlip.bufVa[gFlip.front]) + off);
        }
    }
    snprintf(buf, bufLen,
             "smmu=0x%08x flipReady=%u fault=%u fail=%u pipes=%u ctls=%u bufs=%u flips=%llu vblankEn=%u vbArmed=%u vbIntf=%u vbIrq=%llu vbSpur=%u vbFault=%u vbHz=%llu.%02llu mdpEn=0x%x mdpSt=0x%x mdssSt=0x%x spiRb=0x%x fc=%u curEn=%u curVis=%u curUpd=%llu curMove=%llu lm=%u/%u ss=%u dSt=%u/%u cSt=%u lmOp=%x/%x bOp=%x/%x ctlL=%x/%x ext2=%x/%x rXy=%x mid=%x",
             smmu,
             gFlip.ready ? 1u : 0u,
             gFlip.faulted ? 1u : 0u,
             gFlip.failCode,
             gFlip.pipeCount,
             gFlip.ctlCount,
             gFlip.ready ? kFlipBufCount : 0u,
             (unsigned long long)gFlip.flipCount,
             gVblank.enabled ? 1u : 0u,
             __atomic_load_n(&gVblank.armed, __ATOMIC_ACQUIRE),
             gVblank.intfId,
             (unsigned long long)vbIrq,
             __atomic_load_n(&gVblank.spurious, __ATOMIC_ACQUIRE),
             __atomic_load_n(&gVblank.faulted, __ATOMIC_ACQUIRE),
             (unsigned long long)(hzX100 / 100ull),
             (unsigned long long)(hzX100 % 100ull),
             mdpEn, mdpSt, mdssSt, gVblank.spiReadback, fc,
             gCursor.ready ? 1u : 0u,
             gCursor.visible ? 1u : 0u,
             (unsigned long long)gCursor.updateCount,
             (unsigned long long)gCursor.moveCount,
             gFlip.leftLm, gFlip.rightLm, gFlip.sourceSplit ? 1u : 0u,
             gFlip.origDesktopHwStage, gFlip.desktopHwStage, gCursor.hwStage,
             lmOpL, lmOpR, bOp0, bOp1, ctlL0, ctlL1, ext2L, ext2R,
             gFlip.rightDesktopOutXy, pxMid);
}
