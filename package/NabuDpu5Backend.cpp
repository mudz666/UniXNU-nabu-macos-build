// SPDX-License-Identifier: BSD-2-Clause-Patent
// SM8150 DPU 5.0 zero-copy direct scanout backend for Xiaomi Pad 5 (nabu) on macOS 27.3.
// Registers NativeDpuBackendOps with UniXNU GopFramebuffer/NativeLegacyDisplay when
// `dpu-scanout=2` and ShengUfs reports a successful apps_smmu bank takeover.
// Baseline offsets and values verified against live nabu hardware capture (run 53253971055)
// and buhuo666/xiaomi-pad5-nabu-ipad-os NabuDpuScanoutCore.cpp.
#include "NativeDpuBackend.h"
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>

extern "C" volatile uint32_t native_ufs_dpu_state;
extern "C" uint32_t native_ufs_dpu_live(unsigned reg);
extern "C" void nabu_dpu5_backend_init(void);

namespace {

constexpr uint64_t kMdssBase = 0x0ae00000ull;
constexpr uint32_t kMdssSize = 0x00084208u;

// Verified SM8150 MDSS-root-relative offsets (NOT +0x1000 DPU child).
constexpr uint32_t kHwVersion = 0x0000u;

constexpr uint32_t kCtl0 = 0x2000u;
constexpr uint32_t kCtlLayer0 = 0x00u;
constexpr uint32_t kCtlLayer1 = 0x04u;
constexpr uint32_t kCtlTop = 0x14u;
constexpr uint32_t kCtlFlush = 0x18u;
constexpr uint32_t kCtlMerge3d = 0xe4u;
constexpr uint32_t kCtlDsc = 0xe8u;
constexpr uint32_t kCtlIntf = 0xf4u;

constexpr uint32_t kVig0 = 0x5000u;
constexpr uint32_t kVig1 = 0x7000u;
constexpr uint32_t kSsppSrcSize = 0x00u;
constexpr uint32_t kSsppSrcXy = 0x08u;
constexpr uint32_t kSsppOutSize = 0x0cu;
constexpr uint32_t kSsppOutXy = 0x10u;
constexpr uint32_t kSsppAddr0 = 0x14u;
constexpr uint32_t kSsppStride0 = 0x24u;
constexpr uint32_t kSsppFmt = 0x30u;
constexpr uint32_t kSsppUnpack = 0x34u;

constexpr uint32_t kLm0OutSize = 0x45004u;
constexpr uint32_t kLm1OutSize = 0x46004u;

constexpr uint32_t kIntf1 = 0x6b800u;
constexpr uint32_t kIntf2 = 0x6c000u;
constexpr uint32_t kIntfEn = 0x00u;
constexpr uint32_t kIntfFrame = 0xacu;
constexpr uint32_t kIntfLine = 0xb0u;

constexpr uint32_t kPanelWidth = 1600u;
constexpr uint32_t kPanelHeight = 2560u;
constexpr uint32_t kGopPhysical = 0x9c000000u;
constexpr uint32_t kGopStride = 6400u;
constexpr uint32_t kDpuFaultMask = 0xc00001feu;

struct Dpu5State {
    IOMemoryMap *mdssMap;
    volatile uint32_t *mdss;
    bool registered;
    bool haveSubmitFrame;
    bool loggedSubmit, loggedPoll;
    bool loggedFirstFlip;
    bool loggedFirstLatch;
    bool loggedFault;
    uint32_t submitFrame[2];
    uint32_t lastIova;
    uint32_t lastStride;
};

static Dpu5State gState;

// NativeLegacyDisplay also reads bit 31 directly. Leave it clear on failure.
constexpr uint32_t kBackendFailure = 0x5ead0006u;
constexpr bool bankReady(uint32_t state) {
    return state == 0x80000002u;
}
static_assert(bankReady(0x80000002u) && !bankReady(0xdead0001u) &&
              !bankReady(0u) && (kBackendFailure >> 31) == 0u, "DPU state encoding");
static NativeDpuBackendOps gOps;

inline uint32_t rd32(const Dpu5State *s, uint32_t off) {
    return s->mdss[off >> 2];
}

inline void wr32(Dpu5State *s, uint32_t off, uint32_t val) {
    s->mdss[off >> 2] = val;
}

bool readStableFrameCounters(const Dpu5State *s, uint32_t outFrame[2]) {
    for (unsigned i = 0; i < 2u; ++i) {
        const uint32_t base = i ? kIntf2 : kIntf1;
        if ((rd32(s, base + kIntfEn) & 1u) == 0u) return false;
        bool stable = false;
        for (unsigned tries = 0; tries < 4u; ++tries) {
            const uint32_t before = rd32(s, base + kIntfFrame);
            (void)rd32(s, base + kIntfLine);
            const uint32_t after = rd32(s, base + kIntfFrame);
            if (before == after) {
                outFrame[i] = after;
                stable = true;
                break;
            }
        }
        if (!stable) return false;
    }
    return true;
}

bool checkExpected(const Dpu5State *s, uint32_t off, uint32_t expected) {
    const uint32_t got = rd32(s, off);
    if (got != expected) {
        IOLog("NabuDpu5Backend: topology mismatch off=0x%x expected=0x%x got=0x%x\n",
              (unsigned)off, (unsigned)expected, (unsigned)got);
        return false;
    }
    return true;
}

bool verifyTopology(const Dpu5State *s) {
    struct Expect {
        uint32_t off;
        uint32_t val;
    };
    static const Expect kExpected[] = {
        {kHwVersion, 0x50000001u},
        {kCtl0 + kCtlLayer0, 0x01000005u},
        {kCtl0 + kCtlLayer1, 0x01000028u},
        {kCtl0 + kCtlTop, 0u},
        {kCtl0 + kCtlMerge3d, 0u},
        {kCtl0 + kCtlDsc, 0u},
        {kCtl0 + kCtlIntf, 6u},
        {kVig0 + kSsppSrcSize, 0x0a000320u},
        {kVig0 + kSsppSrcXy, 0u},
        {kVig0 + kSsppOutSize, 0x0a000320u},
        {kVig0 + kSsppOutXy, 0u},
        {kVig0 + kSsppFmt, 0x000237ffu},
        {kVig0 + kSsppUnpack, 0x03020001u},
        {kVig1 + kSsppSrcSize, 0x0a000320u},
        {kVig1 + kSsppSrcXy, 0x00000320u},
        {kVig1 + kSsppOutSize, 0x0a000320u},
        {kVig1 + kSsppOutXy, 0x00000320u},
        {kVig1 + kSsppFmt, 0x000237ffu},
        {kVig1 + kSsppUnpack, 0x03020001u},
        {kLm0OutSize, 0x0a000320u},
        {kLm1OutSize, 0x0a000320u},
        {kIntf1 + kIntfEn, 1u},
        {kIntf2 + kIntfEn, 1u},
    };
    for (unsigned i = 0; i < sizeof(kExpected) / sizeof(kExpected[0]); ++i) {
        if (!checkExpected(s, kExpected[i].off, kExpected[i].val)) return false;
    }
    return true;
}

bool dpu5Start(void *ctx, uint32_t width, uint32_t height, uint32_t hz) {
    auto *s = static_cast<Dpu5State *>(ctx);
    if (!s || !s->mdss || width != kPanelWidth || height != kPanelHeight) {
        IOLog("NabuDpu5Backend: start rejected %ux%u @ %uHz\n",
              (unsigned)width, (unsigned)height, (unsigned)hz);
        return false;
    }
    s->haveSubmitFrame = false;
    s->loggedSubmit = s->loggedPoll = false;
    s->loggedFirstFlip = false;
    s->loggedFirstLatch = false;
    s->loggedFault = false;
    s->lastIova = kGopPhysical;
    s->lastStride = kGopStride;
    IOLog("NabuDpu5Backend: started %ux%u @ %uHz\n",
          (unsigned)width, (unsigned)height, (unsigned)hz);
    return true;
}

void dpu5Stop(void *ctx) {
    auto *s = static_cast<Dpu5State *>(ctx);
    if (!s || !s->mdss) return;
    wr32(s, kVig0 + kSsppAddr0, kGopPhysical);
    wr32(s, kVig1 + kSsppAddr0, kGopPhysical);
    wr32(s, kVig0 + kSsppStride0, kGopStride & 0xffffu);
    wr32(s, kVig1 + kSsppStride0, kGopStride & 0xffffu);
    __asm__ volatile("dsb sy" ::: "memory");
    wr32(s, kCtl0 + kCtlFlush, 0x3u);
    __asm__ volatile("dsb sy" ::: "memory");
    s->haveSubmitFrame = false;
    s->lastIova = kGopPhysical;
    s->lastStride = kGopStride;
    IOLog("NabuDpu5Backend: stopped (restored boot GOP 0x%x)\n", (unsigned)kGopPhysical);
}

bool dpu5CanScanout(void *ctx, const native_dpu::LayerDesc *layers, uint32_t layerCount) {
    (void)ctx;
    if (!layers || layerCount != 1u) return false;
    const native_dpu::LayerDesc &l = layers[0];
    const native_dpu::Geometry full = {0u, 0u, kPanelWidth, kPanelHeight, 0u, 0u, kPanelWidth, kPanelHeight};
    return l.active &&
           !l.ubwc.active &&
           !l.video.enabled() &&
           l.format == native_dpu::kFmtBgra8 &&
           l.geom == full &&
           l.iova != 0u &&
           (l.iova & 3u) == 0u &&
           l.stride >= kGopStride &&
           l.stride <= 65535u &&
           (l.stride & 3u) == 0u;
}

bool dpu5Present(void *ctx, const native_dpu::LayerDesc *layers, uint32_t layerCount,
                 bool fastFlip, uint64_t *outLatchHint) {
    (void)fastFlip;
    (void)outLatchHint;
    auto *s = static_cast<Dpu5State *>(ctx);
    if (!s || !s->mdss || !dpu5CanScanout(ctx, layers, layerCount)) return false;

    const uint32_t iova = layers[0].iova;
    const uint32_t stride = layers[0].stride & 0xffffu;

    if (!s->loggedSubmit) {
        s->loggedSubmit = true;
        IOLog("NabuDpu5Backend: first submit iova=0x%x stride=%u\n", (unsigned)iova, (unsigned)stride);
    }
    unsigned waited = 0;
    while ((rd32(s, kCtl0 + kCtlFlush) & 3u) != 0u && waited < 100u) {
        IODelay(20);
        ++waited;
    }
    if ((rd32(s, kCtl0 + kCtlFlush) & 3u) != 0u) {
        IOLog("NabuDpu5Backend: present busy ctl_flush=0x%x\n",
              (unsigned)rd32(s, kCtl0 + kCtlFlush));
        return false;
    }

    // Both pipes fetch the same base IOVA; VIG1's inherited SRC_XY.x=800 selects the right half.
    wr32(s, kVig0 + kSsppAddr0, iova);
    wr32(s, kVig1 + kSsppAddr0, iova);
    wr32(s, kVig0 + kSsppStride0, stride);
    wr32(s, kVig1 + kSsppStride0, stride);
    __asm__ volatile("dsb sy" ::: "memory");
    wr32(s, kCtl0 + kCtlFlush, 0x3u);
    __asm__ volatile("dsb sy" ::: "memory");

    s->haveSubmitFrame = readStableFrameCounters(s, s->submitFrame);
    s->lastIova = iova;
    s->lastStride = stride;

    if (!s->loggedFirstFlip) {
        s->loggedFirstFlip = true;
        IOLog("NabuDpu5Backend: first flip iova=0x%x stride=%u fr=%u/%u\n",
              (unsigned)iova, (unsigned)stride,
              (unsigned)s->submitFrame[0], (unsigned)s->submitFrame[1]);
    }
    return true;
}

bool dpu5Blank(void *ctx, bool blankOn) {
    (void)ctx;
    (void)blankOn;
    return false;
}

bool dpu5PollLatched(void *ctx, uint64_t *outConfirmAbs) {
    auto *s = static_cast<Dpu5State *>(ctx);
    if (!s || !s->mdss) return false;
    if (!s->loggedPoll) {
        s->loggedPoll = true;
        IOLog("NabuDpu5Backend: first poll\n");
    }
    if ((rd32(s, kCtl0 + kCtlFlush) & 3u) != 0u) return false;

    uint32_t cur[2] = {0u, 0u};
    if (s->haveSubmitFrame) {
        if (!readStableFrameCounters(s, cur)) return false;
        for (unsigned i = 0; i < 2u; ++i) {
            const uint32_t delta = cur[i] - s->submitFrame[i];
            if (delta == 0u) return false;
        }
    }

    const uint32_t fsr = native_ufs_dpu_live(1u);
    if ((fsr & kDpuFaultMask) != 0u && !s->loggedFault) {
        s->loggedFault = true;
        IOLog("NabuDpu5Backend: SMMU fault fsr=0x%x iova=0x%x stride=%u\n",
              (unsigned)fsr, (unsigned)s->lastIova, (unsigned)s->lastStride);
    }

    if ((fsr & kDpuFaultMask) != 0u) return false;
    if (!s->loggedFirstLatch) {
        s->loggedFirstLatch = true;
        IOLog("NabuDpu5Backend: first latch ok fr=%u/%u fsr=0x%x\n",
              (unsigned)cur[0], (unsigned)cur[1], (unsigned)fsr);
    }

    s->haveSubmitFrame = false;
    if (outConfirmAbs) *outConfirmAbs = mach_absolute_time();
    return true;
}

uint32_t dpu5FrameCounter(void *ctx) {
    auto *s = static_cast<Dpu5State *>(ctx);
    if (!s || !s->mdss) return 0u;
    return rd32(s, kIntf1 + kIntfFrame);
}

}  // namespace

extern "C" void nabu_dpu5_backend_init(void) {
    if (gState.registered) return;

    unsigned mode = 0u;
    PE_parse_boot_argn("dpu-scanout", &mode, sizeof(mode));
    const uint32_t smmuState = native_ufs_dpu_state;
    if (mode < 2u || !bankReady(smmuState)) {
        IOLog("NabuDpu5Backend: inactive mode=%u smmu_state=0x%x\n",
              (unsigned)mode, (unsigned)smmuState);
        return;
    }

    IODeviceMemory *mem = IODeviceMemory::withRange(kMdssBase, kMdssSize);
    if (!mem) {
        IOLog("NabuDpu5Backend: MDSS memory descriptor failed @ 0x%llx\n",
              (unsigned long long)kMdssBase);
        native_ufs_dpu_state = kBackendFailure;
        return;
    }
    IOMemoryMap *map = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    mem->release();
    if (!map) {
        IOLog("NabuDpu5Backend: MDSS map failed @ 0x%llx\n",
              (unsigned long long)kMdssBase);
        native_ufs_dpu_state = kBackendFailure;
        return;
    }

    gState.mdssMap = map;
    gState.mdss = reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());
    if (!gState.mdss || !verifyTopology(&gState)) {
        gState.mdss = nullptr;
        gState.mdssMap = nullptr;
        map->release();
        // Prevent NativeLegacyDisplay::startDirect() from touching SM8550 DPU 9.2 (0x15018).
        native_ufs_dpu_state = kBackendFailure;
        IOLog("NabuDpu5Backend: disabled due to topology mismatch\n");
        return;
    }

    gState.lastIova = kGopPhysical;
    gState.lastStride = kGopStride;
    memset(&gOps, 0, sizeof(gOps));
    gOps.abiVersion = native_dpu::kBackendAbiVersionV2;
    gOps.structSize = sizeof(NativeDpuBackendOps);
    gOps.capabilities = native_dpu::kCapFastFlip;
    gOps.name = "NabuDpu5";
    gOps.context = &gState;
    gOps.start = dpu5Start;
    gOps.stop = dpu5Stop;
    gOps.canScanout = dpu5CanScanout;
    gOps.present = dpu5Present;
    gOps.blank = dpu5Blank;
    gOps.pollLatched = dpu5PollLatched;
    gOps.frameCounter = dpu5FrameCounter;

    if (native_dpu_register_backend(&gOps) == 0) {
        gState.registered = true;
        IOLog("NabuDpu5Backend: registered (smmu_state=0x%x mdss=0x%llx)\n",
              (unsigned)smmuState, (unsigned long long)kMdssBase);
    } else {
        gState.mdss = nullptr;
        gState.mdssMap = nullptr;
        map->release();
        native_ufs_dpu_state = kBackendFailure;
        IOLog("NabuDpu5Backend: registration failed\n");
    }
}
