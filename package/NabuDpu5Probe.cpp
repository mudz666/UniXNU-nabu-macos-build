// SPDX-License-Identifier: BSD-2-Clause-Patent
// Strictly read-only SM8150 DPU 5.0 + apps_smmu hardware reconnaissance probe for Xiaomi Pad 5 (nabu).
// Gated by boot-arg `nabu-dpu-probe=1`. Performs zero MMIO writes, defines no OSMetaClass,
// and has no global constructors. Captures active UEFI/DPU scanout pipeline state to guide
// a zero-copy NativeDpuBackend implementation.
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

extern "C" void nabu_dpu5_probe(void);

namespace {

constexpr uint64_t kMdssBase = 0x0ae00000ull;
constexpr uint64_t kMdssSize = 0x00001000ull;

constexpr uint64_t kMdpBase = 0x0ae01000ull;
constexpr uint64_t kMdpSize = 0x0008f000ull;

constexpr uint64_t kSmmuBase = 0x15000000ull;
constexpr uint64_t kSmmuSize = 0x00100000ull;

struct RoWindow {
    IOMemoryMap *map = nullptr;
    volatile const uint32_t *va = nullptr;
    uint64_t size = 0;
};

RoWindow mapRo(uint64_t base, uint64_t size) {
    RoWindow w;
    IODeviceMemory *mem = IODeviceMemory::withRange(base, size);
    if (!mem) return w;
    w.map = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    mem->release();
    if (!w.map) return w;
    w.va = reinterpret_cast<volatile const uint32_t *>(w.map->getVirtualAddress());
    w.size = w.va ? size : 0;
    return w;
}

void unmapRo(RoWindow &w) {
    if (w.map) w.map->release();
    w.map = nullptr;
    w.va = nullptr;
    w.size = 0;
}

inline uint32_t rd32(const RoWindow &w, uint64_t offset) {
    if (!w.va || offset + 4u > w.size) return 0;
    return w.va[offset >> 2];
}

void probeMdssAndMdp() {
    RoWindow mdss = mapRo(kMdssBase, kMdssSize);
    if (!mdss.va) {
        IOLog("NabuDpu5: mdss map failed @ 0x%llx\n", (unsigned long long)kMdssBase);
    } else {
        IOLog("NabuDpu5: mdss hw=0x%x intr=0x%x ubwc=0x%x\n",
              (unsigned)rd32(mdss, 0x000u),
              (unsigned)rd32(mdss, 0x010u),
              (unsigned)rd32(mdss, 0x144u));
        unmapRo(mdss);
    }

    RoWindow mdp = mapRo(kMdpBase, kMdpSize);
    if (!mdp.va) {
        IOLog("NabuDpu5: mdp map failed @ 0x%llx\n", (unsigned long long)kMdpBase);
        return;
    }

    IOLog("NabuDpu5: mdp intf_sel=0x%x intr_en=0x%x intr_st=0x%x intr2_en=0x%x intr2_st=0x%x\n",
          (unsigned)rd32(mdp, 0x004u),
          (unsigned)rd32(mdp, 0x010u),
          (unsigned)rd32(mdp, 0x014u),
          (unsigned)rd32(mdp, 0x180u),
          (unsigned)rd32(mdp, 0x184u));

    // CTL_0..5
    static const uint32_t kCtlOff[6] = {
        0x1000u, 0x1200u, 0x1400u, 0x1600u, 0x1800u, 0x1a00u,
    };
    for (unsigned i = 0; i < 6u; ++i) {
        const uint32_t b = kCtlOff[i];
        const uint32_t l0 = rd32(mdp, b + 0x00u);
        const uint32_t l1 = rd32(mdp, b + 0x04u);
        const uint32_t l2 = rd32(mdp, b + 0x08u);
        const uint32_t l3 = rd32(mdp, b + 0x0cu);
        const uint32_t l4 = rd32(mdp, b + 0x10u);
        const uint32_t l5 = rd32(mdp, b + 0x24u);
        const uint32_t top = rd32(mdp, b + 0x14u);
        const uint32_t flush = rd32(mdp, b + 0x18u);
        const uint32_t ext0 = rd32(mdp, b + 0x40u);
        const uint32_t ext1 = rd32(mdp, b + 0x44u);
        const uint32_t m3d = rd32(mdp, b + 0xe4u);
        const uint32_t dsc = rd32(mdp, b + 0xe8u);
        const uint32_t intf = rd32(mdp, b + 0xf4u);
        const uint32_t fetch = rd32(mdp, b + 0xfcu);
        if ((l0 | l1 | l2 | l3 | l4 | l5 | top | flush | ext0 | ext1 | m3d | dsc | intf | fetch) == 0u) {
            continue;
        }
        IOLog("NabuDpu5: ctl%u l=%x,%x,%x,%x,%x,%x top=%x fl=%x e=%x,%x m3d=%x dsc=%x intf=%x fetch=%x\n",
              i, (unsigned)l0, (unsigned)l1, (unsigned)l2, (unsigned)l3, (unsigned)l4, (unsigned)l5,
              (unsigned)top, (unsigned)flush, (unsigned)ext0, (unsigned)ext1,
              (unsigned)m3d, (unsigned)dsc, (unsigned)intf, (unsigned)fetch);
    }

    // SSPP: VIG0..3, DMA0..3
    struct PipeSpec {
        const char *name;
        uint32_t off;
    };
    static const PipeSpec kPipes[8] = {
        {"vig0", 0x04000u}, {"vig1", 0x06000u}, {"vig2", 0x08000u}, {"vig3", 0x0a000u},
        {"dma0", 0x24000u}, {"dma1", 0x26000u}, {"dma2", 0x28000u}, {"dma3", 0x2a000u},
    };
    for (unsigned i = 0; i < 8u; ++i) {
        const uint32_t b = kPipes[i].off;
        const uint32_t srcSize = rd32(mdp, b + 0x000u);
        const uint32_t outSize = rd32(mdp, b + 0x00cu);
        const uint32_t addr0 = rd32(mdp, b + 0x014u);
        const uint32_t addr1 = rd32(mdp, b + 0x018u);
        if ((srcSize | outSize | addr0 | addr1) == 0u) {
            continue;
        }
        IOLog("NabuDpu5: %s src=%x sxy=%x out=%x oxy=%x a0=%x a1=%x st0=%x st1=%x fmt=%x unp=%x op=%x sw=%x mr=%x\n",
              kPipes[i].name,
              (unsigned)srcSize,
              (unsigned)rd32(mdp, b + 0x008u),
              (unsigned)outSize,
              (unsigned)rd32(mdp, b + 0x010u),
              (unsigned)addr0,
              (unsigned)addr1,
              (unsigned)rd32(mdp, b + 0x024u),
              (unsigned)rd32(mdp, b + 0x028u),
              (unsigned)rd32(mdp, b + 0x030u),
              (unsigned)rd32(mdp, b + 0x034u),
              (unsigned)rd32(mdp, b + 0x038u),
              (unsigned)rd32(mdp, b + 0x070u),
              (unsigned)rd32(mdp, b + 0x170u));
    }

    // LM_0..5
    static const uint32_t kLmOff[6] = {
        0x44000u, 0x45000u, 0x46000u, 0x47000u, 0x48000u, 0x49000u,
    };
    for (unsigned i = 0; i < 6u; ++i) {
        const uint32_t b = kLmOff[i];
        const uint32_t op = rd32(mdp, b + 0x00u);
        const uint32_t out = rd32(mdp, b + 0x04u);
        if ((op | out) == 0u) continue;
        IOLog("NabuDpu5: lm%u op=0x%x out=0x%x\n", i, (unsigned)op, (unsigned)out);
    }

    // PINGPONG_0..3
    static const uint32_t kPpOff[4] = {
        0x70000u, 0x70800u, 0x71000u, 0x71800u,
    };
    for (unsigned i = 0; i < 4u; ++i) {
        const uint32_t b = kPpOff[i];
        const uint32_t teEn = rd32(mdp, b + 0x00u);
        const uint32_t vsCfg = rd32(mdp, b + 0x04u);
        const uint32_t vsInit = rd32(mdp, b + 0x0cu);
        const uint32_t intCnt = rd32(mdp, b + 0x24u);
        if ((teEn | vsCfg | vsInit | intCnt) == 0u) continue;
        IOLog("NabuDpu5: pp%u te=0x%x vs_cfg=0x%x vs_init=0x%x int_cnt=0x%x\n",
              i, (unsigned)teEn, (unsigned)vsCfg, (unsigned)vsInit, (unsigned)intCnt);
    }

    // INTF_1 (DSI0) & INTF_2 (DSI1), sampled across 20 ms to expose video vs cmd mode & refresh rate.
    struct IntfSpec {
        const char *name;
        uint32_t off;
    };
    static const IntfSpec kIntfs[2] = {
        {"intf1", 0x6a800u}, {"intf2", 0x6b000u},
    };
    uint32_t intfLine0[2] = {}, intfFrame0[2] = {};
    uint32_t intfEn[2] = {};
    for (unsigned i = 0; i < 2u; ++i) {
        const uint32_t b = kIntfs[i].off;
        intfEn[i] = rd32(mdp, b + 0x00u);
        intfLine0[i] = rd32(mdp, b + 0xb0u);
        intfFrame0[i] = rd32(mdp, b + 0xacu);
    }
    IODelay(20000);
    for (unsigned i = 0; i < 2u; ++i) {
        const uint32_t b = kIntfs[i].off;
        const uint32_t cfg = rd32(mdp, b + 0x04u);
        const uint32_t line1 = rd32(mdp, b + 0xb0u);
        const uint32_t frame1 = rd32(mdp, b + 0xacu);
        if ((intfEn[i] | cfg | intfLine0[i] | intfFrame0[i] | line1 | frame1) == 0u) {
            continue;
        }
        IOLog("NabuDpu5: %s en=%x cfg=%x hs=%x vp=%x vs=%x ve=%x hc=%x ln=%x->%x fr=%x->%x\n",
              kIntfs[i].name,
              (unsigned)intfEn[i],
              (unsigned)cfg,
              (unsigned)rd32(mdp, b + 0x08u),
              (unsigned)rd32(mdp, b + 0x0cu),
              (unsigned)rd32(mdp, b + 0x1cu),
              (unsigned)rd32(mdp, b + 0x24u),
              (unsigned)rd32(mdp, b + 0x3cu),
              (unsigned)intfLine0[i], (unsigned)line1,
              (unsigned)intfFrame0[i], (unsigned)frame1);
    }

    // MERGE_3D_0..2
    static const uint32_t kM3dOff[3] = {0x83000u, 0x83100u, 0x83200u};
    for (unsigned i = 0; i < 3u; ++i) {
        const uint32_t mode = rd32(mdp, kM3dOff[i] + 0x00u);
        if (mode != 0u) {
            IOLog("NabuDpu5: m3d%u mode=0x%x\n", i, (unsigned)mode);
        }
    }

    // DSC_0..3
    static const uint32_t kDscOff[4] = {0x80000u, 0x80400u, 0x80800u, 0x80c00u};
    for (unsigned i = 0; i < 4u; ++i) {
        const uint32_t mode = rd32(mdp, kDscOff[i] + 0x00u);
        if (mode != 0u) {
            IOLog("NabuDpu5: dsc%u mode=0x%x\n", i, (unsigned)mode);
        }
    }

    unmapRo(mdp);
}

void probeAppsSmmu() {
    RoWindow smmu = mapRo(kSmmuBase, kSmmuSize);
    if (!smmu.va) {
        IOLog("NabuDpu5: smmu map failed @ 0x%llx\n", (unsigned long long)kSmmuBase);
        return;
    }

    // Avoid reading +0x000 (sCR0): on SM8150 apps_smmu that read hung the caller thread.
    const uint32_t idr0 = rd32(smmu, 0x020u);
    const uint32_t idr1 = rd32(smmu, 0x024u);
    const uint32_t idr2 = rd32(smmu, 0x028u);
    const uint32_t gfsr = rd32(smmu, 0x048u);
    IOLog("NabuDpu5: smmu idr0=0x%x idr1=0x%x idr2=0x%x gfsr=0x%x\n",
          (unsigned)idr0, (unsigned)idr1, (unsigned)idr2, (unsigned)gfsr);

    uint32_t numSmrg = idr0 & 0xffu;
    if (numSmrg > 128u) numSmrg = 128u;
    uint32_t numCb = idr1 & 0xffu;
    if (numCb > 128u) numCb = 128u;
    const uint32_t pages = 1u << (((idr1 >> 28) & 7u) + 1u);
    const uint32_t stride = 1u << ((idr1 >> 31) ? 16u : 12u);

    uint32_t validTotal = 0;
    uint32_t matched = 0;
    uint64_t cbMaskLo = 0;
    uint64_t cbMaskHi = 0;

    for (uint32_t i = 0; i < numSmrg; ++i) {
        const uint32_t smr = rd32(smmu, 0x800u + 4u * i);
        if ((smr & (1u << 31)) == 0u) continue;
        ++validTotal;
        const uint32_t sid = smr & 0x7fffu;
        const uint32_t mask = (smr >> 16) & 0x7fffu;
        const uint32_t s2cr = rd32(smmu, 0xc00u + 4u * i);
        if (((sid & 0xf00u) != 0x800u) && ((sid & 0xf00u) != 0xc00u)) {
            continue;
        }
        ++matched;
        const uint32_t s2crType = (s2cr >> 16) & 3u;
        const uint32_t cb = s2cr & 0xffu;
        IOLog("NabuDpu5: smr[%u] sid=0x%x mask=0x%x s2cr=0x%x type=%u cb=%u\n",
              (unsigned)i, (unsigned)sid, (unsigned)mask, (unsigned)s2cr,
              (unsigned)s2crType, (unsigned)cb);
        if (s2crType == 0u && cb < numCb) {
            bool seen = false;
            if (cb < 64u) {
                const uint64_t bit = 1ull << cb;
                seen = (cbMaskLo & bit) != 0u;
                cbMaskLo |= bit;
            } else {
                const uint64_t bit = 1ull << (cb - 64u);
                seen = (cbMaskHi & bit) != 0u;
                cbMaskHi |= bit;
            }
            if (!seen) {
                const uint64_t cbOff = (uint64_t)(pages + cb) * stride;
                if (cbOff + 0x800u <= kSmmuSize) {
                    IOLog("NabuDpu5: cb[%u] off=0x%llx sctlr=%x tcr2=%x ttbr0=%x:%x tcr=%x mair0=%x fsr=%x\n",
                          (unsigned)cb,
                          (unsigned long long)cbOff,
                          (unsigned)rd32(smmu, cbOff + 0x00u),
                          (unsigned)rd32(smmu, cbOff + 0x10u),
                          (unsigned)rd32(smmu, cbOff + 0x24u),
                          (unsigned)rd32(smmu, cbOff + 0x20u),
                          (unsigned)rd32(smmu, cbOff + 0x30u),
                          (unsigned)rd32(smmu, cbOff + 0x38u),
                          (unsigned)rd32(smmu, cbOff + 0x58u));
                } else {
                    IOLog("NabuDpu5: cb[%u] off=0x%llx out-of-range\n",
                          (unsigned)cb, (unsigned long long)cbOff);
                }
            }
        }
    }

    IOLog("NabuDpu5: smmu summary smrg=%u valid=%u mdp_match=%u num_cb=%u pages=%u stride=0x%x\n",
          (unsigned)numSmrg, (unsigned)validTotal, (unsigned)matched,
          (unsigned)numCb, (unsigned)pages, (unsigned)stride);

    unmapRo(smmu);
}

}  // namespace

extern "C" void nabu_dpu5_probe(void) {
    unsigned enabled = 0;
    PE_parse_boot_argn("nabu-dpu-probe", &enabled, sizeof(enabled));
    if (enabled != 1u) return;

    PE_Video video = {};
    if (!PE_current_console(&video)) {
        IOLog("NabuDpu5: gop base=0x%llx %ux%u rb=%u depth=%u rot=%u\n",
              (unsigned long long)video.v_baseAddr,
              (unsigned)video.v_width,
              (unsigned)video.v_height,
              (unsigned)video.v_rowBytes,
              (unsigned)video.v_depth,
              (unsigned)video.v_rotate);
    }

    probeMdssAndMdp();
    probeAppsSmmu();
}
