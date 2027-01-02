// SPDX-License-Identifier: BSD-2-Clause-Patent
// SM8150 / Snapdragon 860 OSM v1 CPU + L3 Frequency Booster for Xiaomi Pad 5 (nabu).
// Gated by boot-arg `cpufreq=<mode>` (0=off, 1=balanced ~75%, 2=max non-turbo, 3=max LUT with HW LMh 85C clamp).
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <kern/thread_call.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

namespace {

constexpr uint32_t kOsmWindowBytes   = 0x1400u;
constexpr uint32_t kRegEnable        = 0x000u;
constexpr uint32_t kRegDcvsCtrl      = 0x0bcu;
constexpr uint32_t kRegFreqLut       = 0x110u;
constexpr uint32_t kRegCurrentVote   = 0x704u;
constexpr uint32_t kRegPerfState     = 0x920u;
constexpr uint32_t kLutRowStride     = 0x020u;
constexpr uint32_t kLutMaxEntries    = 40u;
constexpr uint32_t kXoRateKhz        = 19200u;
constexpr uint32_t kCpuHwFallbackKhz = 300000u;

struct OsmDomainSpec {
    const char *name;
    uint64_t physBase;
    uint32_t coreCount;
};

constexpr OsmDomainSpec kDomains[4] = {
    {"L3",     0x18321000ULL, 1u},
    {"Silver", 0x18323000ULL, 4u},
    {"Gold",   0x18325800ULL, 3u},
    {"Prime",  0x18327800ULL, 1u},
};

struct OsmDomainState {
    IOMemoryMap *map;
    volatile uint32_t *regs;
    uint32_t lutCount;
    uint32_t targetIdx;
    uint32_t targetKhz;
    uint32_t maxKhz;
    bool enabled;
    bool perCoreDcvs;
};

static OsmDomainState gDomains[4];
static uint32_t gCpuFreqMode;
static bool gStarted;
static thread_call_t gReVoteCall;

static inline uint32_t read32(volatile uint32_t *base, uint32_t offset) {
    return base[offset >> 2];
}

static inline void write32(volatile uint32_t *base, uint32_t offset, uint32_t value) {
    base[offset >> 2] = value;
}

static uint32_t currentVoteMhz(volatile uint32_t *regs) {
    const uint32_t raw = read32(regs, kRegCurrentVote);
    const uint32_t lval = raw & 0x3ffu;
    return (lval * kXoRateKhz) / 1000u;
}

static void applyVote(const OsmDomainSpec &spec, const OsmDomainState &st) {
    if (!st.enabled || !st.regs || st.lutCount == 0) return;
    write32(st.regs, kRegPerfState, st.targetIdx);
    if (st.perCoreDcvs) {
        for (uint32_t c = 1; c < spec.coreCount; ++c) {
            write32(st.regs, kRegPerfState + c * 4u, st.targetIdx);
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

static void initDomain(unsigned idx, uint32_t mode) {
    const OsmDomainSpec &spec = kDomains[idx];
    OsmDomainState &st = gDomains[idx];
    st = {};

    IODeviceMemory *mem = IODeviceMemory::withRange(spec.physBase, kOsmWindowBytes);
    if (!mem) {
        IOLog("NabuCpuFreq: %s failed to create IODeviceMemory @ 0x%llx\n",
              spec.name, (unsigned long long)spec.physBase);
        return;
    }
    IOMemoryMap *map = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    mem->release();
    if (!map) {
        IOLog("NabuCpuFreq: %s failed to map MMIO @ 0x%llx\n",
              spec.name, (unsigned long long)spec.physBase);
        return;
    }
    volatile uint32_t *regs = reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());
    if (!regs) {
        map->release();
        return;
    }

    const uint32_t enableReg = read32(regs, kRegEnable);
    if ((enableReg & 1u) == 0u) {
        IOLog("NabuCpuFreq: %s disabled (REG_ENABLE=0x%x), skipping\n", spec.name, enableReg);
        map->release();
        return;
    }

    const bool perCoreDcvs = (read32(regs, kRegDcvsCtrl) & 1u) != 0u;
    const uint32_t initMhz = currentVoteMhz(regs);
    const uint32_t initPerf = read32(regs, kRegPerfState);

    uint32_t prevKhz = 0;
    uint32_t count = 0;
    uint32_t lastIdx = 0;
    uint32_t lastKhz = 0;
    uint32_t nonTurboIdx = 0;
    uint32_t nonTurboKhz = 0;
    bool haveNonTurbo = false;
    uint32_t lutKhz[kLutMaxEntries] = {};

    for (uint32_t i = 0; i < kLutMaxEntries; ++i) {
        const uint32_t row = read32(regs, kRegFreqLut + i * kLutRowStride);
        const uint32_t src = (row >> 30) & 0x3u;
        const uint32_t coreCount = (row >> 16) & 0x7u;
        const uint32_t lval = row & 0xffu;
        const uint32_t khz = src ? (lval * kXoRateKhz) : kCpuHwFallbackKhz;

        if (i > 0 && khz == prevKhz) {
            break;
        }
        lutKhz[i] = khz;
        count = i + 1u;
        lastIdx = i;
        lastKhz = khz;
        if (coreCount != 1u) {
            nonTurboIdx = i;
            nonTurboKhz = khz;
            haveNonTurbo = true;
        }
        prevKhz = khz;
    }

    if (count == 0) {
        IOLog("NabuCpuFreq: %s empty LUT, skipping\n", spec.name);
        map->release();
        return;
    }

    uint32_t targetIdx = lastIdx;
    uint32_t targetKhz = lastKhz;
    if (mode == 1u) {
        targetIdx = (lastIdx * 3u) / 4u;
        targetKhz = lutKhz[targetIdx];
    } else if (mode == 2u && spec.coreCount > 1u && haveNonTurbo) {
        targetIdx = nonTurboIdx;
        targetKhz = nonTurboKhz;
    }

    st.map = map;
    st.regs = regs;
    st.lutCount = count;
    st.targetIdx = targetIdx;
    st.targetKhz = targetKhz;
    st.maxKhz = lastKhz;
    st.enabled = true;
    st.perCoreDcvs = perCoreDcvs;

    applyVote(spec, st);
    IODelay(200);
    const uint32_t postMhz = currentVoteMhz(regs);

    IOLog("NabuCpuFreq: %s lut=%u dcvs=%u init=%uMHz(idx=%u) -> vote idx=%u(%uMHz, max=%uMHz) cur=%uMHz\n",
          spec.name, count, perCoreDcvs ? 1u : 0u, initMhz, initPerf,
          targetIdx, targetKhz / 1000u, lastKhz / 1000u, postMhz);
}

static void reVoteCallback(thread_call_param_t, thread_call_param_t) {
    for (unsigned i = 0; i < 4; ++i) {
        const OsmDomainSpec &spec = kDomains[i];
        const OsmDomainState &st = gDomains[i];
        if (!st.enabled || !st.regs) continue;
        const uint32_t beforeMhz = currentVoteMhz(st.regs);
        applyVote(spec, st);
        IODelay(200);
        const uint32_t afterMhz = currentVoteMhz(st.regs);
        IOLog("NabuCpuFreq: re-vote(+10s) %s idx=%u(%uMHz) before=%uMHz after=%uMHz\n",
              spec.name, st.targetIdx, st.targetKhz / 1000u, beforeMhz, afterMhz);
    }
}

}  // namespace

extern "C" unsigned nabu_cpu_vote_mhz(unsigned domain) {
    if (domain >= 4 || !gDomains[domain].enabled || !gDomains[domain].regs) return 0;
    return currentVoteMhz(gDomains[domain].regs);
}

extern "C" void nabu_cpufreq_start(void) {
    if (gStarted) return;
    gStarted = true;

    unsigned mode = 0;
    if (!PE_parse_boot_argn("cpufreq", &mode, sizeof(mode)) || mode < 1u) {
        return;
    }
    gCpuFreqMode = mode;
    IOLog("NabuCpuFreq: SM8150 OSM v1 boost starting (cpufreq=%u)\n", mode);

    bool anyEnabled = false;
    for (unsigned i = 0; i < 4; ++i) {
        initDomain(i, mode);
        if (gDomains[i].enabled) anyEnabled = true;
    }

    if (anyEnabled) {
        gReVoteCall = thread_call_allocate(reVoteCallback, nullptr);
        if (gReVoteCall) {
            uint64_t deadline = 0;
            clock_interval_to_deadline(10u, NSEC_PER_SEC, &deadline);
            thread_call_enter_delayed(gReVoteCall, deadline);
        }
    }
}
