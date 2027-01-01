// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu) Kinetic KTZ8866 backlight driver on SM8150 GENI I2C0 (0x00880000, addr 0x11).
// Gated by nabu-backlight=1, strictly fail-safe. Publishes AppleARMBacklight for macOS CoreBrightness
// / Control Center / System Settings -> Displays and exports sheng_backlight_set_level() for
// NativeLegacyDisplay IOMFBBrightnessLevel.
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include "GeniI2c.h"

extern "C" {
extern kmod_info_t g_kernel_kmod_info;
void nabu_backlight_static_init(void) __asm__("__GLOBAL__sub_I_NabuBacklight.cpp");
void nabu_backlight_probe(void);
IOReturn sheng_backlight_set_level(int32_t level_q16);
}

#ifdef __APPLE__
#define NABU_BL_RO_CONST __attribute__((section("__DATA_CONST,__const")))
#else
#define NABU_BL_RO_CONST
#endif

namespace {

constexpr uint64_t kGccBase = 0x00100000ull;
constexpr uint64_t kGccSize = 0x00060000ull;
constexpr uint32_t kGccVote = 0x5200cu;
constexpr uint32_t kVoteBits = (1u << 6) | (1u << 7) | (1u << 10);
constexpr uint32_t kHaltRegs[3] = {0x17004u, 0x17008u, 0x17144u};

constexpr uint64_t kSeBase = 0x00880000ull;
constexpr uint64_t kSeSize = 0x00004000ull;

constexpr uint8_t kKtzAddr = 0x11u;
constexpr uint8_t kRegBrtLsb = 0x04u;
constexpr uint8_t kRegBrtMsb = 0x05u;
constexpr uint8_t kRegBlEn = 0x08u;
constexpr uint8_t kBlEnBit = 1u << 6;

constexpr uint32_t kMinSafeLevel = 32u;
constexpr uint32_t kMinLevel = 100u;
constexpr uint32_t kMaxLevel = 2047u;
constexpr uint32_t kMinNits = 1u;
constexpr uint32_t kMinMilliNits = 1355u;
constexpr uint32_t kMidNits = 114u;
constexpr uint32_t kMaxNits = 500u;

constexpr uint32_t kStepMs = 16u;
constexpr uint32_t kPollMs = 1u;
constexpr uint32_t kStepDeadlineMs = 25u;

// 17-entry marketing table (DBV 100..2047 -> 1.355..500.00 nits, signed 16.16 nits).
static const int32_t kMacMarketingTable[17] NABU_BL_RO_CONST = {
    0x00015ae1, 0x0001f646, 0x0002d53f, 0x00041a5e,
    0x0005f127, 0x0008947b, 0x000c6d50, 0x0011ff3b,
    0x001a10e5, 0x0025a2d1, 0x0036824e, 0x004ef1aa,
    0x0071fcee, 0x00a516c9, 0x00ef18d5, 0x01593ba6,
    (int32_t)(kMaxNits << 16),
};

struct Window {
    IOMemoryMap *map = nullptr;
    volatile uint32_t *va = nullptr;
};

Window gGcc, gSe;
volatile uint64_t gRequest = 0;

bool mapWindow(Window &w, uint64_t base, uint64_t size) {
    IODeviceMemory *mem = IODeviceMemory::withRange(base, size);
    w.map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    w.va = w.map ? reinterpret_cast<volatile uint32_t *>(w.map->getVirtualAddress()) : nullptr;
    return w.va != nullptr;
}

inline uint32_t rd32(volatile uint32_t *base, uint32_t reg) { return base[reg / 4u]; }
inline void wr32(volatile uint32_t *base, uint32_t reg, uint32_t val) {
    base[reg / 4u] = val;
    __asm__ volatile("dsb sy" ::: "memory");
}

uint32_t ioRead(void *ctx, uint32_t reg) { return rd32(static_cast<volatile uint32_t *>(ctx), reg); }
void ioWrite(void *ctx, uint32_t reg, uint32_t val) { wr32(static_cast<volatile uint32_t *>(ctx), reg, val); }

bool syncXfer(GeniI2c *bus, int startRc) {
    if (startRc != 0) return false;
    int res = GeniPending;
    for (unsigned step = 0; step < 3 && res == GeniPending; ++step) {
        for (unsigned i = 0; i < 1250 && res == GeniPending; ++i) {
            res = geni_i2c_poll(bus);
            if (res == GeniPending) IODelay(20);
        }
        if (res == GeniPending) res = geni_i2c_timeout(bus);
    }
    return res == GeniDone;
}

}  // namespace

class NabuBacklight;
static NabuBacklight *volatile gBacklightInstance = nullptr;

class NabuBacklight : public IOService {
    OSDeclareDefaultStructors(NabuBacklight)

    enum Step : uint8_t {
        StepNone,
        StepWriteBlEnPre,
        StepWriteLsb,
        StepWriteMsb,
        StepWriteBlEnPost,
    };

    GeniI2c bus = {};
    Step step = StepNone;
    bool blEnValid = false;
    bool blEnabled = true;
    uint8_t blEnBase = 0;
    int32_t written = -1;
    uint32_t sending = 0;
    uint64_t deadline = 0;

    IOWorkLoop *loop = nullptr;
    IOTimerEventSource *fade = nullptr;
    IOTimerEventSource *tick = nullptr;
    IOTimerEventSource *request = nullptr;

    uint32_t level = kMaxLevel / 2;
    uint32_t from = 0;
    uint32_t to = 0;
    uint32_t target = kMaxLevel / 2;
    uint64_t startAbs = 0;
    uint64_t periodAbs = 0;
    bool published = false;

    static inline const OSMetaClass *gAppleClass = nullptr;
    static inline bool gImpersonating = false;

    static uint64_t now() { return mach_absolute_time(); }
    static uint64_t after(uint32_t ms) {
        uint64_t delta = 0;
        nanoseconds_to_absolutetime((uint64_t)ms * NSEC_PER_MSEC, &delta);
        return now() + delta;
    }

    static uint32_t clampLevel(uint32_t v) {
        if (v == 0) return 0;
        if (v < kMinSafeLevel) return kMinSafeLevel;
        if (v > kMaxLevel) return kMaxLevel;
        return v;
    }

    void kick() {
        if (geni_i2c_busy(&bus)) return;
        if (written == (int32_t)target) {
            step = StepNone;
            return;
        }
        sending = target;
        int rc = 0;
        if (sending > 0 && blEnValid && !blEnabled) {
            step = StepWriteBlEnPre;
            rc = geni_i2c_start_write(&bus, kRegBlEn, static_cast<uint8_t>(blEnBase | kBlEnBit));
        } else {
            step = StepWriteLsb;
            rc = geni_i2c_start_write(&bus, kRegBrtLsb, static_cast<uint8_t>(sending & 0x7u));
        }
        if (rc != 0) {
            step = StepNone;
            return;
        }
        deadline = after(kStepDeadlineMs);
    }

    void finished(int result) {
        const bool ok = (result == GeniDone);
        int rc = 0;
        switch (step) {
        case StepWriteBlEnPre:
            if (ok) {
                blEnabled = true;
                step = StepWriteLsb;
                rc = geni_i2c_start_write(&bus, kRegBrtLsb, static_cast<uint8_t>(sending & 0x7u));
            } else {
                written = (int32_t)sending;
            }
            break;
        case StepWriteLsb:
            if (ok) {
                step = StepWriteMsb;
                rc = geni_i2c_start_write(&bus, kRegBrtMsb, static_cast<uint8_t>((sending >> 3) & 0xffu));
            } else {
                written = (int32_t)sending;
            }
            break;
        case StepWriteMsb:
            written = (int32_t)sending;
            if (ok && sending == 0 && target == 0 && blEnValid && blEnabled) {
                step = StepWriteBlEnPost;
                rc = geni_i2c_start_write(&bus, kRegBlEn, static_cast<uint8_t>(blEnBase & ~kBlEnBit));
            }
            break;
        case StepWriteBlEnPost:
            if (ok) blEnabled = false;
            break;
        default:
            break;
        }
        (void)rc;
        if (geni_i2c_busy(&bus)) {
            deadline = after(kStepDeadlineMs);
            return;
        }
        step = StepNone;
        kick();
    }

    void armTick() {
        if (!geni_i2c_busy(&bus)) {
            tick->cancelTimeout();
            return;
        }
        tick->setTimeoutMS(kPollMs);
    }

    void service() {
        const int res = geni_i2c_poll(&bus);
        if (res != GeniPending) finished(res);
        if (geni_i2c_busy(&bus) && now() >= deadline) {
            const int tres = geni_i2c_timeout(&bus);
            if (tres != GeniPending) finished(tres);
            else deadline = after(kStepDeadlineMs);
        }
        armTick();
    }

    static void tickFired(OSObject *owner, IOTimerEventSource *) {
        if (NabuBacklight *self = static_cast<NabuBacklight *>(owner)) self->service();
    }

    static void requestFired(OSObject *owner, IOTimerEventSource *) {
        NabuBacklight *self = static_cast<NabuBacklight *>(owner);
        if (!self) return;
        const uint64_t req = __atomic_exchange_n(&gRequest, 0ull, __ATOMIC_ACQUIRE);
        if (req >> 63) {
            self->beginFade(static_cast<uint32_t>((req >> 16) & 0xffffu), static_cast<uint32_t>(req & 0xffffu));
        }
    }

    void setLevel(uint32_t value) {
        target = clampLevel(value);
        kick();
        armTick();
    }

    static void fadeStep(OSObject *owner, IOTimerEventSource *sender) {
        NabuBacklight *self = static_cast<NabuBacklight *>(owner);
        if (!self) return;
        const uint64_t elapsed = now() - self->startAbs;
        uint32_t next = self->to;
        if (elapsed < self->periodAbs) {
            next = static_cast<uint32_t>(
                (int64_t)self->from + ((int64_t)self->to - (int64_t)self->from) * (int64_t)elapsed / (int64_t)self->periodAbs);
        }
        if (next != self->level) {
            self->setLevel(next);
            self->level = next;
        }
        if (next != self->to) sender->setTimeoutMS(kStepMs);
    }

    void beginFade(uint32_t goal, uint32_t ms) {
        fade->cancelTimeout();
        from = level;
        to = clampLevel(goal);
        startAbs = now();
        nanoseconds_to_absolutetime((uint64_t)ms * NSEC_PER_MSEC, &periodAbs);
        fadeStep(this, fade);
    }

    bool impersonate() {
        const OSSymbol *name = OSSymbol::withCString("AppleARMBacklight");
        gAppleClass = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
        OSSafeReleaseNULL(name);
        if (!gAppleClass) return false;
        __atomic_store_n(&gImpersonating, true, __ATOMIC_RELEASE);
        return true;
    }

    void publish(uint32_t value) {
        OSDictionary *brightness = OSDictionary::withCapacity(3);
        OSDictionary *milliNits = OSDictionary::withCapacity(3);
        OSDictionary *parameters = OSDictionary::withCapacity(2);
        OSNumber *min = OSNumber::withNumber(0ULL, 32);
        OSNumber *max = OSNumber::withNumber(kMaxLevel, 32);
        OSNumber *current = OSNumber::withNumber(value, 32);
        OSNumber *minMilli = OSNumber::withNumber(kMinMilliNits, 32);
        OSNumber *maxMilli = OSNumber::withNumber(kMaxNits * 1000ULL, 32);
        OSNumber *currentMilli = OSNumber::withNumber(milliNitsForLevel(value), 32);
        if (brightness && milliNits && parameters && min && max && current && minMilli && maxMilli && currentMilli) {
            brightness->setObject("min", min);
            brightness->setObject("max", max);
            brightness->setObject("value", current);
            milliNits->setObject("min", minMilli);
            milliNits->setObject("max", maxMilli);
            milliNits->setObject("value", currentMilli);
            parameters->setObject("brightness", brightness);
            parameters->setObject("BrightnessMilliNits", milliNits);
            setProperty("IODisplayParameters", parameters);
        }
        OSSafeReleaseNULL(min);
        OSSafeReleaseNULL(max);
        OSSafeReleaseNULL(current);
        OSSafeReleaseNULL(minMilli);
        OSSafeReleaseNULL(maxMilli);
        OSSafeReleaseNULL(currentMilli);
        OSSafeReleaseNULL(brightness);
        OSSafeReleaseNULL(milliNits);
        OSSafeReleaseNULL(parameters);
    }

    void publishCalibration() {
        if (OSData *marketing = OSData::withBytes(kMacMarketingTable, sizeof kMacMarketingTable)) {
            setProperty("backlight-marketing-table", marketing);
            marketing->release();
        }
        if (OSData *value = OSData::withBytes(&kMacMarketingTable[16], sizeof kMacMarketingTable[16])) {
            setProperty("LmaxProduct", value);
            value->release();
        }
        const struct { const char *key; uint32_t nits; } products[] = {
            {"LminProduct", kMinNits},
            {"LmidProduct", kMidNits},
        };
        for (const auto &p : products) {
            if (OSNumber *v = OSNumber::withNumber(p.nits, 32)) {
                setProperty(p.key, v);
                v->release();
            }
        }
        OSDictionary *cal = OSDictionary::withCapacity(6);
        if (!cal) return;
        const struct { const char *key; uint32_t nits; } fields[] = {
            {"lMinProduct", (uint32_t)kMacMarketingTable[0]},
            {"lMidProduct", (uint32_t)kMacMarketingTable[12]},
            {"lMaxProduct", (uint32_t)kMacMarketingTable[16]},
            {"lMinPanel", (uint32_t)kMacMarketingTable[0]},
            {"lMidPanel", (uint32_t)kMacMarketingTable[12]},
            {"lMaxPanel", (uint32_t)kMacMarketingTable[16]},
        };
        for (const auto &f : fields) {
            if (OSNumber *n = OSNumber::withNumber(f.nits, 32)) {
                cal->setObject(f.key, n);
                n->release();
            }
        }
        setProperty("backlight-calibration-parameters", cal);
        cal->release();
    }

public:
    static uint32_t milliNitsForLevel(uint32_t value) {
        if (value == 0) return 0;
        if (value <= kMinLevel) return kMinMilliNits;
        if (value >= kMaxLevel) return kMaxNits * 1000u;
        static const uint64_t kExpBitQ24[11] NABU_BL_RO_CONST = {
            16828228, 16879396, 16982198, 17189684, 17612293, 18488935,
            20375295, 24745026, 36496897, 79394785, 375719779
        };
        uint64_t acc = 1ULL << 24;
        for (unsigned bit = 0; bit < 11; ++bit) {
            if ((value >> bit) & 1u) acc = (acc * kExpBitQ24[bit] + (1ULL << 23)) >> 24;
        }
        const uint32_t milli = static_cast<uint32_t>((acc * 1000 + (1ULL << 23)) >> 24);
        return milli < kMinMilliNits ? kMinMilliNits : milli > kMaxNits * 1000u ? kMaxNits * 1000u : milli;
    }

    static uint32_t levelForNits(int32_t fixed) {
        if (fixed <= 0) return 0;
        if (fixed <= kMacMarketingTable[0]) return kMinLevel;
        if (fixed >= (int32_t)(kMaxNits << 16)) return kMaxLevel;
        const uint64_t targetMilli = ((uint64_t)(uint32_t)fixed * 1000 + (1ULL << 15)) >> 16;
        uint32_t low = kMinLevel, high = kMaxLevel;
        while (low < high) {
            const uint32_t mid = low + (high - low + 1) / 2;
            if (milliNitsForLevel(mid) <= targetMilli) low = mid;
            else high = mid - 1;
        }
        return low;
    }

    bool startBacklight(const GeniI2c &probedBus, uint32_t initLevel, bool hasBlEn, uint8_t initBlEn) {
        bus = probedBus;
        blEnValid = hasBlEn;
        blEnBase = initBlEn;
        blEnabled = !hasBlEn || ((initBlEn & kBlEnBit) != 0);
        level = to = target = initLevel ? initLevel : (kMaxLevel / 2);
        written = (int32_t)initLevel;

        loop = IOWorkLoop::workLoop();
        fade = IOTimerEventSource::timerEventSource(this, &NabuBacklight::fadeStep);
        tick = IOTimerEventSource::timerEventSource(this, &NabuBacklight::tickFired);
        request = IOTimerEventSource::timerEventSource(this, &NabuBacklight::requestFired);
        if (!loop || !fade || !tick || !request ||
            loop->addEventSource(fade) != kIOReturnSuccess ||
            loop->addEventSource(tick) != kIOReturnSuccess ||
            loop->addEventSource(request) != kIOReturnSuccess) {
            return false;
        }

        const bool imp = impersonate();
        if (imp) {
            setProperty("NativeSandboxGrantProcess", "backboardd,WindowServer,corebrightnessd");
            setProperty("backlight-control", true);
            const uint8_t force = 1;
            if (OSData *data = OSData::withBytes(&force, sizeof force)) {
                setProperty("force-brightness-control", data);
                data->release();
            }
        }
        publishCalibration();
        publish(level);
        published = true;
        __atomic_store_n(&gBacklightInstance, this, __ATOMIC_RELEASE);
        registerService();
        IOLog("NabuBacklight: KTZ8866 ready init_level=%u bl_en=0x%02x impersonated=%u\n",
              initLevel, initBlEn, imp ? 1u : 0u);
        return true;
    }

    void queueLevel(uint32_t goal, uint32_t ms) {
        goal = clampLevel(goal);
        __atomic_store_n(&gRequest, (1ull << 63) | ((uint64_t)goal << 16) | (ms & 0xffffu), __ATOMIC_RELEASE);
        if (request) request->setTimeoutUS(1);
        publish(goal);
    }

    IOReturn setProperties(OSObject *properties) override {
        OSDictionary *dict = OSDynamicCast(OSDictionary, properties);
        if (!dict) return kIOReturnBadArgument;
        uint32_t goal = 0;
        uint32_t ms = 0;
        if (OSNumber *nits = OSDynamicCast(OSNumber, dict->getObject("brightness-nits"))) {
            goal = levelForNits(static_cast<int32_t>(nits->unsigned32BitValue()));
        } else if (OSNumber *brightness = OSDynamicCast(OSNumber, dict->getObject("brightness"))) {
            OSNumber *fadePeriod = OSDynamicCast(OSNumber, dict->getObject("FadePeriod"));
            const int32_t req = static_cast<int32_t>(brightness->unsigned32BitValue());
            goal = req <= 0 ? 0 : (uint32_t)req > kMaxLevel ? kMaxLevel : (uint32_t)req;
            uint64_t fms = fadePeriod ? (((uint64_t)fadePeriod->unsigned32BitValue() * 1000u) >> 16) : 0;
            if (fms > 5000u) fms = 5000u;
            ms = static_cast<uint32_t>(fms);
        } else {
            return kIOReturnSuccess;
        }
        queueLevel(goal, ms);
        return kIOReturnSuccess;
    }
};

// arm64e-safe OSDefineMetaClassAndStructors with AppleARMBacklight impersonation.
NabuBacklight::MetaClass NabuBacklight::gMetaClass;
const OSMetaClass * const NabuBacklight::metaClass = &NabuBacklight::gMetaClass;
const OSMetaClass * const NabuBacklight::superClass = &IOService::gMetaClass;
NabuBacklight::NabuBacklight(const OSMetaClass *meta) : IOService(meta) {}
NabuBacklight::~NabuBacklight() {}
const OSMetaClass *NabuBacklight::getMetaClass() const {
    return __atomic_load_n(&gImpersonating, __ATOMIC_ACQUIRE) && gAppleClass ? gAppleClass : &gMetaClass;
}
OSMetaClassConstructorInit(NabuBacklight, IOService, )
OSDefineDefaultStructors(NabuBacklight, IOService)

extern "C" IOReturn sheng_backlight_set_level(int32_t level_q16) {
    NabuBacklight *self = __atomic_load_n(&gBacklightInstance, __ATOMIC_ACQUIRE);
    if (!self) return kIOReturnUnsupported;
    uint32_t goal = 0;
    if (level_q16 <= 0) {
        goal = 0;
    } else if (level_q16 >= 0x10000) {
        goal = kMaxLevel;
    } else {
        goal = static_cast<uint32_t>(((uint64_t)level_q16 * kMaxLevel + 0x8000u) >> 16);
        if (goal < kMinSafeLevel) goal = kMinSafeLevel;
    }
    self->queueLevel(goal, 0);
    return kIOReturnSuccess;
}

extern "C" void nabu_backlight_probe(void) {
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("nabu-backlight", &enabled, sizeof enabled) || enabled != 1u) {
        return;
    }
    if (!mapWindow(gGcc, kGccBase, kGccSize) || !mapWindow(gSe, kSeBase, kSeSize)) {
        IOLog("NabuBacklight: MMIO map failed\n");
        return;
    }
    wr32(gGcc.va, kGccVote, rd32(gGcc.va, kGccVote) | kVoteBits);
    for (uint32_t halt : kHaltRegs) {
        if (rd32(gGcc.va, halt) & (1u << 1)) continue;  // HWCG: skip halt poll
        unsigned us = 0;
        while ((rd32(gGcc.va, halt) & (1u << 31)) && us < 200u) {
            IODelay(1);
            ++us;
        }
        if (us >= 200u) {
            IOLog("NabuBacklight: GCC clock halt timeout at 0x%x\n", halt);
            return;
        }
    }

    GeniI2c bus = {};
    const GeniIo io = {ioRead, ioWrite, (void *)gSe.va};
    uint32_t cfg = 0;
    if (geni_i2c_prepare(&bus, &io, kKtzAddr, &cfg) != 0) {
        IOLog("NabuBacklight: GENI I2C0 not ready cfg=0x%x\n", cfg);
        return;
    }

    // Probe KTZ8866 @ 0x11 by reading BL_BRT_LSB (0x04), BL_BRT_MSB (0x05), and BL_EN (0x08).
    uint8_t lsb = 0, msb = 0, blEn = 0;
    if (!syncXfer(&bus, geni_i2c_start_read(&bus, kRegBrtLsb))) {
        IOLog("NabuBacklight: I2C probe failed reading LSB err=%u sts=0x%x\n", bus.error, bus.error_status);
        return;
    }
    lsb = bus.data;
    if (!syncXfer(&bus, geni_i2c_start_read(&bus, kRegBrtMsb))) {
        IOLog("NabuBacklight: I2C probe failed reading MSB err=%u sts=0x%x\n", bus.error, bus.error_status);
        return;
    }
    msb = bus.data;
    const bool hasBlEn = syncXfer(&bus, geni_i2c_start_read(&bus, kRegBlEn));
    if (hasBlEn) blEn = bus.data;
    const uint32_t initLevel = (static_cast<uint32_t>(msb) << 3) | (lsb & 0x7u);

    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        IOLog("NabuBacklight: OSMetaClass::preModLoad failed\n");
        return;
    }
    nabu_backlight_static_init();
    if (OSMetaClass::postModLoad(handle) != KERN_SUCCESS) {
        IOLog("NabuBacklight: OSMetaClass::postModLoad failed\n");
        return;
    }

    NabuBacklight *bl = OSTypeAlloc(NabuBacklight);
    if (!bl || !bl->init() || !bl->attach(IOService::getPlatform()) ||
        !bl->startBacklight(bus, initLevel, hasBlEn, blEn)) {
        IOLog("NabuBacklight: service start failed\n");
        if (bl) {
            bl->detach(IOService::getPlatform());
            bl->release();
        }
        return;
    }
    bl->release();
}
