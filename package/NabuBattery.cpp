// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu) PM8150B Fuel Gauge Gen4 + SMB5 Battery driver (IOPMPowerSource).
// Gated by nabu-battery=1, strictly fail-safe. Reads PM8150B registers via NabuSpmi observer channels.
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include "NabuSpmi.h"
#include "NabuPowerReadings.h"

extern "C" {
extern kmod_info_t g_kernel_kmod_info;
void nabu_battery_static_init(void) __asm__("__GLOBAL__sub_I_NabuBattery.cpp");
void nabu_battery_probe(void);
}

namespace {

constexpr uint16_t kPpidFgSoc = 0x240u;   // PM8150B FG BATT_SOC (reg 0x09..0x0A)
constexpr uint16_t kPpidFgInfo = 0x241u;  // PM8150B FG BATT_INFO (voltage 0xA0..0xA1, current 0xA2..0xA3)
constexpr uint16_t kPpidFgTemp = 0x242u;  // PM8150B FG ADC_RR (temp 0x88..0x89)
constexpr uint16_t kPpidSmbMisc = 0x211u; // PM8150B SMB5 MISC (POWER_PATH_STATUS 0x0B)
constexpr uint16_t kPpidSmbChgr = 0x210u; // PM8150B SMB5 CHGR (BATTERY_CHARGER_STATUS_1 0x06)

constexpr uint32_t kPollIntervalMs = 5000u;
constexpr uint32_t kDesignCapacityMah = 8720u;

}  // namespace

class NabuBattery : public IOPMPowerSource {
    OSDeclareDefaultStructors(NabuBattery)

    IOWorkLoop *loop = nullptr;
    IOTimerEventSource *pollTimer = nullptr;
    uint16_t apidSoc = NabuSpmi::kInvalidApid;
    uint16_t apidInfo = NabuSpmi::kInvalidApid;
    uint16_t apidTemp = NabuSpmi::kInvalidApid;
    uint16_t apidMisc = NabuSpmi::kInvalidApid;
    uint16_t apidChgr = NabuSpmi::kInvalidApid;
    bool published = false;
    bool loggedInitial = false;
    uint16_t apidRtc = NabuSpmi::kInvalidApid;
    uint16_t apidHistory = NabuSpmi::kInvalidApid;
    unsigned historyCountdown = 0;
    int lastRootAc = -1;

    void setNum(const char *key, int64_t value) {
        const OSSymbol *sym = OSSymbol::withCString(key);
        OSNumber *n = OSNumber::withNumber((unsigned long long)value, 32);
        if (sym && n) setPSProperty(sym, n);
        OSSafeReleaseNULL(n);
        OSSafeReleaseNULL(sym);
    }

    void setFlag(const char *key, bool value) {
        const OSSymbol *sym = OSSymbol::withCString(key);
        if (sym) setPSProperty(sym, value ? kOSBooleanTrue : kOSBooleanFalse);
        OSSafeReleaseNULL(sym);
    }

    void setStr(const char *key, const char *value) {
        const OSSymbol *sym = OSSymbol::withCString(key);
        OSString *s = OSString::withCString(value);
        if (sym && s) setPSProperty(sym, s);
        OSSafeReleaseNULL(s);
        OSSafeReleaseNULL(sym);
    }

    void pollHistory() {
        if (apidHistory == NabuSpmi::kInvalidApid || historyCountdown) {
            if (historyCountdown) --historyCountdown;
            return;
        }
        historyCountdown = 59; // SDAM history changes slowly. Read every five minutes.
        NabuGaugeHistory history{};
        if (nabu_read_gauge_history([this](uint32_t addr, uint8_t *out, unsigned n) {
                return (addr >> 8) == 0xb1u &&
                    NabuSpmi::shared().readBytes(apidHistory, static_cast<uint8_t>(addr), out, n);
            }, &history)) {
            setNum("CycleCount", history.cycle_count);
            setNum("NabuLearnedCapacityMah", history.learned_capacity_mah);
        }
    }

    void pollOnce() {
        NabuSpmi &spmi = NabuSpmi::shared();
        pollHistory();
        uint32_t seconds = 0;
        if (apidRtc != NabuSpmi::kInvalidApid &&
            nabu_read_rtc([this](uint32_t addr, uint8_t *out, unsigned n) {
                return addr == 0x6048u && NabuSpmi::shared().readBytes(apidRtc, 0x48u, out, n);
            }, &seconds)) {
            setNum("NabuRtcSeconds", seconds);
        }

        // PM8150B FG Gen4 BATT_MONOTONIC_SOC (0x4009 primary, 0x400A shadow):
        // Use atomic 2-byte SPMI bulk read and retry until b0 == b1 (matching Linux qcom_bms/qcom_fg.c).
        // Never take min(b0, b1) which can under-report if shadow bytes disagree.
        uint8_t b0 = 0, b1 = 0;
        bool socMatched = false;
        unsigned socTries = 0;
        for (unsigned t = 0; t < 5u; ++t) {
            uint16_t raw16 = 0;
            socTries = t + 1u;
            if (!spmi.read16(apidSoc, 0x09u, &raw16)) {
                IODelay(100);
                continue;
            }
            b0 = static_cast<uint8_t>(raw16 & 0xffu);
            b1 = static_cast<uint8_t>((raw16 >> 8) & 0xffu);
            if (b0 == b1) {
                socMatched = true;
                break;
            }
            IODelay(200);
        }
        if (!socMatched) {
            return;
        }
        const uint32_t rawSoc = b0;
        uint32_t pct = 0;
        if (rawSoc == 0u) {
            pct = 0u;
        } else if (rawSoc >= 255u) {
            pct = 100u;
        } else {
            pct = ((rawSoc - 1u) * 98u + 126u) / 253u + 1u;
            if (pct > 100u) pct = 100u;
        }

        uint32_t mv = 0;
        int32_t ma = 0;
        bool gotV = false, gotI = false;
        if (apidInfo != NabuSpmi::kInvalidApid) {
            uint16_t rawV = 0, rawVCp = 0;
            for (unsigned t = 0; t < 5u; ++t) {
                if (spmi.read16(apidInfo, 0xA0u, &rawV)) {
                    gotV = spmi.read16(apidInfo, 0xA6u, &rawVCp) && rawV == rawVCp;
                    if (gotV) break;
                }
                IODelay(100);
            }
            if (gotV) {
                mv = static_cast<uint32_t>((static_cast<uint64_t>(rawV) * 122070ULL) / 1000000ULL);
            }
            uint16_t rawI = 0, rawICp = 0;
            for (unsigned t = 0; t < 5u; ++t) {
                if (spmi.read16(apidInfo, 0xA2u, &rawI)) {
                    gotI = spmi.read16(apidInfo, 0xA8u, &rawICp) && rawI == rawICp;
                    if (gotI) break;
                }
                IODelay(100);
            }
            if (gotI) {
                const int16_t sRawI = static_cast<int16_t>(rawI);
                ma = static_cast<int32_t>(-((static_cast<int64_t>(sRawI) * 488281LL) / 1000000LL));
            }
        }

        bool tempValid = false;
        int32_t tempCentiC = 2500;
        if (apidTemp != NabuSpmi::kInvalidApid) {
            uint16_t rawT = 0;
            if (spmi.read16(apidTemp, 0x88u, &rawT)) {
                // PM8150B Gen4 RRADC 0x288 reports degrees C directly (qcom_fg.c: *val = temp * 10 in 0.1 C).
                const int16_t degC = static_cast<int16_t>(rawT);
                if (degC >= -40 && degC <= 90) {
                    tempCentiC = static_cast<int32_t>(degC) * 100;
                    tempValid = true;
                }
            }
        }

        bool external = false;
        if (apidMisc != NabuSpmi::kInvalidApid) {
            uint8_t pps = 0;
            if (spmi.read8(apidMisc, 0x0Bu, &pps)) {
                external = ((pps & 0x10u) != 0) && ((pps & 0x01u) != 0);
            }
        }

        bool charging = false;
        bool full = false;
        if (apidChgr != NabuSpmi::kInvalidApid) {
            uint8_t chgSts = 0;
            if (spmi.read8(apidChgr, 0x06u, &chgSts)) {
                const uint8_t st = chgSts & 0x07u;
                charging = external && st >= 1u && st <= 4u;
                full = external && st == 5u;
            }
        } else {
            charging = external && (pct < 100u);
            full = external && (pct == 100u);
        }

        setBatteryInstalled(true);
        setExternalConnected(external);
        setFlag("AppleRawExternalConnected", external);
        setExternalChargeCapable(external);
        setIsCharging(charging);
        setFlag("FullyCharged", full);
        setCurrentCapacity(pct);
        setMaxCapacity(100u);
        if (gotV) setVoltage(mv);
        if (gotI) setAmperage(ma);
        setAtWarnLevel(!external && pct <= 10u);
        setAtCriticalLevel(!external && pct <= 2u);
        setTimeRemaining(0xffff);
        setAdapterInfo(external ? 18 : 0);

        setNum("DesignCapacity", kDesignCapacityMah);
        setNum("AppleRawCurrentCapacity", (kDesignCapacityMah * pct) / 100u);
        setNum("AppleRawMaxCapacity", kDesignCapacityMah);
        setNum("NominalChargeCapacity", kDesignCapacityMah);
        setNum("MaximumCapacityPercent", 100);
        if (gotI) setNum("InstantAmperage", ma);
        setNum("PermanentFailureStatus", 0);
        setStr(kIOPMPSBatteryHealthKey, "Good");
        setStr("Manufacturer", "Sunwoda");
        setStr("DeviceName", "BN4E");
        if (tempValid) setNum("Temperature", tempCentiC);

        if (OSDictionary *adapter = OSDictionary::withCapacity(4)) {
            OSNumber *fam = OSNumber::withNumber(external ? 0xe000400au : 0u, 32);
            if (fam) { adapter->setObject(kIOPMPSAdapterDetailsFamilyKey, fam); fam->release(); }
            if (external) {
                OSNumber *w = OSNumber::withNumber(18ULL, 32);
                OSNumber *v = OSNumber::withNumber(5000ULL, 32);
                OSNumber *a = OSNumber::withNumber(3000ULL, 32);
                if (w) { adapter->setObject(kIOPMPSAdapterDetailsWattsKey, w); w->release(); }
                if (v) { adapter->setObject(kIOPMPSAdapterDetailsVoltage, v); v->release(); }
                if (a) { adapter->setObject(kIOPMPSAdapterDetailsAmperageKey, a); a->release(); }
            }
            const OSSymbol *key = OSSymbol::withCString(kIOPMPSAdapterDetailsKey);
            if (key) setPSProperty(key, adapter);
            OSSafeReleaseNULL(key);
            adapter->release();
        }

        if (IOPMrootDomain *root = IOService::getPMRootDomain()) {
            const int extInt = external ? 1 : 0;
            if (lastRootAc != extInt) {
                lastRootAc = extInt;
                root->receivePowerNotification(external ? (kIOPMSetACAdaptorConnected | kIOPMSetValue)
                                                        : kIOPMSetACAdaptorConnected);
            }
        }

        if (!loggedInitial) {
            loggedInitial = true;
            IOLog("NabuBattery: apid=%u b0=0x%02x b1=0x%02x match=%u tries=%u soc=%u%% mv=%u ma=%d ext=%u chg=%u\n",
                  apidSoc, b0, b1, socMatched ? 1u : 0u, socTries,
                  pct, mv, ma, external ? 1u : 0u, charging ? 1u : 0u);
        }

        if (!published) {
            published = true;
            registerService();
        }
        updateStatus();
    }

    static void pollAction(OSObject *owner, IOTimerEventSource *sender) {
        NabuBattery *self = OSDynamicCast(NabuBattery, owner);
        if (!self) return;
        self->pollOnce();
        sender->setTimeoutMS(kPollIntervalMs);
    }

public:
    bool startBattery() {
        NabuSpmi &spmi = NabuSpmi::shared();
        if (!spmi.init()) {
            IOLog("NabuBattery: SPMI init failed\n");
            return false;
        }
        apidSoc = spmi.findApid(kPpidFgSoc);
        apidInfo = spmi.findApid(kPpidFgInfo);
        apidTemp = spmi.findApid(kPpidFgTemp);
        apidMisc = spmi.findApid(kPpidSmbMisc);
        apidChgr = spmi.findApid(kPpidSmbChgr);
        apidRtc = spmi.findApid(0x060u);
        apidHistory = spmi.findApid(0x0b1u);
        if (apidSoc == NabuSpmi::kInvalidApid) {
            IOLog("NabuBattery: PM8150B FG SOC PPID 0x240 not found\n");
            return false;
        }

        loop = IOWorkLoop::workLoop();
        pollTimer = IOTimerEventSource::timerEventSource(this, &NabuBattery::pollAction);
        if (!loop || !pollTimer || loop->addEventSource(pollTimer) != kIOReturnSuccess) {
            return false;
        }

        pollOnce();
        pollTimer->setTimeoutMS(kPollIntervalMs);
        return true;
    }
};

OSDefineMetaClassAndStructors(NabuBattery, IOPMPowerSource)

extern "C" void nabu_battery_probe(void) {
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("nabu-battery", &enabled, sizeof enabled) || enabled != 1u) {
        return;
    }
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        IOLog("NabuBattery: OSMetaClass::preModLoad failed\n");
        return;
    }
    nabu_battery_static_init();
    if (OSMetaClass::postModLoad(handle) != KERN_SUCCESS) {
        IOLog("NabuBattery: OSMetaClass::postModLoad failed\n");
        return;
    }

    NabuBattery *bat = OSTypeAlloc(NabuBattery);
    if (!bat || !bat->init() || !bat->attach(IOService::getPlatform()) || !bat->startBattery()) {
        IOLog("NabuBattery: start failed\n");
        if (bat) {
            bat->detach(IOService::getPlatform());
            bat->release();
        }
        return;
    }
    bat->release();
}
