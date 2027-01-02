// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu) Physical Buttons (PM8150 PON KPDPWR/RESIN + GPIO6 Vol+) HID Consumer Control driver.
// Gated by nabu-buttons=1, strictly fail-safe. Uses read-only SPMI observer polling (12 ms, 2-sample debounce).
#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOWorkLoop.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include "NabuSpmi.h"

extern "C" {
extern kmod_info_t g_kernel_kmod_info;
kern_return_t OSKextLoadKextWithIdentifier(const char *);
void nabu_buttons_static_init(void) __asm__("__GLOBAL__sub_I_NabuButtons.cpp");
void nabu_buttons_probe(void);
}

namespace {

constexpr uint16_t kPpidPon = 0x008u;    // PM8150 PON: RT_STS (0x10) bit 0 = KPDPWR, bit 1 = RESIN (Vol-)
constexpr uint16_t kPpidGpio6 = 0x0c5u;  // PM8150 GPIO6 (Vol+): RT_STS (0x10) bit 0 active-low
constexpr uint8_t kRegRtSts = 0x10u;
constexpr uint8_t kPonKpdpwrBit = 1u << 0;
constexpr uint8_t kPonResinBit = 1u << 1;

constexpr uint32_t kPollMs = 12u;
constexpr uint64_t kPowerMinHoldMs = 420u;

// 1-byte Consumer Control (0x0C) report:
//   Bit 0: Power (0x30)
//   Bit 1: Volume Increment (0xE9)
//   Bit 2: Volume Decrement (0xEA)
static const uint8_t kReportDescriptor[] = {
    0x05, 0x0C,       // Usage Page (Consumer)
    0x09, 0x01,       // Usage (Consumer Control)
    0xA1, 0x01,       // Collection (Application)
    0x15, 0x00,       //   Logical Minimum (0)
    0x25, 0x01,       //   Logical Maximum (1)
    0x75, 0x01,       //   Report Size (1)
    0x95, 0x03,       //   Report Count (3)
    0x09, 0x30,       //   Usage (Power)
    0x09, 0xE9,       //   Usage (Volume Increment)
    0x09, 0xEA,       //   Usage (Volume Decrement)
    0x81, 0x02,       //   Input (Data, Var, Abs)
    0x75, 0x05,       //   Report Size (5)
    0x95, 0x01,       //   Report Count (1)
    0x81, 0x03,       //   Input (Const, Var, Abs)
    0xC0,             // End Collection
};

uint64_t nowMs() {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / NSEC_PER_MSEC;
}

}  // namespace

class NabuButtonsHid : public IOHIDDevice {
    OSDeclareDefaultStructors(NabuButtonsHid)

    IOWorkLoop *inputLoop = nullptr;

public:
    IOWorkLoop *getWorkLoop() const override { return inputLoop; }
    OSString *newTransportString() const override { return OSString::withCString("SPMI"); }
    OSString *newProductString() const override { return OSString::withCString("Nabu Physical Buttons"); }

    IOReturn newReportDescriptor(IOMemoryDescriptor **descriptor) const override {
        if (!descriptor) return kIOReturnBadArgument;
        IOBufferMemoryDescriptor *buf = IOBufferMemoryDescriptor::withBytes(
            kReportDescriptor, sizeof kReportDescriptor, kIODirectionNone);
        if (!buf) return kIOReturnNoMemory;
        *descriptor = buf;
        return kIOReturnSuccess;
    }

    bool start(IOService *provider) override {
        if (!inputLoop) inputLoop = IOWorkLoop::workLoop();
        if (!inputLoop) return false;
        setProperty("PrimaryUsagePage", 0x0Cull, 32);
        setProperty("PrimaryUsage", 0x01ull, 32);
        setProperty("Built-In", true);
        return IOHIDDevice::start(provider);
    }

    void stop(IOService *provider) override { IOHIDDevice::stop(provider); }

    void free() override {
        OSSafeReleaseNULL(inputLoop);
        IOHIDDevice::free();
    }

    bool sendReport(uint8_t bits) {
        IOBufferMemoryDescriptor *buf = IOBufferMemoryDescriptor::withBytes(&bits, 1, kIODirectionNone);
        if (!buf) return false;
        const IOReturn status = handleReport(buf, kIOHIDReportTypeInput, 0);
        buf->release();
        return status == kIOReturnSuccess;
    }
};

OSDefineMetaClassAndStructors(NabuButtonsHid, IOHIDDevice)

namespace {

void buttonsThread(void *, wait_result_t) {
    // Wait briefly so IOHIDFamily and IOHIDResource are up before publishing.
    IOSleep(6000);

    NabuSpmi &spmi = NabuSpmi::shared();
    if (!spmi.init()) {
        IOLog("NabuButtons: SPMI init failed\n");
        return;
    }
    const uint16_t apidPon = spmi.findApid(kPpidPon);
    const uint16_t apidGpio6 = spmi.findApid(kPpidGpio6);
    if (apidPon == NabuSpmi::kInvalidApid && apidGpio6 == NabuSpmi::kInvalidApid) {
        IOLog("NabuButtons: neither PON (0x008) nor GPIO6 (0x0c5) found\n");
        return;
    }

    const kern_return_t kret = OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily");
    if (kret != KERN_SUCCESS) {
        IOLog("NabuButtons: IOHIDFamily load failed rc=%d\n", kret);
        return;
    }

    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        IOLog("NabuButtons: OSMetaClass::preModLoad failed\n");
        return;
    }
    nabu_buttons_static_init();
    if (OSMetaClass::postModLoad(handle) != KERN_SUCCESS) {
        IOLog("NabuButtons: OSMetaClass::postModLoad failed\n");
        return;
    }

    NabuButtonsHid *hid = new NabuButtonsHid;
    if (!hid) return;

    IOService *provider = IOService::getResourceService();
    IOService *resource = nullptr;
    if (OSDictionary *match = IOService::serviceMatching("IOHIDResource")) {
        resource = IOService::waitForMatchingService(match, 5000000000ULL);
        OSSafeReleaseNULL(match);
        if (resource) provider = resource;
    }
    if (!provider || !hid->init(nullptr) || !hid->attach(provider) || !hid->start(provider)) {
        IOLog("NabuButtons: IOHIDDevice start failed\n");
        if (provider) hid->detach(provider);
        OSSafeReleaseNULL(resource);
        hid->release();
        return;
    }
    OSSafeReleaseNULL(resource);
    IOLog("NabuButtons: HID Consumer Control published (pon_apid=%u gpio6_apid=%u)\n",
          apidPon, apidGpio6);

    uint8_t lastReport = 0;
    unsigned ponFailures = 0, gpioFailures = 0;
    bool pwrLatched = false;
    uint64_t pwrPressAtMs = 0;
    bool volUpPrev = false;
    bool volUpDebounced = false;
    bool volDownPrev = false;
    bool volDownDebounced = false;

    for (;;) {
        bool pwrRaw = false;
        bool volDownRaw = volDownPrev;
        bool volUpRaw = volUpPrev;

        if (apidPon != NabuSpmi::kInvalidApid) {
            uint8_t sts = 0;
            if (spmi.read8(apidPon, kRegRtSts, &sts)) {
                pwrRaw = (sts & kPonKpdpwrBit) != 0;
                volDownRaw = (sts & kPonResinBit) != 0;
                ponFailures = 0;
            } else if (ponFailures < 2u) {
                ++ponFailures;
                pwrRaw = pwrLatched;
            }
        }
        if (apidGpio6 != NabuSpmi::kInvalidApid) {
            uint8_t sts = 0;
            if (spmi.read8(apidGpio6, kRegRtSts, &sts)) {
                volUpRaw = (sts & 0x01u) == 0;  // active-low
                gpioFailures = 0;
            } else if (gpioFailures < 2u) {
                ++gpioFailures;
            }
        }

        // Require 2 consecutive matching polls (24 ms) for volume keys to reject
        // single-sample SPMI 0x00 glitches (phantom Volume Up popup).
        if (volUpRaw == volUpPrev) {
            volUpDebounced = volUpRaw;
        }
        volUpPrev = volUpRaw;
        if (volDownRaw == volDownPrev) {
            volDownDebounced = volDownRaw;
        }
        volDownPrev = volDownRaw;

        const uint64_t t = nowMs();
        if (pwrRaw) {
            if (!pwrLatched) {
                pwrLatched = true;
                pwrPressAtMs = t;
            }
        } else if (pwrLatched && (t - pwrPressAtMs) >= kPowerMinHoldMs) {
            pwrLatched = false;
        }

        const uint8_t report = static_cast<uint8_t>(
            (pwrLatched ? 0x01u : 0u) |
            (volUpDebounced ? 0x02u : 0u) |
            (volDownDebounced ? 0x04u : 0u));

        if (report != lastReport && hid->sendReport(report)) {
            lastReport = report;
        }

        IOSleep(kPollMs);
    }
}

}  // namespace

extern "C" void nabu_buttons_probe(void) {
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("nabu-buttons", &enabled, sizeof enabled) || enabled != 1u) {
        return;
    }
    thread_t th = nullptr;
    if (kernel_thread_start(buttonsThread, nullptr, &th) != KERN_SUCCESS) {
        IOLog("NabuButtons: worker thread start failed\n");
        return;
    }
    thread_deallocate(th);
}
