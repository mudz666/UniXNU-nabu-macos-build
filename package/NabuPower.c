// SPDX-License-Identifier: BSD-2-Clause-Patent
// SM8150 SMC PSCI clean shutdown & reboot handler (PE_halt_restart) for Xiaomi Pad 5 (nabu).
#include <stdint.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <pexpert/pexpert.h>

enum {
    NABU_PSCI_VERSION       = 0x84000000u,
    NABU_PSCI_SYSTEM_OFF    = 0x84000008u,
    NABU_PSCI_SYSTEM_RESET  = 0x84000009u,
    NABU_PSCI_FEATURES      = 0x8400000au,
    NABU_PSCI_SYSTEM_RESET2 = 0x84000012u,
};

static int gOffAvailable;
static int gResetAvailable;

int nabu_halt_restart(unsigned int type);
void nabu_power_install(void);

static uint64_t nabu_psci(uint64_t fid, uint64_t a1)
{
    register uint64_t x0 __asm__("x0") = fid;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x2 __asm__("x2") = 0;
    register uint64_t x3 __asm__("x3") = 0;
    __asm__ volatile(
        "smc #0"
        : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
        :
        : "memory", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
          "x12", "x13", "x14", "x15", "x16", "x17");
    return x0;
}

int nabu_halt_restart(unsigned int type)
{
    switch (type) {
        case kPEHaltCPU:
        case kPEUPSDelayHaltCPU:
            if (!gOffAvailable)
                return -1;
            IOLog("NabuPower: halt request type=%u -> PSCI SYSTEM_OFF\n", type);
            (void)nabu_psci(NABU_PSCI_SYSTEM_OFF, 0);
            return 0;

        case kPERestartCPU:
        case kPEPanicRestartCPU:
        case kPEPanicRestartCPUNoCallouts:
            if (!gResetAvailable)
                return -1;
            IOLog("NabuPower: restart request type=%u -> PSCI SYSTEM_RESET\n", type);
            (void)nabu_psci(NABU_PSCI_SYSTEM_RESET, 0);
            return 0;

        case kPEPanicSync:
        case kPEPagingOff:
        case kPEPanicBegin:
        case kPEPanicEnd:
        case kPEPanicDiagnosticsDone:
        case kPEPanicDiagnosticsInProgress:
            return 0;

        case kPEHangCPU:
        default:
            return -1;
    }
}

void nabu_power_install(void)
{
    const uint32_t ver = (uint32_t)nabu_psci(NABU_PSCI_VERSION, 0);
    const int32_t f_off = (int32_t)nabu_psci(NABU_PSCI_FEATURES, NABU_PSCI_SYSTEM_OFF);
    const int32_t f_reset = (int32_t)nabu_psci(NABU_PSCI_FEATURES, NABU_PSCI_SYSTEM_RESET);
    const int32_t f_reset2 = (int32_t)nabu_psci(NABU_PSCI_FEATURES, NABU_PSCI_SYSTEM_RESET2);
    const int ver_ok = (ver != 0xffffffffu) && (((ver >> 16) > 0u) || ((ver & 0xffffu) >= 2u));

    gOffAvailable = (ver_ok || f_off >= 0) ? 1 : 0;
    gResetAvailable = (ver_ok || f_reset >= 0) ? 1 : 0;

    int (*expected)(unsigned int) = NULL;
    const int installed = __atomic_compare_exchange_n(
        &PE_halt_restart, &expected, nabu_halt_restart, 0,
        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);

    IOLog("NabuPower: PE_halt_restart %s (psci=v%u.%u off=%d[f=%d] reset=%d[f=%d] reset2_f=%d)\n",
          installed ? "installed" : "retained",
          (unsigned)(ver >> 16), (unsigned)(ver & 0xffffu),
          gOffAvailable, (int)f_off, gResetAvailable, (int)f_reset, (int)f_reset2);
}
