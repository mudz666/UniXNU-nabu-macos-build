// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu) 33W Fast Charging controller for macOS 27.3 (26C5035r, arm64e, 4K).
//
// Controls:
//   - Boot-arg `nabu-fastchg=<mode>`:
//       0 = disabled (zero SPMI/I2C writes)
//       1 = PM8150B SMB5 + USB-PD Fixed 5V/9V Sink (up to 22W)
//       2 = PM8150B SMB5 + USB-PD Fixed/PPS Sink + LN8000 2:1 Charge Pump (up to 33W)
//           with automatic graceful fallback to Fixed 9V -> 5V Rp.
//
// Strictly fail-safe: every hardware access is guarded; any fault, thermal limit,
// unplug, I2C error, or macOS shutdown immediately puts LN8000 into STANDBY,
// resumes PMIC USBIN, and requests 5V Fixed PDO.

#include "NabuFastCharge.h"
#include "GeniI2c.h"
#include "NabuSpmi.h"
#include "NabuTypecSample.h"

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

namespace {

// ---------------------------------------------------------------------------
// PM8150B SPMI PPIDs & Register Offsets (USID 0x2)
// ---------------------------------------------------------------------------
constexpr uint16_t kPpidFgInfo = 0x241u;  // FG BATT_INFO (VBAT 0xA0, IBAT 0xA2)
constexpr uint16_t kPpidFgTemp = 0x242u;  // FG ADC_RR (TBAT 0x88)
constexpr uint16_t kPpidChgr   = 0x210u;  // SMB5 CHGR
constexpr uint16_t kPpidUsbin = 0x213u;  // SMB5 USBIN
constexpr uint16_t kPpidTypec = 0x215u;  // SMB5 TYPEC
constexpr uint16_t kPpidMisc  = 0x216u;  // SMB5 MISC
constexpr uint16_t kPpidPdPhy = 0x217u;  // USB-PD PHY

// CHGR (0x210)
constexpr uint8_t kChgrEnableCmd = 0x42u;
constexpr uint8_t kChgrFccCfg    = 0x61u;  // 50 mA/LSB

// USBIN (0x213)
constexpr uint8_t kUsbinCmdIl        = 0x40u;  // BIT(0) = USBIN_SUSPEND
constexpr uint8_t kUsbinCmdIclOvr    = 0x42u;  // BIT(0) = ICL_OVERRIDE
constexpr uint8_t kUsbinAdptAllowOvr = 0x44u;  // BIT(3) = CONTINUOUS 4-12V
constexpr uint8_t kUsbinAdptAllowCfg = 0x60u;  // 0x0C = 5-12V
constexpr uint8_t kUsbinIclCfg       = 0x70u;  // 50 mA/LSB
constexpr uint8_t kUsbinAiclOptCfg   = 0x80u;  // 0x80 = SUSPEND_ON_COLLAPSE, periodic AICL off

// TYPEC (0x215)

// MISC (0x216)
constexpr uint8_t kMiscWdCfg          = 0x51u;
constexpr uint8_t kMiscSnarlBarkBite  = 0x53u;

// PDPHY (0x217)
constexpr uint8_t kPdIntLatchedClr = 0x14u;
constexpr uint8_t kPdIntLatchedSts = 0x18u;
constexpr uint8_t kPdMsgConfig     = 0x40u;  // [3]=DR(0=UFP), [2]=PR(0=Sink), [1:0]=Rev(2=PD3.0)
constexpr uint8_t kPdTxSize        = 0x42u;  // total_bytes - 1
constexpr uint8_t kPdTxControl     = 0x44u;  // [6:5]=retry, [4:2]=frameType, [1]=sig, [0]=msg
constexpr uint8_t kPdEnControl     = 0x46u;  // BIT(0)=enable
constexpr uint8_t kPdRxSize        = 0x48u;  // total_bytes - 1
constexpr uint8_t kPdRxStatus      = 0x4Au;  // [2:0]=frameType (0=SOP)
constexpr uint8_t kPdRxAck         = 0x4Bu;  // BIT(0)=token (1=SW owns, write 0 to release)
constexpr uint8_t kPdFrameFilter   = 0x4Cu;  // BIT(5)=HARD_RESET, BIT(0)=SOP
constexpr uint8_t kPdTxBufHdr      = 0x60u;
constexpr uint8_t kPdTxBufData     = 0x62u;
constexpr uint8_t kPdRxBuf         = 0x80u;

constexpr uint8_t kPdIrqSigRx        = (1u << 1);
constexpr uint8_t kPdIrqMsgTx        = (1u << 2);
constexpr uint8_t kPdIrqMsgRx        = (1u << 3);
constexpr uint8_t kPdIrqMsgTxFail    = (1u << 4);
constexpr uint8_t kPdIrqMsgTxDiscard = (1u << 5);

// USB-PD Message Types
constexpr uint8_t kPdCtrlAccept       = 0x03u;
constexpr uint8_t kPdCtrlReject       = 0x04u;
constexpr uint8_t kPdCtrlPing         = 0x05u;
constexpr uint8_t kPdCtrlPsRdy        = 0x06u;
constexpr uint8_t kPdCtrlGetSrcCap    = 0x07u;
constexpr uint8_t kPdCtrlGetSinkCap   = 0x08u;
constexpr uint8_t kPdCtrlWait         = 0x0Cu;
constexpr uint8_t kPdCtrlSoftReset    = 0x0Du;

constexpr uint8_t kPdDataSrcCap       = 0x01u;
constexpr uint8_t kPdDataRequest      = 0x02u;
constexpr uint8_t kPdDataSinkCap      = 0x04u;

// ---------------------------------------------------------------------------
// SM8150 GCC / TLMM / GENI I2C4 & LN8000 Constants
// ---------------------------------------------------------------------------
constexpr uint64_t kGccBase        = 0x00100000ull;
constexpr uint64_t kGccSize        = 0x00060000ull;
constexpr uint32_t kGccVoteReg     = 0x5200Cu;
constexpr uint32_t kGccWrap0S4Bits = (1u << 6) | (1u << 7) | (1u << 14);
constexpr uint32_t kGccHaltRegs[3] = {0x17004u, 0x17008u, 0x17604u};

constexpr uint64_t kTlmmSouthBase  = 0x03D00000ull;
constexpr uint64_t kTlmmSouthSize  = 0x00040000ull;
constexpr uint32_t kGpio51CtlOff   = 51u * 0x1000u;  // QUP4 SDA
constexpr uint32_t kGpio52CtlOff   = 52u * 0x1000u;  // QUP4 SCL

constexpr uint64_t kGeniI2c4Base   = 0x00890000ull;
constexpr uint64_t kGeniI2c4Size   = 0x00004000ull;
constexpr uint8_t  kLn8kAddr       = 0x51u;
constexpr uint8_t  kLn8kDeviceId   = 0x42u;

// LN8000 Registers
constexpr uint8_t kLnRegDeviceId      = 0x00u;
constexpr uint8_t kLnRegSysSts        = 0x03u;  // 0x03..0x06 (4 bytes)
constexpr uint8_t kLnRegAdc01Sts      = 0x09u;  // IIN (2 bytes, 4.89 mA/LSB)
constexpr uint8_t kLnRegAdc03Sts      = 0x0Bu;  // VIN (2 bytes, 16 mV/LSB)
constexpr uint8_t kLnRegAdc06Sts      = 0x0Eu;  // VBAT (2 bytes, 5 mV/LSB)
constexpr uint8_t kLnRegIinCtrl       = 0x1Bu;  // [6:0] 50 mA/LSB
constexpr uint8_t kLnRegRegCtrl       = 0x1Cu;
constexpr uint8_t kLnRegSysCtrl       = 0x1Eu;  // BIT(3)=STANDBY_EN, BIT(2)=REV_IIN_DET
constexpr uint8_t kLnRegGlitchCtrl    = 0x20u;  // [3:2]=VAC_OVP (3=13V)
constexpr uint8_t kLnRegFaultCtrl     = 0x21u;  // BIT(6)=DIS_IIN_OCP, BIT(5)=DIS_VBAT_OV, BIT(4)=DIS_VAC_OV
constexpr uint8_t kLnRegNtcCtrl       = 0x22u;
constexpr uint8_t kLnRegAdcCtrl       = 0x23u;
constexpr uint8_t kLnRegAdcCfg        = 0x24u;
constexpr uint8_t kLnRegRecoveryCtrl  = 0x25u;
constexpr uint8_t kLnRegTimerCtrl     = 0x26u;  // BIT(7)=WDT_EN, BIT(2)=CLR_LATCHED, BIT(1)=PAUSE_ADC
constexpr uint8_t kLnRegThresholdCtrl = 0x27u;
constexpr uint8_t kLnRegVFloatCtrl    = 0x28u;  // 3725 mV + 5 mV * val
constexpr uint8_t kLnRegChargeCtrl    = 0x29u;

// Safety Limits (8720 mAh 1S Sunwoda battery)
constexpr uint32_t kPpsEnterMinVbatMv  = 3500u;
constexpr uint32_t kPpsEnterMaxVbatMv  = 4350u;
constexpr uint32_t kPpsHardMaxVbatMv   = 4400u;
constexpr uint32_t kPpsEnterMaxSoc     = 88u;
constexpr int32_t  kPpsEnterMinTempCC  = 1500;   // 15.0 C
constexpr int32_t  kPpsEnterMaxTempCC  = 4200;   // 42.0 C
constexpr int32_t  kPpsExitMinTempCC   = 1200;   // 12.0 C
constexpr int32_t  kPpsExitMaxTempCC   = 4300;   // 43.0 C
constexpr int32_t  kPpsTargetMaxIbatMa = 5500;   // ~0.63C on 8720 mAh
constexpr int32_t  kPpsExitTaperIbatMa = 1200;
constexpr uint32_t kPpsMaxReqMv        = 11000u;
constexpr uint32_t kPpsMaxReqMa        = 3000u;

constexpr uint32_t kTickFastMs         = 25u;    // During active PD handshake
constexpr uint32_t kTickSteadyMs       = 500u;   // Steady-state & PPS regulation loop
constexpr uint32_t kPpsKeepaliveMs     = 4000u;  // <= 5s PD-PPS keepalive
constexpr uint32_t kHandshakeTimeoutMs = 2000u;
constexpr uint32_t kPpsCooldownMs      = 15000u;

enum FcState : uint8_t {
    FcDisabled = 0,
    FcDetached,
    FcRpFallback,
    FcPdWaitSrcCap,
    FcPdFixedWaitAccept,
    FcPdFixedWaitPsRdy,
    FcPdFixedReady,
    FcPdPpsWaitAccept,
    FcPdPpsWaitPsRdy,
    FcPdPpsActive,
    FcShutdown,
};

struct MmioWin {
    IOMemoryMap *map = nullptr;
    volatile uint32_t *va = nullptr;
};

static bool mapWin(MmioWin &w, uint64_t base, uint64_t size) {
    IODeviceMemory *mem = IODeviceMemory::withRange(base, size);
    w.map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    w.va = w.map ? reinterpret_cast<volatile uint32_t *>(w.map->getVirtualAddress()) : nullptr;
    return w.va != nullptr;
}

static inline uint32_t rd32(volatile uint32_t *base, uint32_t off) {
    return base[off / 4u];
}

static inline void wr32(volatile uint32_t *base, uint32_t off, uint32_t val) {
    base[off / 4u] = val;
    __asm__ volatile("dsb sy" ::: "memory");
}

static uint32_t geniIoRead(void *ctx, uint32_t reg) {
    return rd32(static_cast<volatile uint32_t *>(ctx), reg);
}

static void geniIoWrite(void *ctx, uint32_t reg, uint32_t val) {
    wr32(static_cast<volatile uint32_t *>(ctx), reg, val);
}

static void geniDelayUs(unsigned us) {
    IODelay(us);
}

static uint64_t nowMs() {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000000ull;
}

static const char *stateName(FcState s) {
    switch (s) {
    case FcDisabled:          return "disabled";
    case FcDetached:          return "detached";
    case FcRpFallback:        return "rp";
    case FcPdWaitSrcCap:      return "pd_wait_cap";
    case FcPdFixedWaitAccept: return "pd_fix_acc";
    case FcPdFixedWaitPsRdy:  return "pd_fix_rdy";
    case FcPdFixedReady:      return "pd_fixed";
    case FcPdPpsWaitAccept:   return "pd_pps_acc";
    case FcPdPpsWaitPsRdy:    return "pd_pps_rdy";
    case FcPdPpsActive:       return "pps_ln8k";
    case FcShutdown:          return "shutdown";
    default:                  return "unknown";
    }
}

struct FastChargeCtx {
    IOLock *lock = nullptr;
    IOTimerEventSource *timer = nullptr;
    uint32_t mode = 0;
    FcState state = FcDisabled;
    bool initialized = false;
    bool shuttingDown = false;
    bool smb5Ready = false;
    bool pdPhyReady = false;

    // GENI I2C4 / LN8000 state
    MmioWin gccWin = {};
    MmioWin tlmmWin = {};
    MmioWin geniWin = {};
    GeniI2c lnBus = {};
    bool ln8kReady = false;
    bool ln8kSwitching = false;
    uint32_t ln8kVinMv = 0;
    uint32_t ln8kIinMa = 0;
    uint32_t ln8kVbatMv = 0;
    uint8_t ln8kLastFault = 0;

    // PD protocol state
    uint8_t txMsgId = 0;
    uint8_t lastRxMsgId = 0xFFu;
    uint8_t specRev = 2u;  // 1=PD2.0, 2=PD3.0
    uint64_t stateEnterMs = 0;
    uint64_t lastSrcCapReqMs = 0;
    uint8_t srcCapReqTries = 0;
    uint64_t lastPpsReqMs = 0;
    uint64_t ppsCooldownUntilMs = 0;
    uint8_t ppsBringupSteps = 0;
    uint32_t pdRxCount = 0;
    uint32_t pdTxCount = 0;

    // Parsed Source Capabilities
    uint8_t fixedPdoIdx = 0;
    uint32_t fixedMv = 0;
    uint32_t fixedMa = 0;
    uint8_t bestFixedPdoIdx = 0;
    uint32_t bestFixedMv = 0;
    uint32_t bestFixedMa = 0;
    uint8_t best5vIdx = 1;
    uint32_t best5vMa = 1500;

    bool hasPps = false;
    uint8_t ppsPdoIdx = 0;
    uint32_t ppsMinMv = 0;
    uint32_t ppsMaxMv = 0;
    uint32_t ppsMaxMa = 0;

    // Active contract / target
    uint32_t contractMv = 0;
    uint32_t contractMa = 0;
    uint32_t ppsReqMv = 0;
    uint32_t ppsReqMa = 0;
    uint32_t rpMa = 0;
    bool attached = false;

    // Live battery telemetry (updated by NabuBattery + direct FG read fallback)
    uint32_t vbatMv = 3800;
    int32_t ibatMa = 0;
    uint32_t socPct = 50;
    int32_t tempCentiC = 2500;
    bool tempValid = false;
};

static FastChargeCtx gFc;

// ---------------------------------------------------------------------------
// GENI I2C4 / LN8000 Helpers
// ---------------------------------------------------------------------------
static bool lnSyncXfer(int startRc) {
    if (startRc != 0) {
        geni_i2c_recover(&gFc.lnBus, geniDelayUs);
        return false;
    }
    int res = GeniPending;
    for (unsigned step = 0; step < 3u && res == GeniPending; ++step) {
        for (unsigned i = 0; i < 1000u && res == GeniPending; ++i) {
            res = geni_i2c_poll(&gFc.lnBus);
            if (res == GeniPending) IODelay(20);
        }
        if (res == GeniPending) res = geni_i2c_timeout(&gFc.lnBus);
    }
    if (res != GeniDone) {
        geni_i2c_recover(&gFc.lnBus, geniDelayUs);
        return false;
    }
    return true;
}

static bool lnRead8(uint8_t reg, uint8_t *out) {
    for (unsigned tries = 0; tries < 3u; ++tries) {
        if (lnSyncXfer(geni_i2c_start_read(&gFc.lnBus, reg))) {
            *out = gFc.lnBus.data;
            return true;
        }
    }
    return false;
}

static bool lnReadBulk(uint8_t reg, uint8_t *buf, uint32_t len) {
    if (!buf || len == 0u || len > 4u) return false;
    for (unsigned tries = 0; tries < 3u; ++tries) {
        if (lnSyncXfer(geni_i2c_start_read_bytes(&gFc.lnBus, &reg, 1u, len))) {
            const uint32_t rx = gFc.lnBus.rx;
            for (uint32_t i = 0; i < len; ++i) {
                buf[i] = static_cast<uint8_t>((rx >> (8u * i)) & 0xFFu);
            }
            return true;
        }
    }
    return false;
}

static bool lnWrite8(uint8_t reg, uint8_t val) {
    for (unsigned tries = 0; tries < 3u; ++tries) {
        if (lnSyncXfer(geni_i2c_start_write(&gFc.lnBus, reg, val))) {
            return true;
        }
    }
    return false;
}

static bool lnUpdate8(uint8_t reg, uint8_t mask, uint8_t val) {
    uint8_t cur = 0;
    if (!lnRead8(reg, &cur)) return false;
    const uint8_t next = static_cast<uint8_t>((cur & ~mask) | (val & mask));
    return lnWrite8(reg, next);
}

static bool lnSetIinLimitMa(uint32_t ma) {
    if (ma < 500u) ma = 500u;
    if (ma > 6350u) ma = 6350u;
    const uint8_t val = static_cast<uint8_t>(ma / 50u);
    return lnUpdate8(kLnRegIinCtrl, 0x7Fu, val);
}

static bool lnReadAdcs(uint32_t *vinMv, uint32_t *iinMa, uint32_t *vbatMv) {
    if (!lnUpdate8(kLnRegTimerCtrl, (1u << 1), (1u << 1))) return false;

    uint8_t bVin[2] = {}, bIin[2] = {}, bVbat[2] = {};
    const bool ok1 = lnReadBulk(kLnRegAdc03Sts, bVin, 2u);
    const bool ok2 = ok1 && lnReadBulk(kLnRegAdc01Sts, bIin, 2u);
    const bool ok3 = ok2 && lnReadBulk(kLnRegAdc06Sts, bVbat, 2u);

    const bool okRes = lnUpdate8(kLnRegTimerCtrl, (1u << 1), 0u);
    if (!ok3 || !okRes) return false;

    const uint32_t rawVin  = ((static_cast<uint32_t>(bVin[1]) & 0x3Fu) << 4) | ((bVin[0] & 0xF0u) >> 4);
    const uint32_t rawIin  = ((static_cast<uint32_t>(bIin[1]) & 0x03u) << 8) | bIin[0];
    const uint32_t rawVbat = ((static_cast<uint32_t>(bVbat[1]) & 0x03u) << 8) | bVbat[0];

    if (vinMv)  *vinMv  = rawVin * 16u;
    if (iinMa)  *iinMa  = (rawIin * 4890u) / 1000u;
    if (vbatMv) *vbatMv = rawVbat * 5u;
    return true;
}

static bool lnCheckStatus(bool *isSwitching, bool *hasFault, uint8_t *faultBits, uint8_t *rawSts = nullptr) {
    uint8_t sts[4] = {};
    if (!lnReadBulk(kLnRegSysSts, sts, 4u)) return false;

    if (rawSts) {
        for (unsigned i = 0; i < 4u; ++i) rawSts[i] = sts[i];
    }

    const bool standby   = (sts[0] & 0x03u) != 0u;
    const bool switching = !standby && ((sts[0] & (1u << 2)) != 0u);
    const bool tdieFault = (sts[1] & (1u << 6)) != 0u;
    const bool wdtFault  = (sts[2] & (1u << 7)) != 0u;
    const bool vbatOv    = (sts[2] & (1u << 6)) != 0u;
    const bool vbusOv    = (sts[2] & (1u << 1)) != 0u;

    uint8_t fb = 0;
    if (tdieFault) fb |= (1u << 0);
    if (wdtFault)  fb |= (1u << 1);
    if (vbatOv)    fb |= (1u << 2);
    if (vbusOv)    fb |= (1u << 3);

    if (isSwitching) *isSwitching = switching;
    if (hasFault)    *hasFault    = (fb != 0u);
    if (faultBits)   *faultBits   = fb;
    return true;
}

static void lnForceStandby() {
    if (!gFc.ln8kReady) return;
    (void)lnUpdate8(kLnRegSysCtrl, (1u << 3) | (1u << 2), (1u << 3));  // STANDBY_EN=1, REV_IIN_DET=0
    gFc.ln8kSwitching = false;
}

static bool lnProbeAndInit() {
    if (!mapWin(gFc.gccWin, kGccBase, kGccSize) ||
        !mapWin(gFc.tlmmWin, kTlmmSouthBase, kTlmmSouthSize) ||
        !mapWin(gFc.geniWin, kGeniI2c4Base, kGeniI2c4Size)) {
        IOLog("NabuFastCharge: LN8000 MMIO map failed, staying in Fixed PD mode\n");
        return false;
    }

    // 1. Enable GCC_QUPV3_WRAP0_S4_CLK + Wrap0 AHB/core clocks
    wr32(gFc.gccWin.va, kGccVoteReg, rd32(gFc.gccWin.va, kGccVoteReg) | kGccWrap0S4Bits);
    for (uint32_t halt : kGccHaltRegs) {
        if (rd32(gFc.gccWin.va, halt) & (1u << 1)) continue;  // HWCG
        unsigned us = 0;
        while ((rd32(gFc.gccWin.va, halt) & (1u << 31)) && us < 250u) {
            IODelay(1);
            ++us;
        }
        if (us >= 250u) {
            IOLog("NabuFastCharge: GCC QUP0 S4 clk halt timeout at 0x%x\n", halt);
            return false;
        }
    }

    // 2. Configure TLMM SOUTH gpio51 (SDA) & gpio52 (SCL) -> func 1 (qup4), bias-disable, 2mA
    static constexpr uint32_t kI2c4GpioOffs[2] = {kGpio51CtlOff, kGpio52CtlOff};
    for (uint32_t off : kI2c4GpioOffs) {
        const uint32_t cur = rd32(gFc.tlmmWin.va, off);
        wr32(gFc.tlmmWin.va, off, (cur & ~0x3FFu) | (1u << 2));
    }
    IODelay(50);

    // 3. Ensure GENI I2C4 clock & SCL counters are initialized if UEFI left them zero
    const uint32_t proto = (rd32(gFc.geniWin.va, GENI_FW_REVISION) >> 8) & 0xFFu;
    if (proto == GENI_PROTO_I2C && !(rd32(gFc.geniWin.va, GENI_IF_DISABLE) & 1u)) {
        if (!(rd32(gFc.geniWin.va, GENI_CLK_CFG) & 1u) || !rd32(gFc.geniWin.va, GENI_SCL_COUNTERS)) {
            // Conservative 100 kHz timing for 19.2 MHz SE clock
            wr32(gFc.geniWin.va, GENI_CLK_CFG, (7u << 4) | 1u);
            wr32(gFc.geniWin.va, GENI_SCL_COUNTERS, (10u << 20) | (11u << 10) | 26u);
        }
    }

    const GeniIo io = {geniIoRead, geniIoWrite, (void *)gFc.geniWin.va};
    uint32_t cfg = 0;
    if (geni_i2c_prepare(&gFc.lnBus, &io, kLn8kAddr, &cfg) != 0) {
        IOLog("NabuFastCharge: GENI I2C4 not ready cfg=0x%x, staying in Fixed PD mode\n", cfg);
        return false;
    }

    uint8_t devId = 0;
    if (!lnRead8(kLnRegDeviceId, &devId) || devId != kLn8kDeviceId) {
        IOLog("NabuFastCharge: LN8000 @ 0x51 probe failed (id=0x%02x err=%u sts=0x%x)\n",
              devId, gFc.lnBus.error, gFc.lnBus.error_status);
        return false;
    }

    // 4. Program LN8000 hardware protections (matching nabu DTS & ln8000_charger.c):
    //    - VBAT OVP = 4500 mV -> v_float = 4500 / 1.02 = 4411 mV -> (4411 - 3725) / 5 = 137 (0x89)
    //    - BUS/VAC OVP = 13.0 V (GLITCH_CTRL[3:2] = 3)
    //    - BUS OCP / IIN_REG = 3750 - 700 = 3050 mA (61 * 50 mA), keep iin-reg ON
    //    - Keep in STANDBY (SYS_CTRL BIT(3) = 1), watchdog off, ADC auto-hib ON
    bool ok = true;
    ok = ok && lnWrite8(kLnRegVFloatCtrl, 137u);
    ok = ok && lnUpdate8(kLnRegGlitchCtrl, (0x3u << 2), (0x3u << 2));
    ok = ok && lnSetIinLimitMa(3050u);
    ok = ok && lnWrite8(kLnRegNtcCtrl, 226u);
    ok = ok && lnUpdate8(kLnRegAdcCtrl, 0x03u, 0u);
    ok = ok && lnUpdate8(kLnRegRegCtrl, 0x0Cu, 0x02u);
    ok = ok && lnUpdate8(kLnRegRecoveryCtrl, 0xF3u, 0x00u);  // tbus_mon=0, tbat_mon=0, recovery=0
    // VBAT_OV enabled (bit5=0), VAC_OV enabled (bit4=0), IIN_OCP masked (bit6=1, iin-reg handles limit)
    ok = ok && lnUpdate8(kLnRegFaultCtrl, (1u << 6) | (1u << 5) | (1u << 4), (1u << 6));
    // VFLOAT loop disabled (bit5=1, bit7=0), IIN loop enabled (bit4=0, bit6=1)
    ok = ok && lnUpdate8(kLnRegRegCtrl, (1u << 7) | (1u << 6) | (1u << 5) | (1u << 4),
                         (1u << 6) | (1u << 5));
    // STANDBY_EN=1, REV_IIN_DET=0
    ok = ok && lnUpdate8(kLnRegSysCtrl, (1u << 3) | (1u << 2), (1u << 3));
    // Watchdog off, ADC auto-hib mode with all channels enabled
    ok = ok && lnUpdate8(kLnRegTimerCtrl, (1u << 7), 0u);
    ok = ok && lnUpdate8(kLnRegAdcCtrl, (0x7u << 5), (0x2u << 5));
    ok = ok && lnUpdate8(kLnRegAdcCtrl, (0x3u << 3), (0x3u << 3));
    ok = ok && lnWrite8(kLnRegAdcCfg, 0x3Eu);
    ok = ok && lnUpdate8(kLnRegAdcCtrl, (0x7u << 5), (0x0u << 5));
    ok = ok && lnUpdate8(kLnRegChargeCtrl, (1u << 7), (1u << 7));
    ok = ok && lnWrite8(kLnRegThresholdCtrl, 0x0Eu);

    if (!ok) {
        IOLog("NabuFastCharge: LN8000 init register write failed, staying in Fixed PD mode\n");
        return false;
    }

    uint32_t vin = 0, iin = 0, vbat = 0;
    (void)lnReadAdcs(&vin, &iin, &vbat);
    gFc.ln8kVinMv = vin;
    gFc.ln8kIinMa = iin;
    gFc.ln8kVbatMv = vbat;
    IOLog("NabuFastCharge: LN8000 @ I2C4(0x51) ready id=0x%02x vin=%umV vbat=%umV (STANDBY)\n",
          devId, vin, vbat);
    return true;
}

// ---------------------------------------------------------------------------
// PM8150B SMB5 Helpers
// ---------------------------------------------------------------------------
static void smb5ConfigureBase() {
    NabuSpmi &spmi = NabuSpmi::shared();
    bool ok = true;
    ok = spmi.write8(kPpidUsbin, kUsbinAdptAllowCfg, 0x0Cu) && ok;     // 5-12V window
    ok = spmi.write8(kPpidUsbin, kUsbinAdptAllowOvr, 0x08u) && ok;     // CONTINUOUS 4-12V
    ok = spmi.write8(kPpidUsbin, kUsbinAiclOptCfg, 0x80u) && ok;       // SUSPEND_ON_COLLAPSE, periodic AICL off
    ok = spmi.write8(kPpidMisc, kMiscSnarlBarkBite, 0x00u) && ok;      // SMB5 WDT off
    ok = spmi.updateBits8(kPpidMisc, kMiscWdCfg, 0xC2u, 0x00u) && ok;  // Disable WDT bark/AFP/plugin
    ok = spmi.write8(kPpidChgr, kChgrFccCfg, 60u) && ok;               // 3000 mA FCC
    ok = spmi.write8(kPpidChgr, kChgrEnableCmd, 0x01u) && ok;          // Charging enable
    gFc.smb5Ready = ok;
    if (!ok) {
        IOLog("NabuFastCharge: SMB5 base config partial/failed (EE0 ownership?)\n");
    }
}

static void smb5SetUsbinSuspend(bool suspend) {
    NabuSpmi &spmi = NabuSpmi::shared();
    (void)spmi.write8(kPpidUsbin, kUsbinCmdIl, suspend ? 0x01u : 0x00u);
}

static void smb5SetIclMa(uint32_t ma) {
    if (ma < 500u) ma = 500u;
    if (ma > 3000u) ma = 3000u;
    const uint8_t code = static_cast<uint8_t>(ma / 50u);
    NabuSpmi &spmi = NabuSpmi::shared();
    (void)spmi.write8(kPpidUsbin, kUsbinIclCfg, code);
    (void)spmi.write8(kPpidUsbin, kUsbinCmdIclOvr, 0x01u);
}

static void smb5ApplyRpFallback(uint8_t snkSts) {
    uint32_t ma = 500u;
    if (snkSts & (1u << 1)) {
        ma = 2500u;  // Rp 3.0A -> 2500 mA
    } else if (snkSts & (1u << 2)) {
        ma = 1500u;  // Rp 1.5A -> 1500 mA
    }
    gFc.rpMa = ma;
    smb5SetIclMa(ma);
}

// ---------------------------------------------------------------------------
// PM8150B USB-PD 3.0 Sink Helpers (PPID 0x217)
// ---------------------------------------------------------------------------
static bool pdPhyEnable() {
    NabuSpmi &spmi = NabuSpmi::shared();
    if (!spmi.isOwnedByEe0(kPpidPdPhy)) {
        IOLog("NabuFastCharge: PDPHY 0x217 not owned by EE0, staying in SMB5 Rp mode\n");
        return false;
    }
    (void)spmi.write8(kPpidPdPhy, kPdTxControl, 0x00u);
    (void)spmi.write8(kPpidPdPhy, kPdFrameFilter, 0x00u);
    (void)spmi.write8(kPpidPdPhy, kPdEnControl, 0x00u);
    IODelay(400);
    // Sink (PR=0), UFP (DR=0), PD 3.0 (Rev=2)
    (void)spmi.write8(kPpidPdPhy, kPdMsgConfig, 0x02u);
    (void)spmi.write8(kPpidPdPhy, kPdIntLatchedClr, 0xFFu);
    (void)spmi.write8(kPpidPdPhy, kPdRxAck, 0x00u);
    (void)spmi.write8(kPpidPdPhy, kPdEnControl, 0x01u);
    (void)spmi.write8(kPpidPdPhy, kPdFrameFilter, 0x21u);  // SOP + HARD_RESET
    gFc.txMsgId = 0;
    gFc.lastRxMsgId = 0xFFu;
    gFc.specRev = 2u;
    return true;
}

static void pdPhyDisable() {
    NabuSpmi &spmi = NabuSpmi::shared();
    if (!spmi.isOwnedByEe0(kPpidPdPhy)) return;
    (void)spmi.write8(kPpidPdPhy, kPdTxControl, 0x00u);
    (void)spmi.write8(kPpidPdPhy, kPdFrameFilter, 0x00u);
    (void)spmi.write8(kPpidPdPhy, kPdEnControl, 0x00u);
}

static bool pdTransmitMsg(uint8_t msgType, const uint32_t *objs, uint8_t numObjs) {
    if (numObjs > 7u) return false;
    NabuSpmi &spmi = NabuSpmi::shared();

    // Ensure no RX message is blocking TX
    uint8_t rxAck = 0;
    if (!spmi.read8Ppid(kPpidPdPhy, kPdRxAck, &rxAck) || (rxAck & 1u)) {
        return false;
    }

    // Clear TX control & readback to latch
    uint8_t dummy = 0;
    (void)spmi.write8(kPpidPdPhy, kPdTxControl, 0x00u);
    (void)spmi.read8Ppid(kPpidPdPhy, kPdTxControl, &dummy);

    const uint16_t hdr = static_cast<uint16_t>(
        (msgType & 0x1Fu) |
        ((gFc.specRev & 0x03u) << 6) |
        ((gFc.txMsgId & 0x07u) << 9) |
        ((numObjs & 0x07u) << 12));
    uint8_t hdrBytes[2] = {
        static_cast<uint8_t>(hdr & 0xFFu),
        static_cast<uint8_t>((hdr >> 8) & 0xFFu),
    };
    if (!spmi.writeBulk(kPpidPdPhy, kPdTxBufHdr, hdrBytes, 2u)) return false;

    if (numObjs > 0u && objs) {
        uint8_t payload[28];
        for (uint8_t i = 0; i < numObjs; ++i) {
            payload[4u * i + 0u] = static_cast<uint8_t>((objs[i] >> 0) & 0xFFu);
            payload[4u * i + 1u] = static_cast<uint8_t>((objs[i] >> 8) & 0xFFu);
            payload[4u * i + 2u] = static_cast<uint8_t>((objs[i] >> 16) & 0xFFu);
            payload[4u * i + 3u] = static_cast<uint8_t>((objs[i] >> 24) & 0xFFu);
        }
        if (!spmi.writeBulk(kPpidPdPhy, kPdTxBufData, payload, static_cast<uint8_t>(numObjs * 4u))) {
            return false;
        }
    }

    const uint8_t txSize = static_cast<uint8_t>(2u + numObjs * 4u - 1u);
    if (!spmi.write8(kPpidPdPhy, kPdTxSize, txSize)) return false;

    (void)spmi.write8(kPpidPdPhy, kPdTxControl, 0x00u);
    (void)spmi.read8Ppid(kPpidPdPhy, kPdTxControl, &dummy);
    (void)spmi.write8(kPpidPdPhy, kPdIntLatchedClr,
                      static_cast<uint8_t>(kPdIrqMsgTx | kPdIrqMsgTxFail | kPdIrqMsgTxDiscard));

    const uint8_t retries = (gFc.specRev >= 2u) ? 2u : 3u;
    const uint8_t txCtrl = static_cast<uint8_t>((retries << 5) | 0x01u);  // SOP + SEND_MSG
    if (!spmi.write8(kPpidPdPhy, kPdTxControl, txCtrl)) return false;

    gFc.txMsgId = static_cast<uint8_t>((gFc.txMsgId + 1u) & 0x07u);
    gFc.pdTxCount++;
    return true;
}

static bool pdSendFixedRequest(uint8_t pdoIdx, uint32_t opMa, uint32_t maxMa) {
    const uint32_t op10 = (opMa / 10u) & 0x3FFu;
    const uint32_t mx10 = (maxMa / 10u) & 0x3FFu;
    const uint32_t rdo = ((static_cast<uint32_t>(pdoIdx) & 0x7u) << 28) |
                         (1u << 24) |  // No USB Suspend
                         (op10 << 10) | mx10;
    return pdTransmitMsg(kPdDataRequest, &rdo, 1u);
}

static bool pdSendPpsRequest(uint8_t pdoIdx, uint32_t reqMv, uint32_t reqMa) {
    const uint32_t v20 = (reqMv / 20u) & 0x7FFu;
    const uint32_t i50 = (reqMa / 50u) & 0x7Fu;
    const uint32_t rdo = ((static_cast<uint32_t>(pdoIdx) & 0x7u) << 28) |
                         (1u << 24) |  // No USB Suspend
                         (v20 << 9) | i50;
    if (!pdTransmitMsg(kPdDataRequest, &rdo, 1u)) return false;
    gFc.lastPpsReqMs = nowMs();
    return true;
}

static void pdSendSinkCaps() {
    uint32_t pdos[3];
    uint8_t count = 2u;
    // PDO 1: Fixed 5V / 3A (USB Comm Capable)
    pdos[0] = (0u << 30) | (1u << 26) | ((5000u / 50u) << 10) | (3000u / 10u);
    // PDO 2: Fixed 9V / 3A
    pdos[1] = (0u << 30) | ((9000u / 50u) << 10) | (3000u / 10u);
    if (gFc.specRev >= 2u) {
        // PDO 3: PPS 3.3V-11V / 3A
        pdos[2] = (3u << 30) | (0u << 28) | ((11000u / 100u) << 17) | ((3300u / 100u) << 8) | (3000u / 50u);
        count = 3u;
    }
    (void)pdTransmitMsg(kPdDataSinkCap, pdos, count);
}

// ---------------------------------------------------------------------------
// Hard Exit & Safety Teardown
// ---------------------------------------------------------------------------
static void hardExitPps(const char *reason, bool request5v) {
    const bool wasPps = (gFc.state == FcPdPpsActive ||
                         gFc.state == FcPdPpsWaitAccept ||
                         gFc.state == FcPdPpsWaitPsRdy ||
                         gFc.ln8kSwitching);
    lnForceStandby();
    smb5SetUsbinSuspend(false);
    if (wasPps) {
        // Restore SMB5 ICL so we don't remain throttled at the 500mA bring-up limit
        uint32_t restoreMa = gFc.bestFixedMa ? gFc.bestFixedMa : (gFc.rpMa ? gFc.rpMa : 1500u);
        if (restoreMa > 200u) restoreMa -= 200u;
        if (restoreMa > 3000u) restoreMa = 3000u;
        smb5SetIclMa(restoreMa);
        IOLog("NabuFastCharge: PPS hard-exit reason=%s vbat=%umV ibat=%dmA tbat=%d.%dC\n",
              reason, gFc.vbatMv, gFc.ibatMa, gFc.tempCentiC / 100,
              (gFc.tempCentiC < 0 ? -gFc.tempCentiC : gFc.tempCentiC) % 100);
        gFc.ppsCooldownUntilMs = nowMs() + kPpsCooldownMs;
        if (gFc.pdPhyReady && gFc.attached &&
            strcmp(reason, "unplug") != 0 &&
            strcmp(reason, "typec_io") != 0 &&
            strcmp(reason, "otg_host") != 0 &&
            strcmp(reason, "hard_reset") != 0 &&
            strcmp(reason, "soft_reset") != 0 &&
            strcmp(reason, "new_srccap") != 0) {
            if (request5v) {
                const uint8_t idx = gFc.best5vIdx ? gFc.best5vIdx : 1u;
                const uint32_t ma = gFc.best5vMa ? gFc.best5vMa : 1500u;
                if (pdSendFixedRequest(idx, ma, ma)) {
                    gFc.fixedPdoIdx = idx;
                    gFc.fixedMv = 5000u;
                    gFc.fixedMa = ma;
                    gFc.state = FcPdFixedWaitAccept;
                    gFc.stateEnterMs = nowMs();
                    return;
                }
            } else if (gFc.bestFixedPdoIdx != 0u) {
                const uint8_t idx = gFc.bestFixedPdoIdx;
                const uint32_t mv = gFc.bestFixedMv;
                const uint32_t ma = gFc.bestFixedMa;
                if (pdSendFixedRequest(idx, ma, ma)) {
                    gFc.fixedPdoIdx = idx;
                    gFc.fixedMv = mv;
                    gFc.fixedMa = ma;
                    gFc.state = FcPdFixedWaitAccept;
                    gFc.stateEnterMs = nowMs();
                    IOLog("NabuFastCharge: PPS exit (%s) -> requesting bestFixed #%u %umV/%umA\n",
                          reason, idx, mv, ma);
                    return;
                }
            }
        }
        if (gFc.attached) {
            gFc.state = FcPdFixedReady;
            gFc.stateEnterMs = nowMs();
        }
    }
}

static void refreshFastTelemetry() {
    NabuSpmi &spmi = NabuSpmi::shared();
    uint8_t vb[2] = {}, ib[2] = {}, tb[2] = {};
    if (spmi.readBulk(kPpidFgInfo, 0xA0u, vb, 2u)) {
        const uint16_t rawV = static_cast<uint16_t>(vb[0] | (static_cast<uint16_t>(vb[1]) << 8));
        const uint32_t mv = static_cast<uint32_t>((static_cast<uint64_t>(rawV) * 122070ULL) / 1000000ULL);
        if (mv >= 2500u && mv <= 5000u) gFc.vbatMv = mv;
    }
    if (spmi.readBulk(kPpidFgInfo, 0xA2u, ib, 2u)) {
        const int16_t sRawI = static_cast<int16_t>(ib[0] | (static_cast<uint16_t>(ib[1]) << 8));
        gFc.ibatMa = static_cast<int32_t>(-((static_cast<int64_t>(sRawI) * 488281LL) / 1000000LL));
    }
    if (spmi.readBulk(kPpidFgTemp, 0x88u, tb, 2u)) {
        const int16_t degC = static_cast<int16_t>(tb[0] | (static_cast<uint16_t>(tb[1]) << 8));
        if (degC >= -40 && degC <= 90) {
            gFc.tempCentiC = static_cast<int32_t>(degC) * 100;
            gFc.tempValid = true;
        }
    }
}

static bool ppsEntryGateOk() {
    refreshFastTelemetry();
    if (gFc.mode < 2u || !gFc.ln8kReady || !gFc.hasPps) return false;
    if (nowMs() < gFc.ppsCooldownUntilMs) return false;
    if (gFc.ppsMaxMv < 10000u || gFc.ppsMaxMa < 2000u) return false;
    if (gFc.vbatMv < kPpsEnterMinVbatMv || gFc.vbatMv >= kPpsEnterMaxVbatMv) return false;
    if (gFc.socPct >= kPpsEnterMaxSoc) return false;
    if (!gFc.tempValid) return false;
    if (gFc.tempCentiC < kPpsEnterMinTempCC || gFc.tempCentiC > kPpsEnterMaxTempCC) return false;
    return true;
}

static void parseSourceCaps(const uint32_t *pdos, uint8_t count) {
    gFc.fixedPdoIdx = 0;
    gFc.fixedMv = 0;
    gFc.fixedMa = 0;
    gFc.bestFixedPdoIdx = 0;
    gFc.bestFixedMv = 0;
    gFc.bestFixedMa = 0;
    gFc.best5vIdx = 1;
    gFc.best5vMa = 1500;
    gFc.hasPps = false;
    gFc.ppsPdoIdx = 0;
    gFc.ppsMinMv = 0;
    gFc.ppsMaxMv = 0;
    gFc.ppsMaxMa = 0;

    uint32_t bestFixedPower = 0;
    uint32_t bestPpsPower = 0;

    for (uint8_t i = 0; i < count; ++i) {
        const uint32_t pdo = pdos[i];
        const uint32_t type = (pdo >> 30) & 0x3u;
        const uint8_t idx = static_cast<uint8_t>(i + 1u);

        if (type == 0u) {
            // Fixed Supply PDO
            const uint32_t mv = ((pdo >> 10) & 0x3FFu) * 50u;
            const uint32_t ma = (pdo & 0x3FFu) * 10u;
            if (mv == 5000u) {
                gFc.best5vIdx = idx;
                gFc.best5vMa = ma;
            }
            if (mv <= 9000u && mv >= 5000u) {
                const uint32_t pwr = mv * ma;
                if (pwr > bestFixedPower) {
                    bestFixedPower = pwr;
                    gFc.fixedPdoIdx = idx;
                    gFc.fixedMv = mv;
                    gFc.fixedMa = ma;
                    gFc.bestFixedPdoIdx = idx;
                    gFc.bestFixedMv = mv;
                    gFc.bestFixedMa = ma;
                }
            }
        } else if (type == 3u && ((pdo >> 28) & 0x3u) == 0u) {
            // Augmented PDO: Programmable Power Supply (PPS)
            const uint32_t maxMv = ((pdo >> 17) & 0xFFu) * 100u;
            const uint32_t minMv = ((pdo >> 8) & 0xFFu) * 100u;
            const uint32_t maxMa = (pdo & 0x7Fu) * 50u;
            if (maxMv >= 10000u && maxMa >= 2000u && minMv <= 5000u) {
                const uint32_t pwr = maxMv * maxMa;
                if (pwr > bestPpsPower) {
                    bestPpsPower = pwr;
                    gFc.hasPps = true;
                    gFc.ppsPdoIdx = idx;
                    gFc.ppsMinMv = minMv;
                    gFc.ppsMaxMv = maxMv;
                    gFc.ppsMaxMa = maxMa;
                }
            }
        }
    }

    IOLog("NabuFastCharge: PD SrcCap count=%u bestFixed=#%u(%umV/%umA) pps=%u(#%u %u-%umV/%umA)\n",
          count, gFc.fixedPdoIdx, gFc.fixedMv, gFc.fixedMa,
          gFc.hasPps ? 1u : 0u, gFc.ppsPdoIdx, gFc.ppsMinMv, gFc.ppsMaxMv, gFc.ppsMaxMa);
}

static void handlePdMessage(uint16_t hdr, const uint32_t *objs, uint8_t numObjs) {
    const uint8_t msgType = static_cast<uint8_t>(hdr & 0x1Fu);
    const uint8_t msgRev  = static_cast<uint8_t>((hdr >> 6) & 0x03u);
    const uint8_t msgId   = static_cast<uint8_t>((hdr >> 9) & 0x07u);
    const bool extended   = (hdr & (1u << 15)) != 0u;

    if (msgId == gFc.lastRxMsgId) {
        return;  // Duplicate retry
    }
    gFc.lastRxMsgId = msgId;
    gFc.pdRxCount++;

    if (extended) return;

    if (numObjs == 0u) {
        // Control message
        switch (msgType) {
        case kPdCtrlAccept:
            if (gFc.state == FcPdFixedWaitAccept) {
                gFc.state = FcPdFixedWaitPsRdy;
                gFc.stateEnterMs = nowMs();
            } else if (gFc.state == FcPdPpsWaitAccept) {
                gFc.state = FcPdPpsWaitPsRdy;
                gFc.stateEnterMs = nowMs();
            }
            break;

        case kPdCtrlPsRdy:
            if (gFc.state == FcPdFixedWaitPsRdy) {
                gFc.contractMv = gFc.fixedMv;
                gFc.contractMa = gFc.fixedMa;
                uint32_t iclMa = (gFc.contractMa > 200u) ? (gFc.contractMa - 200u) : gFc.contractMa;
                if (iclMa > 3000u) iclMa = 3000u;
                smb5SetUsbinSuspend(false);
                smb5SetIclMa(iclMa);
                gFc.state = FcPdFixedReady;
                gFc.stateEnterMs = nowMs();
                IOLog("NabuFastCharge: Fixed PD PS_RDY %umV/%umA -> SMB5 ICL=%umA\n",
                      gFc.contractMv, gFc.contractMa, iclMa);
            } else if (gFc.state == FcPdPpsWaitPsRdy) {
                // Bring-up LN8000 after PPS PS_RDY
                IOSleep(40);
                uint32_t vin = 0, iin = 0, vbat = 0;
                if (!lnReadAdcs(&vin, &iin, &vbat)) {
                    hardExitPps("ln8k_adc_err", false);
                    break;
                }
                gFc.ln8kVinMv = vin;
                gFc.ln8kIinMa = iin;
                gFc.ln8kVbatMv = vbat;

                const uint32_t minNeedMv = 2u * gFc.vbatMv + 250u;
                const uint32_t maxStepMv = gFc.ppsMaxMv < 10800u ? gFc.ppsMaxMv : 10800u;
                IOLog("NabuFastCharge: PPS pre-switch vin=%umV vbat=%umV req=%umV step=%u\n",
                      vin, gFc.vbatMv, gFc.ppsReqMv, gFc.ppsBringupSteps);
                if (vin < minNeedMv && gFc.ppsBringupSteps < 3u && gFc.ppsReqMv + 400u <= maxStepMv) {
                    const uint32_t nextMv = ((gFc.ppsReqMv + 400u) / 20u) * 20u;
                    IOLog("NabuFastCharge: PPS VIN %umV < 2*VBAT+250, stepping req -> %umV\n",
                          vin, nextMv);
                    gFc.ppsReqMv = nextMv;
                    gFc.ppsBringupSteps++;
                    if (pdSendPpsRequest(gFc.ppsPdoIdx, gFc.ppsReqMv, gFc.ppsReqMa)) {
                        gFc.state = FcPdPpsWaitAccept;
                        gFc.stateEnterMs = nowMs();
                    } else {
                        hardExitPps("pps_step_tx_err", false);
                    }
                    break;
                }

                // Require VIN >= 2*VBAT + 200mV and safely below 13V OVP threshold
                if (vin < 2u * gFc.vbatMv + 200u || vin > 12500u) {
                    IOLog("NabuFastCharge: PPS VIN %umV out of window [%u..12500]mV for VBAT=%umV\n",
                          vin, 2u * gFc.vbatMv + 200u, gFc.vbatMv);
                    hardExitPps("vin_window", false);
                    break;
                }

                uint32_t lnIin = gFc.ppsReqMa + 300u;
                if (lnIin < 1000u) lnIin = 1000u;
                if (lnIin > 3250u) lnIin = 3250u;
                (void)lnSetIinLimitMa(lnIin);
                // Disable RCP during startup, clear STANDBY_EN
                (void)lnUpdate8(kLnRegSysCtrl, (1u << 3) | (1u << 2), 0u);
                IOSleep(30);

                bool switching = false, fault = false;
                uint8_t fb = 0;
                uint8_t sts[4] = {};
                if (!lnCheckStatus(&switching, &fault, &fb, sts) || !switching || fault) {
                    gFc.ln8kLastFault = fb;
                    IOLog("NabuFastCharge: LN8000 failed switching check sw=%u fault=0x%02x sts=0x%02x,0x%02x,0x%02x,0x%02x\n",
                          switching ? 1u : 0u, fb, sts[0], sts[1], sts[2], sts[3]);
                    hardExitPps("sw_fail", false);
                    break;
                }

                // Re-read ADCs with switching FETs closed, arm RCP, and suspend PMIC USBIN
                uint32_t swVin = vin, swIin = iin, swVbat = vbat;
                if (lnReadAdcs(&swVin, &swIin, &swVbat)) {
                    gFc.ln8kVinMv = swVin;
                    gFc.ln8kIinMa = swIin;
                    gFc.ln8kVbatMv = swVbat;
                }
                IOLog("NabuFastCharge: PPS SWITCHING ON vin=%umV iin=%umA vbat=%umV\n",
                      gFc.ln8kVinMv, gFc.ln8kIinMa, gFc.ln8kVbatMv);

                (void)lnUpdate8(kLnRegSysCtrl, (1u << 2), (1u << 2));
                smb5SetUsbinSuspend(true);
                gFc.ln8kSwitching = true;
                gFc.contractMv = gFc.ppsReqMv;
                gFc.contractMa = gFc.ppsReqMa;
                gFc.state = FcPdPpsActive;
                gFc.stateEnterMs = nowMs();
                IOLog("NabuFastCharge: PPS+LN8000 ACTIVE vbus=%umV(adc=%umV) ibus=%umA vbat=%umV\n",
                      gFc.ppsReqMv, gFc.ln8kVinMv, gFc.ppsReqMa, gFc.vbatMv);
            }
            break;

        case kPdCtrlReject:
        case kPdCtrlWait:
            if (gFc.state == FcPdPpsWaitAccept || gFc.state == FcPdPpsWaitPsRdy) {
                hardExitPps("pd_reject", false);
            } else if (gFc.state == FcPdFixedWaitAccept) {
                gFc.state = FcRpFallback;
                gFc.stateEnterMs = nowMs();
            }
            break;

        case kPdCtrlGetSinkCap:
            pdSendSinkCaps();
            break;

        case kPdCtrlSoftReset:
            if (gFc.state == FcPdPpsActive || gFc.ln8kSwitching) {
                hardExitPps("soft_reset", false);
            }
            gFc.txMsgId = 0;
            gFc.lastRxMsgId = 0xFFu;
            (void)pdTransmitMsg(kPdCtrlAccept, nullptr, 0u);
            gFc.state = FcPdWaitSrcCap;
            gFc.stateEnterMs = nowMs();
            break;

        case kPdCtrlPing:
        default:
            break;
        }
        return;
    }

    // Data message
    if (msgType == kPdDataSrcCap) {
        gFc.specRev = (msgRev >= 2u) ? 2u : 1u;
        // Update PDPHY MSG_CONFIG spec rev to match source
        (void)NabuSpmi::shared().write8(kPpidPdPhy, kPdMsgConfig, gFc.specRev & 0x03u);
        parseSourceCaps(objs, numObjs);

        if (gFc.fixedPdoIdx != 0u) {
            // Always establish a Fixed PDO contract first (<= 9V)
            if (gFc.state == FcPdPpsActive || gFc.ln8kSwitching) {
                hardExitPps("new_srccap", false);
            }
            if (pdSendFixedRequest(gFc.fixedPdoIdx, gFc.fixedMa, gFc.fixedMa)) {
                gFc.state = FcPdFixedWaitAccept;
                gFc.stateEnterMs = nowMs();
            }
        }
    }
}

static void pdDrainRx() {
    if (!gFc.pdPhyReady) return;
    NabuSpmi &spmi = NabuSpmi::shared();

    // Check for Hard Reset signal
    uint8_t irqSts = 0;
    if (spmi.read8Ppid(kPpidPdPhy, kPdIntLatchedSts, &irqSts) && (irqSts & kPdIrqSigRx)) {
        (void)spmi.write8(kPpidPdPhy, kPdIntLatchedClr, 0xFFu);
        IOLog("NabuFastCharge: PD Hard_Reset received\n");
        hardExitPps("hard_reset", false);
        (void)pdPhyEnable();
        gFc.state = FcPdWaitSrcCap;
        gFc.stateEnterMs = nowMs();
        return;
    }

    for (unsigned iter = 0; iter < 4u; ++iter) {
        uint8_t rxAck = 0;
        if (!spmi.read8Ppid(kPpidPdPhy, kPdRxAck, &rxAck) || !(rxAck & 1u)) {
            break;
        }
        uint8_t rxSizeRaw = 0, rxSts = 0;
        bool ok = spmi.read8Ppid(kPpidPdPhy, kPdRxSize, &rxSizeRaw) &&
                  spmi.read8Ppid(kPpidPdPhy, kPdRxStatus, &rxSts);
        uint8_t buf[32] = {};
        uint8_t byteLen = 0;
        if (ok && rxSizeRaw >= 1u && rxSizeRaw <= 29u) {
            byteLen = static_cast<uint8_t>(rxSizeRaw + 1u);
            ok = spmi.readBulk(kPpidPdPhy, kPdRxBuf, buf, byteLen);
        } else {
            ok = false;
        }
        // Always release RX buffer ownership back to hardware
        (void)spmi.write8(kPpidPdPhy, kPdRxAck, 0x00u);
        (void)spmi.write8(kPpidPdPhy, kPdIntLatchedClr, kPdIrqMsgRx);

        if (ok && (rxSts & 0x07u) == 0u && byteLen >= 2u) {
            const uint16_t hdr = static_cast<uint16_t>(buf[0] | (static_cast<uint16_t>(buf[1]) << 8));
            const uint8_t numObjs = static_cast<uint8_t>((hdr >> 12) & 0x07u);
            if (byteLen >= static_cast<uint8_t>(2u + numObjs * 4u)) {
                uint32_t objs[7] = {};
                for (uint8_t i = 0; i < numObjs; ++i) {
                    const uint8_t off = static_cast<uint8_t>(2u + 4u * i);
                    objs[i] = static_cast<uint32_t>(buf[off]) |
                              (static_cast<uint32_t>(buf[off + 1u]) << 8) |
                              (static_cast<uint32_t>(buf[off + 2u]) << 16) |
                              (static_cast<uint32_t>(buf[off + 3u]) << 24);
                }
                handlePdMessage(hdr, objs, numObjs);
            }
        }
    }
}

static void startPpsBringup() {
    // Lower SMB5 ICL temporarily during PPS bring-up to eliminate cable IR drop
    smb5SetIclMa(500u);

    uint32_t reqMv = 2u * gFc.vbatMv + 1000u;
    uint32_t maxAllowedMv = gFc.ppsMaxMv < 10600u ? gFc.ppsMaxMv : 10600u;
    if (reqMv < gFc.ppsMinMv) reqMv = gFc.ppsMinMv;
    if (reqMv > maxAllowedMv) reqMv = maxAllowedMv;
    reqMv = (reqMv / 20u) * 20u;

    uint32_t reqMa = gFc.ppsMaxMa < kPpsMaxReqMa ? gFc.ppsMaxMa : kPpsMaxReqMa;
    reqMa = (reqMa / 50u) * 50u;

    gFc.ppsReqMv = reqMv;
    gFc.ppsReqMa = reqMa;
    gFc.ppsBringupSteps = 0u;
    if (pdSendPpsRequest(gFc.ppsPdoIdx, reqMv, reqMa)) {
        gFc.state = FcPdPpsWaitAccept;
        gFc.stateEnterMs = nowMs();
        IOLog("NabuFastCharge: PPS bring-up req=#%u %umV/%umA (vbat=%umV soc=%u%% tbat=%d.%dC)\n",
              gFc.ppsPdoIdx, reqMv, reqMa, gFc.vbatMv, gFc.socPct,
              gFc.tempCentiC / 100, (gFc.tempCentiC < 0 ? -gFc.tempCentiC : gFc.tempCentiC) % 100);
    } else {
        uint32_t restoreMa = gFc.bestFixedMa ? gFc.bestFixedMa : (gFc.rpMa ? gFc.rpMa : 1500u);
        if (restoreMa > 200u) restoreMa -= 200u;
        if (restoreMa > 3000u) restoreMa = 3000u;
        smb5SetIclMa(restoreMa);
    }
}

static void regulatePpsTick() {
    refreshFastTelemetry();
    bool switching = false, fault = false;
    uint8_t fb = 0;
    uint32_t vin = 0, iin = 0, vbat = 0;
    if (!lnCheckStatus(&switching, &fault, &fb) || !lnReadAdcs(&vin, &iin, &vbat)) {
        hardExitPps("i2c_err", true);
        return;
    }
    gFc.ln8kVinMv = vin;
    gFc.ln8kIinMa = iin;
    gFc.ln8kVbatMv = vbat;
    gFc.ln8kLastFault = fb;

    if (!switching || fault) {
        hardExitPps(fault ? "ln8k_fault" : "ln8k_stopped", true);
        return;
    }
    if (!gFc.tempValid || gFc.tempCentiC > kPpsExitMaxTempCC || gFc.tempCentiC < kPpsExitMinTempCC) {
        hardExitPps("thermal", true);
        return;
    }
    if (gFc.vbatMv >= kPpsHardMaxVbatMv) {
        hardExitPps("vbat_ceiling", true);
        return;
    }
    if (gFc.vbatMv >= kPpsEnterMaxVbatMv && gFc.ibatMa < kPpsExitTaperIbatMa) {
        hardExitPps("cv_taper_done", false);
        return;
    }

    // Regulate PPS voltage to hold IBAT <= 5500 mA and VBAT <= 4350 mV
    uint32_t nextMv = gFc.ppsReqMv;
    const uint32_t maxAllowedMv = gFc.ppsMaxMv < kPpsMaxReqMv ? gFc.ppsMaxMv : kPpsMaxReqMv;
    const uint32_t minStepMv = (2u * gFc.vbatMv + 100u > gFc.ppsMinMv) ? (2u * gFc.vbatMv + 100u) : gFc.ppsMinMv;

    if (gFc.vbatMv >= 4340u || gFc.ibatMa > kPpsTargetMaxIbatMa + 100) {
        if (nextMv >= minStepMv + 40u) nextMv -= 40u;
        else if (nextMv >= minStepMv + 20u) nextMv -= 20u;
    } else if (gFc.vbatMv >= 4320u || gFc.ibatMa > kPpsTargetMaxIbatMa) {
        if (nextMv >= minStepMv + 20u) nextMv -= 20u;
    } else if (gFc.vbatMv < kPpsEnterMaxVbatMv - 40u && gFc.ibatMa < kPpsTargetMaxIbatMa - 250 &&
               iin + 150u < gFc.ppsReqMa) {
        if (gFc.ibatMa < kPpsTargetMaxIbatMa - 800 && nextMv + 40u <= maxAllowedMv) {
            nextMv += 40u;
        } else if (nextMv + 20u <= maxAllowedMv) {
            nextMv += 20u;
        }
    }
    nextMv = (nextMv / 20u) * 20u;

    const uint64_t now = nowMs();
    if (nextMv != gFc.ppsReqMv || (now - gFc.lastPpsReqMs) >= kPpsKeepaliveMs) {
        gFc.ppsReqMv = nextMv;
        gFc.contractMv = nextMv;
        (void)pdSendPpsRequest(gFc.ppsPdoIdx, gFc.ppsReqMv, gFc.ppsReqMa);
    }
}

static uint32_t fastChargeTickLocked() {
    if (gFc.shuttingDown || gFc.mode == 0u) {
        return 0u;
    }

    NabuSpmi &spmi = NabuSpmi::shared();
    NabuTypecSample sample;
    const bool readOk = sample.read([&spmi](uint8_t reg, uint8_t *value) {
        return spmi.read8Ppid(kPpidTypec, reg, value);
    });
    if (sample.errors) {
        static unsigned retries, failures;
        ++retries;
        if (!readOk) ++failures;
        if (retries <= 4 || !(retries & (retries - 1)))
            IOLog("NabuFastCharge: Type-C retries=%u failures=%u\n", retries, failures);
    }
    const uint8_t snkSts = sample.sink, srcSts = sample.source;
    const bool isSink = readOk && ((snkSts & 0x0Fu) != 0u);
    const bool isHost = readOk && !isSink && ((srcSts & 0x0Fu) != 0u);

    if (!isSink) {
        if (gFc.attached) {
            // Preserve the immediate safe shutdown on persistent bus errors.
            hardExitPps(!readOk ? "typec_io" : (isHost ? "otg_host" : "unplug"), false);
            pdPhyDisable();
            gFc.attached = false;
            gFc.pdPhyReady = false;
            gFc.contractMv = 0;
            gFc.contractMa = 0;
            gFc.rpMa = 0;
            gFc.hasPps = false;
            gFc.state = FcDetached;
            if (readOk)
                IOLog("NabuFastCharge: charger detached (snk=0x%02x src=0x%02x)\n", snkSts, srcSts);
            else
                IOLog("NabuFastCharge: Type-C unavailable, charging session stopped\n");
        }
        return kTickSteadyMs;
    }

    // Newly attached sink (charger)
    if (!gFc.attached) {
        gFc.attached = true;
        gFc.contractMv = 5000u;
        gFc.contractMa = 500u;
        gFc.hasPps = false;
        gFc.srcCapReqTries = 0;
        gFc.lastSrcCapReqMs = nowMs();
        smb5ConfigureBase();
        smb5SetUsbinSuspend(false);
        smb5ApplyRpFallback(snkSts);
        gFc.pdPhyReady = pdPhyEnable();
        gFc.state = gFc.pdPhyReady ? FcPdWaitSrcCap : FcRpFallback;
        gFc.stateEnterMs = nowMs();
        IOLog("NabuFastCharge: charger attached snk=0x%02x rp=%umA pdphy=%u mode=%u\n",
              snkSts, gFc.rpMa, gFc.pdPhyReady ? 1u : 0u, gFc.mode);
    }

    // Drain incoming PD messages
    pdDrainRx();

    const uint64_t now = nowMs();
    switch (gFc.state) {
    case FcPdWaitSrcCap:
        // If charger was plugged in before boot, ask it for Source_Capabilities
        if (gFc.srcCapReqTries < 3u && (now - gFc.lastSrcCapReqMs) >= 1200u) {
            gFc.lastSrcCapReqMs = now;
            gFc.srcCapReqTries++;
            (void)pdTransmitMsg(kPdCtrlGetSrcCap, nullptr, 0u);
        } else if (gFc.srcCapReqTries >= 3u && (now - gFc.stateEnterMs) >= 5000u) {
            gFc.state = FcRpFallback;
            gFc.stateEnterMs = now;
            IOLog("NabuFastCharge: no PD Source_Capabilities, staying in Rp %umA mode\n", gFc.rpMa);
        }
        return kTickFastMs;

    case FcPdFixedWaitAccept:
    case FcPdFixedWaitPsRdy:
        if ((now - gFc.stateEnterMs) >= kHandshakeTimeoutMs) {
            IOLog("NabuFastCharge: Fixed PD handshake timeout in %s, falling back to Rp\n",
                  stateName(gFc.state));
            gFc.state = FcRpFallback;
            gFc.stateEnterMs = now;
            return kTickSteadyMs;
        }
        return kTickFastMs;

    case FcPdFixedReady:
        if (ppsEntryGateOk()) {
            startPpsBringup();
            return kTickFastMs;
        }
        return kTickSteadyMs;

    case FcPdPpsWaitAccept:
    case FcPdPpsWaitPsRdy:
        if ((now - gFc.stateEnterMs) >= kHandshakeTimeoutMs) {
            hardExitPps("pps_timeout", true);
            return kTickSteadyMs;
        }
        return kTickFastMs;

    case FcPdPpsActive:
        regulatePpsTick();
        return kTickSteadyMs;

    case FcRpFallback:
    default:
        return kTickSteadyMs;
    }
}

static void fastChargeTimerAction(OSObject *, IOTimerEventSource *sender) {
    if (!gFc.lock) return;
    IOLockLock(gFc.lock);
    const uint32_t nextMs = fastChargeTickLocked();
    IOLockUnlock(gFc.lock);
    if (nextMs > 0u && sender) {
        sender->setTimeoutMS(nextMs);
    }
}

}  // namespace

extern "C" void nabu_fastchg_init(OSObject *owner, IOWorkLoop *workLoop) {
    unsigned mode = 0;
    if (!PE_parse_boot_argn("nabu-fastchg", &mode, sizeof mode) || mode == 0u) {
        return;
    }
    if (mode > 2u) mode = 2u;

    if (!gFc.lock) {
        gFc.lock = IOLockAlloc();
        if (!gFc.lock) return;
    }

    IOLockLock(gFc.lock);
    if (gFc.initialized) {
        IOLockUnlock(gFc.lock);
        return;
    }
    gFc.mode = mode;
    gFc.state = FcDetached;
    gFc.initialized = true;

    if (!NabuSpmi::shared().init()) {
        IOLog("NabuFastCharge: SPMI init failed, disabled\n");
        gFc.mode = 0;
        gFc.state = FcDisabled;
        IOLockUnlock(gFc.lock);
        return;
    }

    if (mode >= 2u) {
        gFc.ln8kReady = lnProbeAndInit();
    }

    if (owner && workLoop) {
        gFc.timer = IOTimerEventSource::timerEventSource(owner, &fastChargeTimerAction);
        if (gFc.timer && workLoop->addEventSource(gFc.timer) == kIOReturnSuccess) {
            gFc.timer->setTimeoutMS(200u);
        } else {
            IOLog("NabuFastCharge: failed to attach timer to workloop\n");
            if (gFc.timer) {
                gFc.timer->release();
                gFc.timer = nullptr;
            }
        }
    }

    IOLog("NabuFastCharge: initialized mode=%u ln8k=%u\n", gFc.mode, gFc.ln8kReady ? 1u : 0u);
    IOLockUnlock(gFc.lock);
}

extern "C" void nabu_fastchg_update_battery(uint32_t vbatMv, int32_t ibatMa, uint32_t socPct,
                                            int32_t tempCentiC, bool tempValid) {
    if (!gFc.lock) return;
    IOLockLock(gFc.lock);
    gFc.vbatMv = vbatMv;
    gFc.ibatMa = ibatMa;
    gFc.socPct = socPct;
    gFc.tempCentiC = tempCentiC;
    gFc.tempValid = tempValid;
    IOLockUnlock(gFc.lock);
}

extern "C" void nabu_fastchg_get_adapter(uint32_t *watts, uint32_t *mv, uint32_t *ma) {
    uint32_t outMv = 0, outMa = 0, outW = 0;
    if (gFc.lock && gFc.initialized && gFc.mode > 0u) {
        IOLockLock(gFc.lock);
        if (gFc.attached) {
            if (gFc.state == FcPdPpsActive && gFc.ppsReqMv > 0u) {
                outMv = gFc.ppsReqMv;
                outMa = gFc.ppsReqMa;
            } else if (gFc.contractMv > 0u && gFc.contractMa > 0u) {
                outMv = gFc.contractMv;
                outMa = gFc.contractMa;
            } else {
                outMv = 5000u;
                outMa = gFc.rpMa ? gFc.rpMa : 1500u;
            }
            outW = static_cast<uint32_t>((static_cast<uint64_t>(outMv) * outMa + 500000ull) / 1000000ull);
            if (outW == 0u) outW = 5u;
        }
        IOLockUnlock(gFc.lock);
    }
    if (watts) *watts = outW;
    if (mv) *mv = outMv;
    if (ma) *ma = outMa;
}

extern "C" void nabu_fastchg_format_status(char *buf, size_t len) {
    if (!buf || len == 0u) return;
    if (!gFc.lock || !gFc.initialized) {
        snprintf(buf, len, "mode=0 state=disabled");
        return;
    }
    IOLockLock(gFc.lock);
    const char *pdStr = "none";
    if (gFc.state == FcPdPpsActive) pdStr = "pps";
    else if (gFc.state == FcPdFixedReady) pdStr = "fixed";
    else if (gFc.attached && gFc.pdPhyReady) pdStr = "nego";

    const uint32_t vbus = (gFc.state == FcPdPpsActive && gFc.ln8kVinMv > 0u) ? gFc.ln8kVinMv
                        : (gFc.contractMv ? gFc.contractMv : (gFc.attached ? 5000u : 0u));
    const uint32_t ibus = (gFc.state == FcPdPpsActive) ? gFc.ln8kIinMa
                        : (gFc.contractMa ? gFc.contractMa : gFc.rpMa);
    const uint32_t w = static_cast<uint32_t>((static_cast<uint64_t>(vbus) * ibus + 500000ull) / 1000000ull);
    const char *lnStr = !gFc.ln8kReady ? "off" : (gFc.ln8kSwitching ? "sw" : "stby");
    const int32_t tAbs = gFc.tempCentiC < 0 ? -gFc.tempCentiC : gFc.tempCentiC;

    snprintf(buf, len,
             "mode=%u state=%s pd=%s vbus=%umV ibus=%umA ln8k=%s vbat=%umV ibat=%dmA tbat=%d.%dC w=%uW",
             gFc.mode, stateName(gFc.state), pdStr, vbus, ibus, lnStr,
             gFc.vbatMv, gFc.ibatMa, gFc.tempCentiC / 100, (tAbs % 100) / 10, w);
    IOLockUnlock(gFc.lock);
}

extern "C" bool nabu_fastchg_is_pps_active(void) {
    return gFc.initialized && gFc.state == FcPdPpsActive && gFc.ln8kSwitching;
}

extern "C" bool nabu_fastchg_is_attached(void) {
    return gFc.initialized && gFc.attached;
}

extern "C" void nabu_fastchg_shutdown(void) {
    if (!gFc.lock || !gFc.initialized) return;
    IOLockLock(gFc.lock);
    if (!gFc.shuttingDown) {
        gFc.shuttingDown = true;
        if (gFc.timer) {
            gFc.timer->cancelTimeout();
        }
        hardExitPps("shutdown", true);
        pdPhyDisable();
        gFc.state = FcShutdown;
        IOLog("NabuFastCharge: safe shutdown complete (LN8000 STANDBY, USBIN resumed)\n");
    }
    IOLockUnlock(gFc.lock);
}
