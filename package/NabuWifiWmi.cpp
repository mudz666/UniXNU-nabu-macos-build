// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu, SM8150) WCN3990 Wi-Fi Stage 3B —
// Copy Engine (CE0..CE4) + HTC + WMI-TLV + Full Station State Machine (On-Demand Scan,
// Open/WPA2-PSK Auth+Assoc+4-Way EAPOL+GTK Rekey) + HTT 64-bit 802.3 Ethernet TX/RX
// + macOS 27.3 nw_wifi_* ABI for WifiNet.cpp / NabuEthernet.cpp (en0 IO80211Controller).
//
// Design & Safety Invariants:
//   1. Pure kernel C++ unit: zero IOKit C++ subclasses, zero global constructors
//      (0 __mod_init_func), zero `dc zva`, tiny kernel stack (all state heap-allocated).
//   2. Dedicated `nabu-wifi-wmi` kernel thread owns all WCN3990 MMIO / CE / WMI / HTT
//      operations; external callers communicate via IOLock-protected request & TX queues.
//   3. All DMA buffers physically contiguous < 35-bit (0x00000007fffff000ULL, pa+size <= 32 GiB).
//   4. Fixed pre-allocated per-slot TX/RX DMA buffers — never unmapped (zero SMMU fault risk).
//   5. RX rings keep a 4-descriptor (64B cacheline) gap between wrIdx and swIdx.
//   6. Level-high GIC SPIs 446..449: ISR clears HOST_IE = 0 immediately; worker W1Cs HOST_IS
//      before draining and re-enables HOST_IE = 1 afterward.

#include "NabuWifiWmi.h"
#include "nw_abi.h"
#include "NabuWifiWpa2.h"

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <stdint.h>
#include <string.h>

extern "C" {
int armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *),
                      void *arg, uint32_t *count, uint64_t *last)
    __attribute__((weak_import));
}

namespace {

// ---- WCN3990 MMIO & Copy Engine Hardware Constants (Linux 6.18.39 ath10k) ----
constexpr uint64_t kWcn3990MmioBase       = 0x18800000ULL;
constexpr uint64_t kWcn3990MmioSize       = 0x00800000ULL;
constexpr uint64_t kDmaMask35Bit          = 0x00000007fffff000ULL;
constexpr uint64_t kDmaLimit35Bit         = 0x0000000800000000ULL;
constexpr uint64_t kCeDescAddrMask35      = 0x00000007ffffffffULL;

constexpr uint32_t kCeBaseAddr            = 0x00240000u;
constexpr uint32_t kCeStride              = 0x00001000u;
constexpr uint32_t kCeCountTotal          = 12u;
constexpr uint32_t kCeActiveCount         = 5u;   // CE0..CE4

constexpr uint32_t kCeRriLowOff           = 0x0024c004u;
constexpr uint32_t kCeRriHighOff          = 0x0024c008u;

constexpr uint32_t kCeSrBaLoOff           = 0x00u;
constexpr uint32_t kCeSrBaHiOff           = 0x04u;
constexpr uint32_t kCeSrSizeOff           = 0x08u;
constexpr uint32_t kCeDrBaLoOff           = 0x0cu;
constexpr uint32_t kCeDrBaHiOff           = 0x10u;
constexpr uint32_t kCeDrSizeOff           = 0x14u;
constexpr uint32_t kCeCtrl1Off            = 0x18u;
constexpr uint32_t kCeHostIeOff           = 0x2cu;
constexpr uint32_t kCeHostIsOff           = 0x30u;
constexpr uint32_t kCeMiscIeOff           = 0x34u;
constexpr uint32_t kCeSrWrIdxOff          = 0x3cu;
constexpr uint32_t kCeDstWrIdxOff         = 0x40u;
constexpr uint32_t kCeCurSrriOff          = 0x44u;
constexpr uint32_t kCeCurDrriOff          = 0x48u;
constexpr uint32_t kCeSrWmOff             = 0x4cu;
constexpr uint32_t kCeDrWmOff             = 0x50u;

constexpr uint32_t kCeCtrl1RriUpd         = 0x00080000u;
constexpr uint32_t kCeCtrl1DmaxMask       = 0x0000ffffu;
constexpr uint32_t kCeCtrl1SrcSwapMask    = (1u << 17);
constexpr uint32_t kCeCtrl1DstSwapMask    = (1u << 18);
constexpr uint32_t kCeHostIsClearMask     = 0x0000001fu;
constexpr uint32_t kCeMiscErrMask         = 0x000003e0u;

constexpr uint32_t kCeShadowSrWr0         = 0x00032000u;
constexpr uint32_t kCeShadowSrWr3         = 0x0003200cu;
constexpr uint32_t kCeShadowSrWr4         = 0x00032010u;

constexpr uint32_t kCeIntidBase           = 446u;  // GIC_SPI 414 + 32
constexpr uint32_t kCeRxGapSlots          = 4u;
constexpr uint32_t kHostWakeBit           = (1u << 31);

// ---- HTC Protocol Constants ----
constexpr uint8_t  kHtcTxFlagNeedCredit   = 0x01u;
constexpr uint8_t  kHtcRxFlagTrailer      = 0x02u;

constexpr uint16_t kHtcMsgReady           = 1u;
constexpr uint16_t kHtcMsgConnSvc         = 2u;
constexpr uint16_t kHtcMsgConnSvcResp     = 3u;
constexpr uint16_t kHtcMsgSetupCompleteEx = 5u;

constexpr uint16_t kHtcSvcWmiControl      = 0x0100u;
constexpr uint16_t kHtcSvcHttData         = 0x0300u;

constexpr uint16_t kHtcConnFlagDisCredit  = 0x0008u;
constexpr uint8_t  kHtcRecCredits         = 1u;

// ---- WMI-TLV Command & Event IDs (verified against Linux 6.18.39 ath10k/wmi-tlv.h) ----
constexpr uint32_t kWmiTlvInitCmdId             = 0x00001u;
constexpr uint32_t kWmiTlvStartScanCmdId        = 0x03001u;
constexpr uint32_t kWmiTlvStopScanCmdId         = 0x03002u;
constexpr uint32_t kWmiTlvScanChanListCmdId     = 0x03003u;
constexpr uint32_t kWmiTlvPdevSetRdCmdId        = 0x04001u;
constexpr uint32_t kWmiTlvPdevSetParamCmdId     = 0x04003u;
constexpr uint32_t kWmiTlvVdevCreateCmdId       = 0x05001u;
constexpr uint32_t kWmiTlvVdevStartReqCmdId     = 0x05003u;
constexpr uint32_t kWmiTlvVdevUpCmdId           = 0x05005u;
constexpr uint32_t kWmiTlvVdevStopCmdId         = 0x05006u;
constexpr uint32_t kWmiTlvVdevDownCmdId         = 0x05007u;
constexpr uint32_t kWmiTlvVdevSetParamCmdId     = 0x05008u;
constexpr uint32_t kWmiTlvVdevInstallKeyCmdId   = 0x05009u;
constexpr uint32_t kWmiTlvPeerCreateCmdId       = 0x06001u;
constexpr uint32_t kWmiTlvPeerDeleteCmdId       = 0x06002u;
constexpr uint32_t kWmiTlvPeerFlushTidsCmdId    = 0x06003u;
constexpr uint32_t kWmiTlvPeerSetParamCmdId     = 0x06004u;
constexpr uint32_t kWmiTlvPeerAssocCmdId        = 0x06005u;
constexpr uint32_t kWmiTlvMgmtTxSendCmdId       = 0x07008u;
constexpr uint32_t kWmiTlvStaPowersaveModeCmdId  = 0x09001u;
constexpr uint32_t kWmiTlvStaPowersaveParamCmdId = 0x09002u;

constexpr uint32_t kWmiTlvSvcReadyEvId          = 0x00001u;
constexpr uint32_t kWmiTlvReadyEvId             = 0x00002u;
constexpr uint32_t kWmiTlvSvcAvailEvId          = 0x00003u;
constexpr uint32_t kWmiTlvScanEvId              = 0x03001u;
constexpr uint32_t kWmiTlvChanInfoEvId          = 0x04002u;
constexpr uint32_t kWmiTlvVdevStartRespEvId     = 0x05001u;
constexpr uint32_t kWmiTlvVdevStoppedEvId       = 0x05002u;
constexpr uint32_t kWmiTlvInstallKeyComplEvId   = 0x05003u;
constexpr uint32_t kWmiTlvPeerStaKickoutEvId    = 0x06001u;
constexpr uint32_t kWmiTlvPeerAssocConfEvId     = 0x06006u;
constexpr uint32_t kWmiTlvPeerDeleteRespEvId    = 0x06007u;
constexpr uint32_t kWmiTlvMgmtRxEvId            = 0x07001u;
constexpr uint32_t kWmiTlvMgmtTxComplEvId       = 0x07006u;
constexpr uint32_t kWmiTlvMgmtTxBundleComplEvId = 0x07007u;

// ---- WMI-TLV Tags (verified against Linux 6.18.39 ath10k/wmi-tlv.h) ----
constexpr uint16_t kWmiTagArrayUint32           = 16u;
constexpr uint16_t kWmiTagArrayByte             = 17u;
constexpr uint16_t kWmiTagArrayStruct           = 18u;
constexpr uint16_t kWmiTagArrayFixedStruct      = 19u;
constexpr uint16_t kWmiTagSvcReadyEv            = 32u;
constexpr uint16_t kWmiTagHalRegCap             = 33u;
constexpr uint16_t kWmiTagHostMemReq            = 34u;
constexpr uint16_t kWmiTagReadyEv               = 35u;
constexpr uint16_t kWmiTagScanEv                = 36u;
constexpr uint16_t kWmiTagVdevStartRespEv       = 40u;
[[maybe_unused]] constexpr uint16_t kWmiTagVdevStoppedEv = 41u;
constexpr uint16_t kWmiTagMgmtRxHdr             = 44u;
constexpr uint16_t kWmiTagInitCmd               = 74u;
constexpr uint16_t kWmiTagResourceConfig        = 75u;
constexpr uint16_t kWmiTagHostMemChunk          = 76u;
constexpr uint16_t kWmiTagStartScanCmd          = 77u;
constexpr uint16_t kWmiTagStopScanCmd           = 78u;
constexpr uint16_t kWmiTagScanChanListCmd       = 79u;
constexpr uint16_t kWmiTagChannel               = 80u;
constexpr uint16_t kWmiTagPdevSetRdCmd          = 81u;
constexpr uint16_t kWmiTagPdevSetParamCmd       = 82u;
constexpr uint16_t kWmiTagVdevCreateCmd         = 86u;
constexpr uint16_t kWmiTagVdevStartReqCmd       = 88u;
constexpr uint16_t kWmiTagVdevUpCmd             = 92u;
constexpr uint16_t kWmiTagVdevStopCmd           = 93u;
constexpr uint16_t kWmiTagVdevDownCmd           = 94u;
constexpr uint16_t kWmiTagVdevSetParamCmd       = 95u;
constexpr uint16_t kWmiTagVdevInstallKeyCmd     = 96u;
constexpr uint16_t kWmiTagPeerCreateCmd         = 97u;
constexpr uint16_t kWmiTagPeerDeleteCmd         = 98u;
constexpr uint16_t kWmiTagPeerFlushTidsCmd      = 99u;
constexpr uint16_t kWmiTagPeerSetParamCmd       = 100u;
constexpr uint16_t kWmiTagPeerAssocCmd          = 101u;
constexpr uint16_t kWmiTagVhtRateSet            = 102u;
constexpr uint16_t kWmiTagStaPowersaveModeCmd   = 108u;
constexpr uint16_t kWmiTagStaPowersaveParamCmd  = 109u;
constexpr uint16_t kWmiTagMgmtTxCmd             = 422u;
constexpr uint16_t kWmiTagMgmtTxComplEv         = 423u;
[[maybe_unused]] constexpr uint16_t kWmiTagPeerAssocConfEv = 434u;
constexpr uint16_t kWmiTagMgmtTxComplBundleEv   = 552u;
constexpr uint16_t kWmiTagSvcAvailEv            = 559u;

// WMI-TLV PDEV / VDEV / PEER params & ciphers
constexpr uint32_t kWmiPdevParamTxChainMask     = 1u;
constexpr uint32_t kWmiPdevParamRxChainMask     = 2u;
constexpr uint32_t kWmiPdevParamTxpowerLimit2g  = 3u;
constexpr uint32_t kWmiPdevParamTxpowerLimit5g  = 4u;
constexpr uint32_t kWmiPdevParamDynamicBw       = 10u;
constexpr uint32_t kWmiPdevParamPmfQos          = 34u;
constexpr uint32_t kWmiPdevParamArpAcOverride   = 35u;
constexpr uint32_t kWmiPdevParamAniEnable       = 37u;
constexpr uint32_t kWmiVdevParamMgmtRate        = 25u;
constexpr uint32_t kWmiVdevParamNss             = 34u;
constexpr uint32_t kWmiVdevParamTxEncapType     = 48u;

constexpr uint32_t kWmiPeerParamAuthorize       = 3u;
constexpr uint32_t kWmiPeerParamDummyVar        = 0xffu;
constexpr uint32_t kWmiPeerFlagAuth             = 0x00000001u;
constexpr uint32_t kWmiPeerFlagQos              = 0x00000002u;
constexpr uint32_t kWmiPeerFlagNeedPtk4Way      = 0x00000004u;
[[maybe_unused]] constexpr uint32_t kWmiPeerFlagNeedGtk2Way = 0x00000010u;
constexpr uint32_t kWmiPeerFlagHt               = 0x00001000u;
constexpr uint32_t kWmiPeerFlag40Mhz            = 0x00002000u;
constexpr uint32_t kWmiPeerFlagLdpc             = 0x00010000u;
constexpr uint32_t kWmiPeerFlagVht              = 0x02000000u;
constexpr uint32_t kWmiPeerFlag80Mhz            = 0x04000000u;

constexpr uint32_t kWmiKeyPairwise              = 0x00u;
constexpr uint32_t kWmiKeyGroup                 = 0x01u;
constexpr uint32_t kWmiTlvCipherTkip            = 2u;
constexpr uint32_t kWmiTlvCipherAesCcm          = 4u;

constexpr uint32_t kWmiRcDsFlag                 = 0x00000001u;
constexpr uint32_t kWmiRcCw40Flag               = 0x00000002u;
constexpr uint32_t kWmiRcSgiFlag                = 0x00000004u;
constexpr uint32_t kWmiRcHtFlag                 = 0x00000008u;

// ---- HTT Protocol Constants (Linux 6.18.39 ath10k htt.h / htt_tx.c / htt_rx.c) ----
constexpr uint8_t  kHttH2tMsgVersionReq         = 0u;
constexpr uint8_t  kHttH2tMsgTxFrm              = 1u;
constexpr uint8_t  kHttH2tMsgRxRingCfg          = 2u;
constexpr uint8_t  kHttH2tMsgAggrCfg            = 5u;
constexpr uint8_t  kHttH2tMsgFragDescBankCfg    = 6u;

constexpr uint8_t  kHttT2hMsgVersionConf        = 0x00u;
constexpr uint8_t  kHttT2hMsgRxInd              = 0x01u;
constexpr uint8_t  kHttT2hMsgPeerMap            = 0x03u;
constexpr uint8_t  kHttT2hMsgPeerUnmap          = 0x04u;
constexpr uint8_t  kHttT2hMsgTxComplInd         = 0x07u;
constexpr uint8_t  kHttT2hMsgSecInd             = 0x0bu;
constexpr uint8_t  kHttT2hMsgMgmtTxComplInd     = 0x0eu;
constexpr uint8_t  kHttT2hMsgRxInOrdPaddrInd    = 0x12u;

constexpr uint8_t  kHttTxModeEthernet           = 2u;
constexpr uint8_t  kHttTxFlags0NoEncrypt        = (1u << 2);
constexpr uint16_t kHttTxFlags1Postponed        = (1u << 11);
constexpr uint8_t  kHttTxExtTidNonQosMcast      = 16u;
constexpr uint16_t kHttInvalidPeerId            = 0xffffu;
constexpr uint32_t kHttPrefetchLenMax           = 50u;

constexpr uint32_t kHttRxRingSize               = 256u;
constexpr uint32_t kHttRxFillCount              = 127u;
constexpr uint32_t kHttRxBufSize                = 2048u;
constexpr uint32_t kHttRxSlabBufs               = 32u;
constexpr uint32_t kHttRxSlabCount              = 4u;
constexpr uint32_t kHttRxDescV2Size             = 360u;  // 90 dwords
constexpr uint32_t kHttRxAttentionOff           = 4u;    // 1 dword
constexpr uint32_t kHttRxMsduStartInfo1Off      = 36u;   // 7*4 + 8
constexpr uint32_t kHttMsduExtDesc64Size        = 72u;
constexpr uint16_t kHttRxRingFlagsAll           = 0xffffu;

constexpr uint32_t kRxAttentionMgmtType         = (1u << 8);
constexpr uint32_t kRxAttentionTkipMicErr       = (1u << 28);
constexpr uint32_t kRxAttentionDecryptErr       = (1u << 29);
constexpr uint32_t kRxAttentionFcsErr           = (1u << 30);
constexpr uint32_t kRxAttentionMsduDone         = (1u << 31);

constexpr uint32_t kHttTxSlotCount              = 256u;
constexpr uint32_t kHttTxSlotBufSize            = 2048u;
constexpr uint32_t kMgmtTxSlotCount             = 16u;
constexpr uint32_t kMgmtTxSlotBufSize           = 2048u;
constexpr uint32_t kTxQueueDepth                = 256u;
constexpr uint32_t kTxMaxFrameBytes             = 1600u;

// Matches NabuEthernet.cpp so en0 and WCN3990 STA VDEV share the exact same unicast LAA MAC.
static const uint8_t kDefaultLaaMac[6] = {0x02u, 0x81u, 0x50u, 0x4eu, 0xabu, 0x01u};

constexpr uint32_t kWmiTlvAbiVer0               = 0x01000000u;
constexpr uint32_t kWmiTlvAbiVer1               = 53u;
constexpr uint32_t kWmiTlvAbiNs0                = 0x5f414351u;
constexpr uint32_t kWmiTlvAbiNs1                = 0x00004c4du;
constexpr uint32_t kWmiTlvAbiNs2                = 0x00000000u;
constexpr uint32_t kWmiTlvAbiNs3                = 0x00000000u;

constexpr uint32_t kWmiSvcBitRxFullReorder      = 65u;
constexpr uint32_t kWmiSvcBitMgmtTxWmi          = 76u;
constexpr uint32_t kWmiSvcBitPeerAssocConf      = 79u;
constexpr uint32_t kWmiSvcBitSyncDeleteCmds     = 92u;
constexpr uint32_t kWmiSvcBitTxDataAckRssi      = 174u;
constexpr uint32_t kWmiSvcBitExtendAddr         = 179u;

constexpr uint32_t kNumUnitsIsVdevs             = (1u << 0);
constexpr uint32_t kNumUnitsIsPeers             = (1u << 1);
constexpr uint32_t kNumUnitsIsActivePeers       = (1u << 2);

constexpr uint32_t kTargetTlvNumVdevs           = 4u;
constexpr uint32_t kTargetHlTlvNumPeers         = 33u;
constexpr uint32_t kTargetHlTlvAstSkid          = 16u;
constexpr uint32_t kTargetHlTlvNumWds           = 2u;
constexpr uint32_t kTargetTlvNumMsduDesc        = 1056u;
constexpr uint32_t kTargetTlvNumTdlsVdevs       = 1u;
constexpr uint32_t kTargetTlvNumWowPatterns     = 22u;
constexpr uint32_t kTxEncapNativeWifi           = 1u;  // ATH10K_HW_TXRX_NATIVE_WIFI (ath10k/mac.c:5533-5546)
constexpr uint32_t kRxDecapModeEthernet         = 2u;  // ATH10K_HW_TXRX_ETHERNET (802.3 decap in HW)
constexpr uint32_t kWmiFlagMgmtBundleTxCompl    = (1u << 9);
constexpr uint32_t kWmiRsrcFlagTxAckRssi        = (1u << 18);

constexpr uint32_t kWmiChanFlagPassive          = (1u << 7);
constexpr uint32_t kWmiChanFlagAdhocAllowed     = (1u << 8);
constexpr uint32_t kWmiChanFlagDfs              = (1u << 10);
constexpr uint32_t kWmiChanFlagAllowHt          = (1u << 11);
constexpr uint32_t kWmiChanFlagAllowVht         = (1u << 12);
constexpr uint32_t kWmiPhyMode11A               = 0u;
constexpr uint32_t kWmiPhyMode11G               = 1u;
constexpr uint32_t kWmiPhyMode11NA_HT20         = 4u;
constexpr uint32_t kWmiPhyMode11NG_HT20         = 5u;
constexpr uint32_t kWmiPhyMode11AC_VHT20        = 8u;
constexpr uint32_t kWmiPhyMode11AC_VHT40        = 9u;
constexpr uint32_t kWmiPhyMode11AC_VHT80        = 10u;

constexpr uint32_t kWmiVdevTypeSta              = 2u;
constexpr uint32_t kWmiVdevSubtypeNone          = 0u;

constexpr uint32_t kWmiScanReqIdPrefix          = 0xa000u;
constexpr uint32_t kWmiScanPriorityLow          = 1u;
constexpr uint32_t kWmiScanCtrlAddBcastProbeReq = 0x02u;
constexpr uint32_t kWmiScanCtrlAddCckRates      = 0x04u;
constexpr uint32_t kWmiScanCtrlAddOfdmRates     = 0x08u;
constexpr uint32_t kWmiScanCtrlChanStatEv       = 0x10u;
// bit 5 (0x20u) = WMI_SCAN_FILTER_PROBE_REQ: leave 0 so firmware does not filter probe requests
constexpr uint32_t kWmiScanCtrlContinueOnError  = 0x80u;

enum : uint32_t {
    kWmiScanStopOne     = 0x00000000u,
    kWmiScanStopVdevAll = 0x01000000u,
    kWmiScanStopAll     = 0x04000000u,
};

constexpr uint32_t kWmiScanEvStarted            = (1u << 0);
constexpr uint32_t kWmiScanEvCompleted          = (1u << 1);
constexpr uint32_t kWmiScanEvBssChan            = (1u << 2);
constexpr uint32_t kWmiScanEvForeignChan        = (1u << 3);
constexpr uint32_t kWmiScanEvDequeued           = (1u << 4);
constexpr uint32_t kWmiScanEvStartFailed        = (1u << 6);
constexpr uint32_t kWmiScanEvForeignChanExit    = (1u << 8);

constexpr uint32_t kMaxHostMemChunks            = 64u;
constexpr uint32_t kMaxHostMemChunkBytes        = 256u * 1024u;
constexpr uint32_t kMaxScanAps                  = 64u;
constexpr uint32_t kScanChannelCount            = 38u;

static const uint16_t kScanChannelsMhz[kScanChannelCount] = {
    // 13 x 2.4 GHz (ch 1..13)
    2412u, 2417u, 2422u, 2427u, 2432u, 2437u, 2442u,
    2447u, 2452u, 2457u, 2462u, 2467u, 2472u,
    // 4 x 5 GHz UNII-1 (ch 36..48)
    5180u, 5200u, 5220u, 5240u,
    // 4 x 5 GHz UNII-2A DFS (ch 52..64)
    5260u, 5280u, 5300u, 5320u,
    // 12 x 5 GHz UNII-2C DFS (ch 100..144)
    5500u, 5520u, 5540u, 5560u, 5580u, 5600u,
    5620u, 5640u, 5660u, 5680u, 5700u, 5720u,
    // 5 x 5 GHz UNII-3 (ch 149..165)
    5745u, 5765u, 5785u, 5805u, 5825u,
};

// ---- Packed Wire Structures (verified against Linux 6.18.39 ath10k) ----
struct alignas(16) CeDesc64 {
    uint64_t addr;
    uint16_t nbytes;
    uint16_t flags;
    uint32_t toeplitzHashResult;
};
static_assert(sizeof(CeDesc64) == 16u, "CeDesc64");
static_assert(__builtin_offsetof(CeDesc64, nbytes) == 8u, "CeDesc64::nbytes");

struct __attribute__((packed)) HtcHdr {
    uint8_t  eid;
    uint8_t  flags;
    uint16_t len;
    uint8_t  trailerLen;
    uint8_t  seqNo;
    uint16_t padLen;
};
static_assert(sizeof(HtcHdr) == 8u, "HtcHdr");

struct __attribute__((packed)) WmiTlvHdr {
    uint16_t len;
    uint16_t tag;
};
static_assert(sizeof(WmiTlvHdr) == 4u, "WmiTlvHdr");

struct __attribute__((packed)) WmiMacAddr {
    uint8_t addr[6];
    uint8_t pad[2];
};
static_assert(sizeof(WmiMacAddr) == 8u, "WmiMacAddr");

struct __attribute__((packed)) WmiSsid {
    uint32_t ssidLen;
    uint8_t  ssid[32];
};
static_assert(sizeof(WmiSsid) == 36u, "WmiSsid");

struct __attribute__((packed)) WmiTlvAbiVersion {
    uint32_t abiVer0, abiVer1;
    uint32_t abiVerNs0, abiVerNs1, abiVerNs2, abiVerNs3;
};
static_assert(sizeof(WmiTlvAbiVersion) == 24u, "WmiTlvAbiVersion");

struct __attribute__((packed)) WmiTlvSvcRdyEv {
    uint32_t         fwBuildVers;
    WmiTlvAbiVersion abi;
    uint32_t         phyCapability;
    uint32_t         maxFragEntry;
    uint32_t         numRfChains;
    uint32_t         htCapInfo;
    uint32_t         vhtCapInfo;
    uint32_t         vhtSuppMcs;
    uint32_t         hwMinTxPower;
    uint32_t         hwMaxTxPower;
    uint32_t         sysCapInfo;
    uint32_t         minPktSizeEnable;
    uint32_t         maxBcnIeSize;
    uint32_t         numMemReqs;
    uint32_t         maxNumScanChans;
    uint32_t         hwBdId;
    uint8_t          hwBdInfo[20];
};
static_assert(sizeof(WmiTlvSvcRdyEv) == 104u, "WmiTlvSvcRdyEv");

struct __attribute__((packed)) WmiHalRegCap {
    uint32_t eepromRd, eepromRdExt, regcap1, regcap2, wirelessModes;
    uint32_t low2gChan, high2gChan, low5gChan, high5gChan;
};
static_assert(sizeof(WmiHalRegCap) == 36u, "WmiHalRegCap");

struct __attribute__((packed)) WmiHostMemReq {
    uint32_t reqId, unitSize, numUnitInfo, numUnits;
};
static_assert(sizeof(WmiHostMemReq) == 16u, "WmiHostMemReq");

struct __attribute__((packed)) WmiTlvInitCmd {
    WmiTlvAbiVersion abi;
    uint32_t         numHostMemChunks;
};
static_assert(sizeof(WmiTlvInitCmd) == 28u, "WmiTlvInitCmd");

struct __attribute__((packed)) WmiTlvResourceConfig {
    uint32_t numVdevs, numPeers, numOffloadPeers, numOffloadReorderBufs;
    uint32_t numPeerKeys, numTids, astSkidLimit, txChainMask, rxChainMask;
    uint32_t rxTimeoutPri[4], rxDecapMode, scanMaxPendingReqs;
    uint32_t bmissOffloadMaxVdev, roamOffloadMaxVdev, roamOffloadMaxApProfiles;
    uint32_t numMcastGroups, numMcastTableElems, mcast2ucastMode;
    uint32_t txDbgLogSize, numWdsEntries, dmaBurstSize, macAggrDelim;
    uint32_t rxSkipDefragTimeoutDupDetectionCheck, vowConfig, gtkOffloadMaxVdev;
    uint32_t numMsduDesc, maxFragEntries, numTdlsVdevs, numTdlsConnTableEntries;
    uint32_t beaconTxOffloadMaxVdev, numMulticastFilterEntries, numWowFilters;
    uint32_t numKeepAlivePattern, keepAlivePatternSize;
    uint32_t maxTdlsConcurrentSleepSta, maxTdlsConcurrentBufferSta;
    uint32_t wmiSendSeparate, numOcbVdevs, numOcbChannels, numOcbSchedules;
    uint32_t hostCapab;
};
static_assert(sizeof(WmiTlvResourceConfig) == 176u, "WmiTlvResourceConfig");

struct __attribute__((packed)) WmiHostMemChunkTlv {
    uint32_t reqId, ptrLo, size, ptrHi;
};
static_assert(sizeof(WmiHostMemChunkTlv) == 16u, "WmiHostMemChunkTlv");

struct __attribute__((packed)) WmiTlvRdyEv {
    WmiTlvAbiVersion abi;
    WmiMacAddr       macAddr;
    uint32_t         status;
};
static_assert(sizeof(WmiTlvRdyEv) == 36u, "WmiTlvRdyEv");

struct __attribute__((packed)) WmiChannel {
    uint32_t mhz, bandCenterFreq1, bandCenterFreq2, flags, reginfo0, reginfo1;
};
static_assert(sizeof(WmiChannel) == 24u, "WmiChannel");

struct __attribute__((packed)) WmiVdevCreateCmd {
    uint32_t   vdevId, vdevType, vdevSubtype;
    WmiMacAddr vdevMacAddr;
};
static_assert(sizeof(WmiVdevCreateCmd) == 20u, "WmiVdevCreateCmd");

struct __attribute__((packed)) WmiTlvVdevStartCmd {
    uint32_t vdevId;
    uint32_t requestorId;
    uint32_t bcnIntval;
    uint32_t dtimPeriod;
    uint32_t flags;
    WmiSsid  ssid;
    uint32_t bcnTxRate;
    uint32_t bcnTxPower;
    uint32_t numNoaDescr;
    uint32_t disableHwAck;
};
static_assert(sizeof(WmiTlvVdevStartCmd) == 72u, "WmiTlvVdevStartCmd");

struct __attribute__((packed)) WmiVdevStartRespEv {
    uint32_t vdevId, reqId, respType, status;
};
static_assert(sizeof(WmiVdevStartRespEv) == 16u, "WmiVdevStartRespEv");

struct __attribute__((packed)) WmiVdevUpCmd {
    uint32_t   vdevId;
    uint32_t   vdevAssocId;
    WmiMacAddr vdevBssid;
};
static_assert(sizeof(WmiVdevUpCmd) == 16u, "WmiVdevUpCmd");

struct __attribute__((packed)) WmiVdevSimpleCmd {
    uint32_t vdevId;
};
static_assert(sizeof(WmiVdevSimpleCmd) == 4u, "WmiVdevSimpleCmd");

struct __attribute__((packed)) WmiKeySeqCounter {
    uint32_t lo, hi;
};

struct __attribute__((packed)) WmiVdevInstallKeyCmd {
    uint32_t         vdevId;
    WmiMacAddr       peerMacaddr;
    uint32_t         keyIdx;
    uint32_t         keyFlags;
    uint32_t         keyCipher;
    WmiKeySeqCounter keyRscCounter;
    WmiKeySeqCounter keyGlobalRscCounter;
    WmiKeySeqCounter keyTscCounter;
    uint8_t          wpiKeyRscCounter[16];
    uint8_t          wpiKeyTscCounter[16];
    uint32_t         keyLen;
    uint32_t         keyTxmicLen;
    uint32_t         keyRxmicLen;
};
static_assert(sizeof(WmiVdevInstallKeyCmd) == 92u, "WmiVdevInstallKeyCmd");

struct __attribute__((packed)) WmiTlvPeerCreateCmd {
    uint32_t   vdevId;
    WmiMacAddr peerAddr;
    uint32_t   peerType;
};
static_assert(sizeof(WmiTlvPeerCreateCmd) == 16u, "WmiTlvPeerCreateCmd");

struct __attribute__((packed)) WmiPeerDeleteCmd {
    uint32_t   vdevId;
    WmiMacAddr peerMacaddr;
};
static_assert(sizeof(WmiPeerDeleteCmd) == 12u, "WmiPeerDeleteCmd");

struct __attribute__((packed)) WmiPeerFlushTidsCmd {
    uint32_t   vdevId;
    WmiMacAddr peerMacaddr;
    uint32_t   peerTidBitmap;
};
static_assert(sizeof(WmiPeerFlushTidsCmd) == 16u, "WmiPeerFlushTidsCmd");

struct __attribute__((packed)) WmiPeerSetParamCmd {
    uint32_t   vdevId;
    WmiMacAddr peerMacaddr;
    uint32_t   paramId;
    uint32_t   paramValue;
};
static_assert(sizeof(WmiPeerSetParamCmd) == 20u, "WmiPeerSetParamCmd");

struct __attribute__((packed)) WmiTlvPeerAssocCmd {
    WmiMacAddr macAddr;
    uint32_t   vdevId;
    uint32_t   newAssoc;
    uint32_t   assocId;
    uint32_t   flags;
    uint32_t   caps;
    uint32_t   listenIntval;
    uint32_t   htCaps;
    uint32_t   maxMpdu;
    uint32_t   mpduDensity;
    uint32_t   rateCaps;
    uint32_t   nss;
    uint32_t   vhtCaps;
    uint32_t   phyMode;
    uint32_t   htInfo[2];
    uint32_t   numLegacyRates;
    uint32_t   numHtRates;
};
static_assert(sizeof(WmiTlvPeerAssocCmd) == 76u, "WmiTlvPeerAssocCmd");

struct __attribute__((packed)) WmiVhtRateSet {
    uint32_t rxMaxRate, rxMcsSet, txMaxRate, txMcsSet;
};
static_assert(sizeof(WmiVhtRateSet) == 16u, "WmiVhtRateSet");

struct __attribute__((packed)) WmiTlvMgmtTxCmd {
    uint32_t vdevId;
    uint32_t descId;
    uint32_t chanfreq;
    uint64_t paddr;
    uint32_t frameLen;
    uint32_t bufLen;
};
static_assert(sizeof(WmiTlvMgmtTxCmd) == 28u, "WmiTlvMgmtTxCmd");

struct __attribute__((packed)) WmiStopScanCmd {
    uint32_t scanReqId, scanId, reqType, vdevId;
};
static_assert(sizeof(WmiStopScanCmd) == 16u, "WmiStopScanCmd");

struct __attribute__((packed)) WmiTlvPdevSetRdCmd {
    uint32_t pdevId, regd, regd2g, regd5g, ctl2g, ctl5g;
};
static_assert(sizeof(WmiTlvPdevSetRdCmd) == 24u, "WmiTlvPdevSetRdCmd");

struct __attribute__((packed)) WmiTlvPdevSetParamCmd {
    uint32_t pdevId, paramId, paramValue;
};
static_assert(sizeof(WmiTlvPdevSetParamCmd) == 12u, "WmiTlvPdevSetParamCmd");

struct __attribute__((packed)) WmiVdevSetParamCmd {
    uint32_t vdevId, paramId, paramValue;
};
static_assert(sizeof(WmiVdevSetParamCmd) == 12u, "WmiVdevSetParamCmd");

struct __attribute__((packed)) WmiStaPowersaveModeCmd {
    uint32_t vdevId, staPsMode;
};
static_assert(sizeof(WmiStaPowersaveModeCmd) == 8u, "WmiStaPowersaveModeCmd");

struct __attribute__((packed)) WmiStaPowersaveParamCmd {
    uint32_t vdevId, paramId, paramValue;
};
static_assert(sizeof(WmiStaPowersaveParamCmd) == 12u, "WmiStaPowersaveParamCmd");

struct __attribute__((packed)) HttFragDescBankId {
    uint16_t bankMinId, bankMaxId;
};

struct __attribute__((packed)) HttQStateConf {
    uint32_t paddr;
    uint16_t numPeers, numTids;
    uint8_t  recordSize, recordMultiplier, pad[2];
};

struct __attribute__((packed)) HttFragDescBankCfg64Cmd {
    uint8_t           msgType, info, numBanks, descSize;
    uint64_t          bankBaseAddrs[4];
    HttFragDescBankId bankId[4];
    HttQStateConf     qState;
};
static_assert(sizeof(HttFragDescBankCfg64Cmd) == 64u, "HttFragDescBankCfg64Cmd");

struct __attribute__((packed)) HttRxDescOffsets {
    uint16_t mac80211HdrOff, msduPayloadOff, ppduStartOff, ppduEndOff;
    uint16_t mpduStartOff, mpduEndOff, msduStartOff, msduEndOff;
    uint16_t rxAttentionOff, fragInfoOff;
};
static_assert(sizeof(HttRxDescOffsets) == 20u, "HttRxDescOffsets");

struct __attribute__((packed)) HttRxRingCfg64Cmd {
    uint8_t          msgType, numRings;
    uint16_t         rsvd0;
    uint64_t         fwIdxShadowRegPaddr, rxRingBasePaddr;
    uint16_t         rxRingLen, rxRingBufSize, flags, fwIdxInitVal;
    HttRxDescOffsets offsets;
};
static_assert(sizeof(HttRxRingCfg64Cmd) == 48u, "HttRxRingCfg64Cmd");

struct __attribute__((packed)) HttDataTxDesc64 {
    uint8_t  flags0;
    uint16_t flags1;
    uint16_t len;
    uint16_t id;
    uint64_t fragsPaddr;
    uint16_t peerid;
    uint16_t freq;
};
static_assert(sizeof(HttDataTxDesc64) == 19u, "HttDataTxDesc64");

struct __attribute__((packed)) HttFragEntry64 {
    uint32_t paddrLo;
    uint16_t paddrHi;
    uint16_t len16;
};
static_assert(sizeof(HttFragEntry64) == 8u, "HttFragEntry64");

struct __attribute__((packed)) HttMsduExtDesc64 {
    uint32_t       tsoFlag[5];
    uint16_t       ipIdentification;
    uint8_t        flags;
    uint8_t        reserved;
    HttFragEntry64 frags[6];
};
static_assert(sizeof(HttMsduExtDesc64) == 72u, "HttMsduExtDesc64");

struct __attribute__((packed)) WmiStartScanCommon {
    uint32_t scanId, scanReqId, vdevId, scanPriority, notifyScanEvents;
    uint32_t dwellTimeActive, dwellTimePassive, minRestTime, maxRestTime;
    uint32_t repeatProbeTime, probeSpacingTime, idleTime, maxScanTime;
    uint32_t probeDelay, scanCtrlFlags;
};
static_assert(sizeof(WmiStartScanCommon) == 60u, "WmiStartScanCommon");

struct __attribute__((packed)) WmiTlvStartScanCmd {
    WmiStartScanCommon common;
    uint32_t           burstDurationMs, numChannels, numBssids, numSsids, ieLen, numProbes;
    WmiMacAddr         macAddr, macMask;
};
static_assert(sizeof(WmiTlvStartScanCmd) == 100u, "WmiTlvStartScanCmd");

struct __attribute__((packed)) WmiScanEvent {
    uint32_t eventType, reason, channelFreq, scanReqId, scanId, vdevId;
};
static_assert(sizeof(WmiScanEvent) == 24u, "WmiScanEvent");

struct __attribute__((packed)) WmiTlvMgmtRxEv {
    uint32_t channel, snr, rate, phyMode, bufLen, status, rssi[4];
};
static_assert(sizeof(WmiTlvMgmtRxEv) == 40u, "WmiTlvMgmtRxEv");

// ---- Driver Runtime Structures (heap-allocated) ----
struct MmioWin {
    IOMemoryMap      *map;
    volatile uint8_t *va;
};

struct DmaBuf {
    IOBufferMemoryDescriptor *desc;
    IOMemoryMap              *map;
    uint8_t                  *va;
    uint64_t                  pa;
    uint32_t                  size;
    bool                      uncached;
};

struct CePipe {
    uint32_t id;
    bool     isTx;
    bool     disIntr;
    uint32_t nentries;
    uint32_t mask;
    uint32_t bufSize;
    uint32_t shadowWrOff;
    uint32_t swIdx;
    uint32_t wrIdx;
    DmaBuf   ring;
    DmaBuf   slots;
};

struct HostMemChunk {
    uint32_t reqId;
    DmaBuf   buf;
};

struct ScanApEntry {
    uint8_t  bssid[6];
    uint16_t freqMhz;
    uint16_t beaconInt;
    uint16_t caps;
    int32_t  rssiDbm;
    uint64_t lastSeenMs;
    uint8_t  ssidLen;
    uint8_t  ssid[32];
    uint16_t ieLen;
    uint8_t  ie[NW_BSS_MAX_IE_LEN];
    bool     hasRsn;
    bool     hasHt;
    bool     hasVht;
    bool     hasVhtOp;
    uint8_t  htSecChanOffset;  // HT Op (id=61) byte 1 bits[1:0]: 0=none, 1=above, 3=below
    uint32_t vhtCaps;          // VHT Cap (id=191) first 4 bytes (LE32)
    uint8_t  vhtChanWidth;     // VHT Op (id=192) byte 0: 0=20/40, 1=80/160/80+80
    uint8_t  vhtCenterSeg0;    // VHT Op (id=192) byte 1: center channel index
    uint8_t  rsnGroupCipher;   // 4=CCMP, 2=TKIP
    uint8_t  numRates;
    uint8_t  rates[16];
};

struct PendingScanReq {
    bool     pending;
    uint8_t  ssid[32];
    uint8_t  ssidLen;
    uint32_t freqs[NW_WIFI_SCAN_FREQUENCIES_MAX];
    uint32_t freqCount;
};

struct PendingConnectReq {
    bool     pending;
    uint8_t  ssid[32];
    uint8_t  ssidLen;
    bool     hasBssid;
    uint8_t  bssid[6];
    char     pass[65];
    uint8_t  passLen;
};

struct TxQueueSlot {
    uint16_t len;
    uint8_t  data[kTxMaxFrameBytes];
};

struct WifiWmiState {
    IOLock *apiLock;
    struct nw_wifi_events events;
    bool eventsRegistered;

    MmioWin wcn;
    DmaBuf  rri;
    CePipe  ce[kCeActiveCount];

    uint32_t pendingCeMask;
    uint32_t ceIrqCounts[kCeActiveCount];

    // HTC state
    bool     htcReady;
    uint16_t htcFwCreditCount, htcCreditSize;
    uint8_t  htcMaxEndpoints;
    uint32_t htcTotalCredits;
    bool     connRespReady;
    uint16_t connRespSvc, connRespMaxMsg;
    uint8_t  connRespStatus, connRespEid;
    uint8_t  httEid, wmiEid;
    uint8_t  ep0Seq, wmiSeq, httSeq;
    int32_t  wmiCredits;
    uint32_t lastWmiCmdId;
    uint8_t  lastWmiSeq;

    // HTT state
    bool     httReady;
    bool     httVerReceived;
    uint8_t  httVerMajor, httVerMinor;
    DmaBuf   httFragDesc;
    DmaBuf   httRxPaddrsRing;
    DmaBuf   httRxAllocIdx;
    DmaBuf   httRxBufSlabs[kHttRxSlabCount];
    uint32_t httRxAllocSwIdx;
    DmaBuf   httTxBufs;          // 256 x 2048B TX data slots (512 KiB)
    DmaBuf   mgmtTxBuf;          // 16 x 2048B mgmt TX ring
    uint32_t mgmtTxPendingMask;
    uint32_t keysRxLogCount;
    uint64_t httTxInFlightMask[4];
    uint64_t httTxSubmitMs[kHttTxSlotCount];
    uint32_t ce1RxCount;
    uint32_t httRxDataFrames;
    uint32_t httTxSentFrames;
    uint32_t httTxCompletedFrames;
    uint32_t httTxDrops;

    // WMI-TLV state
    bool     svcAvailReceived, svcReadyReceived, wmiReadyReceived;
    bool     hasRxFullReorder, hasMgmtTxWmi, hasPeerAssocConf, hasSyncDeleteCmds, hasTxAckRssi, hasExtendAddr;
    uint32_t numRfChains, eepromRd;
    uint32_t hostMemChunkCount;
    HostMemChunk hostMemChunks[kMaxHostMemChunks];
    uint8_t  macAddr[6];
    uint32_t wmiReadyStatus;

    // Scan state
    bool     scanInProgress;
    bool     scanStarted, scanCompleted, scanFailed;
    uint32_t scanIdCounter;
    uint64_t scanStartedMs;
    uint32_t mgmtRxCount, beaconProbeCount;
    uint32_t apCount;
    ScanApEntry aps[kMaxScanAps];

    // Station / Association / WPA2 state
    uint32_t staState;  // enum nw_sta_state
    bool     powerOn;
    bool     vdevStarted;
    bool     peerCreated;
    bool     vdevUp;
    bool     assocIsQos;
    bool     assocIsSecured;
    uint8_t  assocBssid[6];
    uint8_t  assocSsid[32];
    uint8_t  assocSsidLen;
    uint16_t assocFreqMhz;
    uint16_t assocAid;
    int32_t  assocRssiDbm;
    uint8_t  assocPhyMode;
    uint8_t  assocBwCode;
    uint32_t assocTxRate100k;
    uint32_t assocMcs;
    uint16_t mgmtSeqNum;
    uint32_t mgmtDescId;

    // Handshake sync flags (driven on worker thread)
    bool     vdevStartRespReady;
    uint32_t vdevStartRespStatus;
    bool     vdevStoppedReady;
    bool     peerMapped;
    uint16_t peerMapId;
    bool     peerUnmapped;
    bool     peerDeleteRespReady;
    bool     peerAssocConfReady;
    bool     authRespReceived;
    uint16_t authRespStatus;
    bool     assocRespReceived;
    uint16_t assocRespStatus;
    uint16_t assocRespAid;
    bool     secIndReceived;

    // Queued GTK rekey (executed on worker loop, never recursively from drainRxPipe)
    bool     pendingGtkRekey;
    uint8_t  rekeyGtkIdx;
    uint8_t  rekeyGtkLen;
    uint8_t  rekeyGtk[32];
    uint8_t  rekeyReplay[8];
    uint8_t  rekeyBssid[6];

    // WPA2 4-way handshake & GTK rekey state
    uint8_t  rsnIe[22];
    uint8_t  pmk[32];
    uint8_t  ptk[48];  // KCK[16] | KEK[16] | TK[16]
    uint8_t  snonce[32];
    uint8_t  anonce[32];
    bool     eapolM1Got;
    bool     eapolM3Got;
    bool     eapolBadMic;
    uint8_t  eapolM1Replay[8];
    uint8_t  eapolM3Replay[8];
    uint8_t  gtk[32];
    uint8_t  gtkIdx;
    uint8_t  gtkLen;
    bool     ptkInstalled;

    // Pending control requests from WifiNet.cpp (protected by apiLock)
    PendingScanReq    reqScan;
    PendingConnectReq reqConnect;
    bool              reqDisconnect;
    bool              teardownPending;
    int               reqPower;  // -1 none, 0 off, 1 on

    // TX queue from WifiNet.cpp (protected by apiLock)
    uint32_t    txHead, txTail;
    TxQueueSlot txQueue[kTxQueueDepth];

    // Scratch buffers (keeps kernel stack tiny)
    uint8_t  cmdScratch[2048];
    uint8_t  payloadScratch[2048];
    uint8_t  rxNormScratch[2048];
};

static WifiWmiState *gWmi = nullptr;
static volatile uint32_t gWmiStarted = 0u;

// ---- Helpers ----
static inline uint64_t nowMs() {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_continuous_time(), &ns);
    return ns / 1000000ULL;
}

static inline uint32_t ceBase(uint32_t id) { return kCeBaseAddr + id * kCeStride; }

static inline uint16_t rdLe16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
static inline uint32_t rdLe32(const uint8_t *p) {
    return static_cast<uint32_t>(rdLe16(p)) | (static_cast<uint32_t>(rdLe16(p + 2)) << 16);
}
static inline uint64_t rdLe64(const uint8_t *p) {
    return static_cast<uint64_t>(rdLe32(p)) | (static_cast<uint64_t>(rdLe32(p + 4)) << 32);
}
static inline void wrLe16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
}
static inline void wrLe32(uint8_t *p, uint32_t v) {
    wrLe16(p, static_cast<uint16_t>(v & 0xffffu));
    wrLe16(p + 2, static_cast<uint16_t>((v >> 16) & 0xffffu));
}

static void zeroMem(void *dst, size_t len) {
    volatile uint8_t *p = static_cast<volatile uint8_t *>(dst);
    for (size_t i = 0; i < len; ++i) p[i] = 0u;
}

static void cleanToPoc(const void *start, size_t length) {
    if (!start || length == 0u) return;
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    const uintptr_t line = static_cast<uintptr_t>(4u) << ((ctr >> 16) & 15u);
    const uintptr_t begin = reinterpret_cast<uintptr_t>(start) & ~(line - 1u);
    const uintptr_t end = reinterpret_cast<uintptr_t>(start) + length;
    for (uintptr_t a = begin; a < end; a += line) {
        __asm__ volatile("dc civac, %0" :: "r"(a) : "memory");
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

static bool mapMmio(MmioWin &w, uint64_t phys, uint64_t size) {
    const uint64_t granule = PAGE_SIZE;
    const uint64_t off = phys & (granule - 1u);
    const uint64_t span = (size + off + granule - 1u) & ~(granule - 1u);
    IODeviceMemory *mem = IODeviceMemory::withRange(phys - off, span);
    w.map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    w.va = w.map ? reinterpret_cast<volatile uint8_t *>(w.map->getVirtualAddress() + off) : nullptr;
    return w.va != nullptr;
}

static inline uint32_t mmioRd32(const MmioWin &w, uint64_t off) {
    return *reinterpret_cast<const volatile uint32_t *>(w.va + off);
}
static inline void mmioWr32(const MmioWin &w, uint64_t off, uint32_t val) {
    *reinterpret_cast<volatile uint32_t *>(w.va + off) = val;
    __asm__ volatile("dsb sy" ::: "memory");
}

static inline void dmaWmb() {
    __asm__ volatile("dmb ishst" ::: "memory");
}
static inline void dmaRmb() {
    __asm__ volatile("dmb ishld" ::: "memory");
}
static inline void dmaMb() {
    __asm__ volatile("dsb sy" ::: "memory");
}

static bool allocDma(DmaBuf *out, uint32_t size, const char *label, bool uncached = false) {
    out->desc = nullptr; out->map = nullptr; out->va = nullptr;
    out->pa = 0; out->size = 0; out->uncached = false;
    const uint32_t allocSize = (size + 4095u) & ~4095u;
    IOOptionBits opts = static_cast<IOOptionBits>(kIODirectionInOut) |
                        static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous);
    if (uncached) opts |= static_cast<IOOptionBits>(kIOMapInhibitCache);
    IOBufferMemoryDescriptor *desc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, opts, allocSize, kDmaMask35Bit);
    if (!desc) {
        IOLog("NabuWifiWmi: allocDma(%s, %uB, uc=%u) failed (OOM)\n",
              label, allocSize, uncached ? 1u : 0u);
        return false;
    }
    if (desc->prepare(kIODirectionInOut) != kIOReturnSuccess) {
        desc->release();
        return false;
    }
    IOByteCount segLen = 0;
    const uint64_t pa = desc->getPhysicalSegment(0, &segLen, kIOMemoryMapperNone);
    IOMemoryMap *map = nullptr;
    uint8_t *va = nullptr;
    if (uncached) {
        map = desc->map(kIOMapAnywhere | kIOMapInhibitCache);
        va = map ? reinterpret_cast<uint8_t *>(map->getVirtualAddress()) : nullptr;
    } else {
        va = static_cast<uint8_t *>(desc->getBytesNoCopy());
    }
    if (!va || !pa || segLen < allocSize || (pa + allocSize) > kDmaLimit35Bit || (pa & 0xfffULL) != 0ULL) {
        if (map) map->release();
        desc->complete(kIODirectionInOut);
        desc->release();
        IOLog("NabuWifiWmi: allocDma(%s, %uB, uc=%u) bad map/pa\n",
              label, allocSize, uncached ? 1u : 0u);
        return false;
    }
    zeroMem(va, allocSize);
    if (uncached) dmaMb();
    else cleanToPoc(va, allocSize);
    out->desc = desc; out->map = map; out->va = va; out->pa = pa;
    out->size = allocSize; out->uncached = uncached;
    return true;
}

static inline bool allocDmaCoherent(DmaBuf *out, uint32_t size, const char *label) {
    return allocDma(out, size, label, true);
}

static uint16_t channelToFreq(uint32_t ch) {
    if (ch >= 2400u) return static_cast<uint16_t>(ch);
    if (ch == 14u) return 2484u;
    if (ch >= 1u && ch <= 13u) return static_cast<uint16_t>(2407u + ch * 5u);
    if (ch >= 32u && ch <= 196u) return static_cast<uint16_t>(5000u + ch * 5u);
    return 0u;
}

[[maybe_unused]] static uint32_t freqToChannel(uint32_t freqMhz) {
    if (freqMhz == 2484u) return 14u;
    if (freqMhz >= 2412u && freqMhz <= 2472u) return (freqMhz - 2407u) / 5u;
    if (freqMhz >= 5000u && freqMhz <= 5900u) return (freqMhz - 5000u) / 5u;
    return 0u;
}

static bool testSvcBit(const uint8_t *mapBytes, uint32_t mapLenBytes, uint32_t bit) {
    const uint32_t byteOff = (bit / 32u) * 4u;
    if (byteOff + 4u > mapLenBytes) return false;
    return ((rdLe32(mapBytes + byteOff) >> (bit % 32u)) & 1u) != 0u;
}

static uint8_t *putTlvHdr(uint8_t *p, uint16_t tag, uint16_t len) {
    wrLe16(p + 0u, len);
    wrLe16(p + 2u, tag);
    return p + 4u;
}

static void fillStatusLocked(const WifiWmiState *s, nw_wifi_status *out) {
    memset(out, 0, sizeof(*out));
    out->state = s->staState;
    if (s->staState >= NW_STA_AUTH) {
        memcpy(out->bssid, s->assocBssid, 6u);
        memcpy(out->ssid, s->assocSsid, s->assocSsidLen);
        out->ssid_len = s->assocSsidLen;
        out->freq_mhz = s->assocFreqMhz;
        out->signal_dbm = s->assocRssiDbm;
        out->tx_rate_100kbps = s->assocTxRate100k;
        out->mcs = s->assocMcs;
        out->phy_mode = s->assocPhyMode;
        out->bw_code = s->assocBwCode;
    }
}

static void setStaState(WifiWmiState *s, uint32_t st) {
    IOLockLock(s->apiLock);
    s->staState = st;
    IOLockUnlock(s->apiLock);
}

// ---- Forward Declarations ----
static void handleHtcRxPacket(WifiWmiState *s, uint32_t ceId, const uint8_t *buf, uint32_t len);
static void serviceAllCes(WifiWmiState *s, bool pollAll);
static bool httSendEthFrame(WifiWmiState *s, const uint8_t *eth, uint32_t len, bool noEncrypt);
static bool sendWmiVdevInstallKey(WifiWmiState *s, const uint8_t bssid[6], uint32_t keyIdx,
                                  uint32_t keyFlags, uint32_t cipher, const uint8_t *key, uint32_t keyLen);

// ---- Level-High GIC SPI Handler (INTID 446..449) ----
static void ceIrqHandler(void *arg) {
    WifiWmiState *s = gWmi;
    const uint32_t ceId = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(arg));
    if (!s || !s->wcn.va || ceId >= kCeActiveCount) return;
    mmioWr32(s->wcn, ceBase(ceId) + kCeHostIeOff, 0u);
    __atomic_fetch_add(&s->ceIrqCounts[ceId], 1u, __ATOMIC_RELAXED);
    __atomic_fetch_or(&s->pendingCeMask, 1u << ceId, __ATOMIC_RELEASE);
    thread_wakeup(reinterpret_cast<event_t>(&s->pendingCeMask));
}

// ---- Copy Engine Bring-Up & Data Path ----
static void cePostRxBufs(WifiWmiState *s, CePipe &p) {
    if (p.isTx || !p.ring.va || !p.slots.va) return;
    volatile CeDesc64 *ring = reinterpret_cast<volatile CeDesc64 *>(p.ring.va);
    bool posted = false;
    while (true) {
        const uint32_t used = (p.wrIdx - p.swIdx) & p.mask;
        if (used + kCeRxGapSlots >= p.nentries) break;
        const uint32_t idx = p.wrIdx;
        uint8_t *slotVa = p.slots.va + idx * p.bufSize;
        const uint64_t slotPa = p.slots.pa + idx * p.bufSize;
        cleanToPoc(slotVa, p.bufSize);
        volatile CeDesc64 *d = &ring[idx];
        d->addr = slotPa & kCeDescAddrMask35;
        d->nbytes = 0u;
        d->flags = 0u;
        d->toeplitzHashResult = 0u;
        p.wrIdx = (idx + 1u) & p.mask;
        posted = true;
    }
    if (posted) {
        dmaWmb();
        dmaMb();
        mmioWr32(s->wcn, ceBase(p.id) + kCeDstWrIdxOff, p.wrIdx);
    }
}

static bool initCopyEngines(WifiWmiState *s) {
    if (!mapMmio(s->wcn, kWcn3990MmioBase, kWcn3990MmioSize)) {
        IOLog("NabuWifiWmi: failed to map WCN3990 MMIO\n");
        return false;
    }
    if (!allocDmaCoherent(&s->rri, 4096u, "CE-RRI")) return false;
    mmioWr32(s->wcn, kCeRriLowOff, static_cast<uint32_t>(s->rri.pa & 0xffffffffULL));
    mmioWr32(s->wcn, kCeRriHighOff, static_cast<uint32_t>((s->rri.pa >> 32) & 0x1fu));

    for (uint32_t i = 0; i < kCeCountTotal; ++i) {
        const uint32_t base = ceBase(i);
        mmioWr32(s->wcn, base + kCeHostIeOff, 0u);
        mmioWr32(s->wcn, base + kCeMiscIeOff, mmioRd32(s->wcn, base + kCeMiscIeOff) & ~kCeMiscErrMask);
        mmioWr32(s->wcn, base + kCeHostIsOff, kCeHostIsClearMask);
        mmioWr32(s->wcn, base + kCeCtrl1Off, mmioRd32(s->wcn, base + kCeCtrl1Off) | kCeCtrl1RriUpd);
    }

    struct PipeSpec { uint32_t id; bool isTx, disIntr; uint32_t nentries, bufSize, shadowWrOff; };
    static const PipeSpec kSpecs[kCeActiveCount] = {
        {0u, true,  false, 16u, 2048u, kCeShadowSrWr0},
        {1u, false, false, 64u, 2048u, 0u},
        {2u, false, false, 64u, 2048u, 0u},
        {3u, true,  false, 32u, 2048u, kCeShadowSrWr3},
        {4u, true,  true,  256u, 256u, kCeShadowSrWr4},
    };
    for (uint32_t i = 0; i < kCeActiveCount; ++i) {
        const PipeSpec &sp = kSpecs[i];
        CePipe &p = s->ce[i];
        p.id = sp.id; p.isTx = sp.isTx; p.disIntr = sp.disIntr;
        p.nentries = sp.nentries; p.mask = sp.nentries - 1u;
        p.bufSize = sp.bufSize; p.shadowWrOff = sp.shadowWrOff;

        char rLbl[24], sLbl[24];
        snprintf(rLbl, sizeof(rLbl), "CE%u-ring", sp.id);
        snprintf(sLbl, sizeof(sLbl), "CE%u-slots", sp.id);
        if (!allocDmaCoherent(&p.ring, sp.nentries * static_cast<uint32_t>(sizeof(CeDesc64)), rLbl)) return false;
        if (!allocDma(&p.slots, sp.nentries * sp.bufSize, sLbl)) return false;

        const uint32_t base = ceBase(sp.id);
        const uint32_t baLo = static_cast<uint32_t>(p.ring.pa & 0xffffffffULL);
        const uint32_t baHi = static_cast<uint32_t>((p.ring.pa >> 32) & 0x1fu);
        if (p.isTx) {
            p.swIdx = mmioRd32(s->wcn, base + kCeCurSrriOff) & p.mask;
            p.wrIdx = mmioRd32(s->wcn, base + kCeSrWrIdxOff) & p.mask;
            mmioWr32(s->wcn, base + kCeSrBaLoOff, baLo);
            mmioWr32(s->wcn, base + kCeSrBaHiOff, baHi);
            mmioWr32(s->wcn, base + kCeSrSizeOff, p.nentries);
            uint32_t ctrl1 = mmioRd32(s->wcn, base + kCeCtrl1Off);
            ctrl1 = (ctrl1 & ~(kCeCtrl1DmaxMask | kCeCtrl1SrcSwapMask)) | (p.bufSize & kCeCtrl1DmaxMask) | kCeCtrl1RriUpd;
            mmioWr32(s->wcn, base + kCeCtrl1Off, ctrl1);
            mmioWr32(s->wcn, base + kCeSrWmOff, p.nentries & 0xffffu);
        } else {
            p.swIdx = mmioRd32(s->wcn, base + kCeCurDrriOff) & p.mask;
            p.wrIdx = mmioRd32(s->wcn, base + kCeDstWrIdxOff) & p.mask;
            mmioWr32(s->wcn, base + kCeDrBaLoOff, baLo);
            uint32_t drHi = mmioRd32(s->wcn, base + kCeDrBaHiOff);
            mmioWr32(s->wcn, base + kCeDrBaHiOff, (drHi & ~0x1fu) | baHi);
            mmioWr32(s->wcn, base + kCeDrSizeOff, p.nentries);
            uint32_t ctrl1 = mmioRd32(s->wcn, base + kCeCtrl1Off);
            mmioWr32(s->wcn, base + kCeCtrl1Off, (ctrl1 & ~kCeCtrl1DstSwapMask) | kCeCtrl1RriUpd);
            mmioWr32(s->wcn, base + kCeDrWmOff, p.nentries & 0xffffu);
        }
        mmioWr32(s->wcn, base + kCeMiscIeOff, mmioRd32(s->wcn, base + kCeMiscIeOff) & ~kCeMiscErrMask);
        mmioWr32(s->wcn, base + kCeHostIsOff, kCeHostIsClearMask);
    }

    if (!&armcpu_spi_attach) return false;
    for (uint32_t id = 0; id < 4u; ++id) {
        if (armcpu_spi_attach(kCeIntidBase + id, false, ceIrqHandler,
                              reinterpret_cast<void *>(static_cast<uintptr_t>(id)),
                              nullptr, nullptr) != kIOReturnSuccess) {
            return false;
        }
    }
    for (uint32_t id = 0; id < 4u; ++id) mmioWr32(s->wcn, ceBase(id) + kCeHostIeOff, 1u);
    cePostRxBufs(s, s->ce[1]);
    cePostRxBufs(s, s->ce[2]);
    return true;
}

static void drainTxPipe(WifiWmiState *s, CePipe &p) {
    uint32_t hwIdx = 0;
    if (p.disIntr) {
        dmaRmb();
        hwIdx = reinterpret_cast<const volatile uint32_t *>(s->rri.va)[p.id] & p.mask;
    } else {
        hwIdx = mmioRd32(s->wcn, ceBase(p.id) + kCeCurSrriOff) & p.mask;
    }
    p.swIdx = hwIdx;
}

static void drainRxPipe(WifiWmiState *s, CePipe &p) {
    volatile CeDesc64 *ring = reinterpret_cast<volatile CeDesc64 *>(p.ring.va);
    uint32_t drained = 0;
    while (drained < p.nentries) {
        const uint32_t idx = p.swIdx;
        if (idx == p.wrIdx) break;
        volatile CeDesc64 *d = &ring[idx];
        dmaRmb();
        const uint16_t nbytes = d->nbytes;
        if (nbytes == 0u) break;
        d->nbytes = 0u;
        dmaWmb();
        uint8_t *slotVa = p.slots.va + idx * p.bufSize;
        const uint32_t rxLen = (nbytes <= p.bufSize) ? static_cast<uint32_t>(nbytes) : p.bufSize;
        cleanToPoc(slotVa, rxLen);
        p.swIdx = (idx + 1u) & p.mask;
        drained++;
        handleHtcRxPacket(s, p.id, slotVa, rxLen);
    }
    if (drained > 0u) cePostRxBufs(s, p);
}

static void serviceAllCes(WifiWmiState *s, bool pollAll) {
    const uint32_t irqMask = __atomic_exchange_n(&s->pendingCeMask, 0u, __ATOMIC_ACQ_REL);
    for (uint32_t id = 0; id < 4u; ++id) {
        const bool fromIrq = (irqMask & (1u << id)) != 0u;
        if (!fromIrq && !pollAll) continue;
        const uint32_t base = ceBase(id);
        const uint32_t hostIs = mmioRd32(s->wcn, base + kCeHostIsOff);
        if (fromIrq || (hostIs & kCeHostIsClearMask) != 0u) {
            mmioWr32(s->wcn, base + kCeHostIsOff, kCeHostIsClearMask);
        }
        if (s->ce[id].isTx) drainTxPipe(s, s->ce[id]);
        else drainRxPipe(s, s->ce[id]);
        if (fromIrq) mmioWr32(s->wcn, base + kCeHostIeOff, 1u);
    }
}

static void waitAndPump(WifiWmiState *s, uint32_t waitMs) {
    if (__atomic_load_n(&s->pendingCeMask, __ATOMIC_ACQUIRE) != 0u) {
        serviceAllCes(s, false);
        return;
    }
    assert_wait_timeout(reinterpret_cast<event_t>(&s->pendingCeMask),
                        THREAD_UNINT, waitMs, kMillisecondScale);
    if (__atomic_load_n(&s->pendingCeMask, __ATOMIC_ACQUIRE) != 0u) {
        clear_wait(current_thread(), THREAD_AWAKENED);
        serviceAllCes(s, false);
        return;
    }
    thread_block(THREAD_CONTINUE_NULL);
    serviceAllCes(s, true);
}

static bool ceSendPacket(WifiWmiState *s, uint32_t ceId, uint32_t transferId,
                         const uint8_t *data, uint32_t len) {
    if (ceId >= kCeActiveCount || !s->ce[ceId].isTx) return false;
    CePipe &p = s->ce[ceId];
    if (len == 0u || len > p.bufSize) return false;

    const uint64_t deadline = nowMs() + 1000ULL;
    while (true) {
        drainTxPipe(s, p);
        if (((p.wrIdx + 1u) & p.mask) != p.swIdx) break;
        if (nowMs() >= deadline) return false;
        waitAndPump(s, 5u);
    }
    const uint32_t idx = p.wrIdx;
    uint8_t *slotVa = p.slots.va + idx * p.bufSize;
    const uint64_t slotPa = p.slots.pa + idx * p.bufSize;
    memcpy(slotVa, data, len);
    cleanToPoc(slotVa, len);

    volatile CeDesc64 *d = &reinterpret_cast<volatile CeDesc64 *>(p.ring.va)[idx];
    d->addr = slotPa & kCeDescAddrMask35;
    d->nbytes = static_cast<uint16_t>(len);
    d->flags = static_cast<uint16_t>((transferId << 4) & 0xfff0u);
    d->toeplitzHashResult = 0u;
    dmaWmb();
    dmaMb();

    p.wrIdx = (idx + 1u) & p.mask;
    mmioWr32(s->wcn, p.shadowWrOff, p.wrIdx);
    return true;
}

// ---- HTC Layer ----
static bool htcSendEp0(WifiWmiState *s, const uint8_t *payload, uint32_t payloadLen) {
    if (sizeof(HtcHdr) + payloadLen > 256u) return false;
    uint8_t buf[256];
    HtcHdr hdr = {};
    hdr.eid = 0u;
    hdr.len = static_cast<uint16_t>(payloadLen);
    hdr.seqNo = s->ep0Seq++;
    memcpy(buf, &hdr, sizeof(hdr));
    memcpy(buf + sizeof(hdr), payload, payloadLen);
    return ceSendPacket(s, 0u, 0u, buf, static_cast<uint32_t>(sizeof(hdr) + payloadLen));
}

static bool htcSendWmi(WifiWmiState *s, uint32_t cmdId, const uint8_t *tlvPayload, uint32_t tlvLen) {
    const uint32_t wmiLen = 4u + tlvLen;
    const uint32_t totalLen = static_cast<uint32_t>(sizeof(HtcHdr)) + wmiLen;
    if (totalLen > s->ce[3].bufSize || totalLen > sizeof(s->cmdScratch)) return false;

    const uint32_t creditSz = (s->htcCreditSize > 0u) ? s->htcCreditSize : 1536u;
    const int32_t needCredits = static_cast<int32_t>((totalLen + creditSz - 1u) / creditSz);
    const uint64_t deadline = nowMs() + 5000ULL;
    while (s->wmiCredits < needCredits) {
        if (nowMs() >= deadline) {
            const uint32_t ce3Wr = s->ce[3].wrIdx;
            const uint32_t ce3Srri = mmioRd32(s->wcn, ceBase(3u) + kCeCurSrriOff) & s->ce[3].mask;
            const uint32_t ce2Sw = s->ce[2].swIdx;
            const uint32_t ce2Drri = mmioRd32(s->wcn, ceBase(2u) + kCeCurDrriOff) & s->ce[2].mask;
            IOLog("NabuWifiWmi: WMI cmd 0x%x credit timeout (have=%d need=%d last=0x%x ce3_wr=%u ce3_srri=%u ce2_sw=%u ce2_drri=%u)\n",
                  cmdId, s->wmiCredits, needCredits, s->lastWmiCmdId,
                  ce3Wr, ce3Srri, ce2Sw, ce2Drri);
            return false;
        }
        waitAndPump(s, 10u);
    }
    s->wmiCredits -= needCredits;

    const uint8_t seq = s->wmiSeq++;
    HtcHdr *hdr = reinterpret_cast<HtcHdr *>(s->cmdScratch);
    hdr->eid = s->wmiEid;
    hdr->flags = kHtcTxFlagNeedCredit;
    hdr->len = static_cast<uint16_t>(wmiLen);
    hdr->trailerLen = 0u;
    hdr->seqNo = seq;
    hdr->padLen = 0u;
    wrLe32(s->cmdScratch + sizeof(HtcHdr), cmdId & 0x00ffffffu);
    if (tlvLen > 0u && tlvPayload) memcpy(s->cmdScratch + sizeof(HtcHdr) + 4u, tlvPayload, tlvLen);
    if (!ceSendPacket(s, 3u, s->wmiEid, s->cmdScratch, totalLen)) {
        s->wmiCredits += needCredits;
        IOLog("NabuWifiWmi: WMI cmd 0x%x CE3 send failed (restored credits=%d)\n",
              cmdId, s->wmiCredits);
        return false;
    }
    s->lastWmiCmdId = cmdId;
    s->lastWmiSeq = seq;
    return true;
}

static bool htcSendHtt(WifiWmiState *s, const uint8_t *payload, uint32_t payloadLen) {
    const uint32_t totalLen = static_cast<uint32_t>(sizeof(HtcHdr)) + payloadLen;
    if (totalLen > s->ce[4].bufSize || totalLen > 256u) return false;
    uint8_t buf[256];
    HtcHdr hdr = {};
    hdr.eid = s->httEid;
    hdr.len = static_cast<uint16_t>(payloadLen);
    hdr.seqNo = s->httSeq++;
    memcpy(buf, &hdr, sizeof(hdr));
    memcpy(buf + sizeof(hdr), payload, payloadLen);
    return ceSendPacket(s, 4u, s->httEid, buf, totalLen);
}

static void htcProcessTrailer(WifiWmiState *s, const uint8_t *trailer, uint32_t len) {
    uint32_t off = 0;
    while (off + 4u <= len) {
        const uint8_t recId = trailer[off];
        const uint8_t recLen = trailer[off + 1u];
        off += 4u;
        if (recLen > len - off) break;
        if (recId == kHtcRecCredits) {
            for (uint32_t i = 0; i + 4u <= recLen; i += 4u) {
                if (trailer[off + i] == s->wmiEid && s->wmiEid != 0u) {
                    s->wmiCredits += static_cast<int32_t>(trailer[off + i + 1u]);
                }
            }
        }
        off += recLen;
    }
}

// ---- WMI-TLV Parsers ----
static bool allocHostMemReqs(WifiWmiState *s, const uint8_t *arrPtr, uint32_t arrLen) {
    uint32_t off = 0;
    while (off + sizeof(WmiTlvHdr) <= arrLen) {
        const uint16_t len = rdLe16(arrPtr + off);
        const uint16_t tag = rdLe16(arrPtr + off + 2u);
        off += sizeof(WmiTlvHdr);
        const uint32_t aligned = (static_cast<uint32_t>(len) + 3u) & ~3u;
        if (len > arrLen - off || aligned > arrLen - off) break;
        if (tag == kWmiTagHostMemReq && len >= sizeof(WmiHostMemReq)) {
            WmiHostMemReq req = {};
            memcpy(&req, arrPtr + off, sizeof(req));
            uint32_t numUnits = req.numUnits;
            if (req.numUnitInfo & (kNumUnitsIsActivePeers | kNumUnitsIsPeers)) numUnits = kTargetHlTlvNumPeers + 1u;
            else if (req.numUnitInfo & kNumUnitsIsVdevs) numUnits = kTargetTlvNumVdevs + 1u;
            const uint32_t alignedUnit = (req.unitSize + 3u) & ~3u;
            if (numUnits > 0u && alignedUnit > 0u) {
                const uint32_t maxUnits = (alignedUnit >= kMaxHostMemChunkBytes) ? 1u : (kMaxHostMemChunkBytes / alignedUnit);
                uint32_t rem = numUnits;
                while (rem > 0u) {
                    if (s->hostMemChunkCount >= kMaxHostMemChunks) return false;
                    const uint32_t cu = (rem > maxUnits) ? maxUnits : rem;
                    const uint32_t cb = cu * alignedUnit;
                    char lbl[32];
                    snprintf(lbl, sizeof(lbl), "WMI-mem-%u-%u", req.reqId, s->hostMemChunkCount);
                    HostMemChunk &slot = s->hostMemChunks[s->hostMemChunkCount];
                    slot.reqId = req.reqId;
                    if (!allocDma(&slot.buf, cb, lbl)) return false;
                    slot.buf.size = cb;
                    s->hostMemChunkCount++;
                    rem -= cu;
                }
            }
        }
        off += aligned;
    }
    return true;
}

static void handleWmiServiceAvailable(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    uint32_t off = 0;
    while (off + sizeof(WmiTlvHdr) <= len) {
        const uint16_t tlen = rdLe16(buf + off);
        const uint16_t tag = rdLe16(buf + off + 2u);
        off += sizeof(WmiTlvHdr);
        const uint32_t aligned = (static_cast<uint32_t>(tlen) + 3u) & ~3u;
        if (tlen > len - off || aligned > len - off) break;
        if (tag == kWmiTagSvcAvailEv && tlen >= 4u) {
            const uint32_t extLen = rdLe32(buf + off);
            const uint32_t useBytes = (extLen <= tlen - 4u) ? extLen : (tlen - 4u);
            s->hasTxAckRssi = testSvcBit(buf + off + 4u, useBytes, kWmiSvcBitTxDataAckRssi - 128u);
            s->hasExtendAddr = testSvcBit(buf + off + 4u, useBytes, kWmiSvcBitExtendAddr - 128u);
            s->svcAvailReceived = true;
        }
        off += aligned;
    }
}

static void handleWmiServiceReady(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    const uint8_t *evPtr = nullptr, *regPtr = nullptr, *svcMapPtr = nullptr, *memReqsPtr = nullptr;
    uint32_t evLen = 0, regLen = 0, svcMapLen = 0, memReqsLen = 0;
    uint32_t off = 0;
    while (off + sizeof(WmiTlvHdr) <= len) {
        const uint16_t tlen = rdLe16(buf + off);
        const uint16_t tag = rdLe16(buf + off + 2u);
        off += sizeof(WmiTlvHdr);
        const uint32_t aligned = (static_cast<uint32_t>(tlen) + 3u) & ~3u;
        if (tlen > len - off || aligned > len - off) break;
        if (tag == kWmiTagSvcReadyEv && !evPtr) { evPtr = buf + off; evLen = tlen; }
        else if (tag == kWmiTagHalRegCap && !regPtr) { regPtr = buf + off; regLen = tlen; }
        else if (tag == kWmiTagArrayUint32 && !svcMapPtr) { svcMapPtr = buf + off; svcMapLen = tlen; }
        else if (tag == kWmiTagArrayStruct && !memReqsPtr) { memReqsPtr = buf + off; memReqsLen = tlen; }
        off += aligned;
    }
    if (!evPtr || evLen < sizeof(WmiTlvSvcRdyEv)) return;
    WmiTlvSvcRdyEv ev = {};
    memcpy(&ev, evPtr, sizeof(ev));
    s->numRfChains = (ev.numRfChains >= 1u && ev.numRfChains <= 4u) ? ev.numRfChains : 2u;
    if (regPtr && regLen >= sizeof(WmiHalRegCap)) {
        WmiHalRegCap reg = {};
        memcpy(&reg, regPtr, sizeof(reg));
        s->eepromRd = reg.eepromRd;
    }
    if (svcMapPtr && svcMapLen > 0u) {
        s->hasRxFullReorder = testSvcBit(svcMapPtr, svcMapLen, kWmiSvcBitRxFullReorder);
        s->hasMgmtTxWmi = testSvcBit(svcMapPtr, svcMapLen, kWmiSvcBitMgmtTxWmi);
        s->hasPeerAssocConf = testSvcBit(svcMapPtr, svcMapLen, kWmiSvcBitPeerAssocConf);
        s->hasSyncDeleteCmds = testSvcBit(svcMapPtr, svcMapLen, kWmiSvcBitSyncDeleteCmds);
        IOLog("NabuWifiWmi: SVC_READY fw=0x%x chains=%u reorder=%u mgmtWmi=%u assocConf=%u syncDel=%u\n",
              ev.fwBuildVers, s->numRfChains, s->hasRxFullReorder ? 1u : 0u,
              s->hasMgmtTxWmi ? 1u : 0u, s->hasPeerAssocConf ? 1u : 0u,
              s->hasSyncDeleteCmds ? 1u : 0u);
    }
    if (memReqsPtr && memReqsLen > 0u && ev.numMemReqs > 0u) {
        if (!allocHostMemReqs(s, memReqsPtr, memReqsLen)) return;
    }
    s->svcReadyReceived = true;
}

static void handleWmiReady(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    uint32_t off = 0;
    while (off + sizeof(WmiTlvHdr) <= len) {
        const uint16_t tlen = rdLe16(buf + off);
        const uint16_t tag = rdLe16(buf + off + 2u);
        off += sizeof(WmiTlvHdr);
        const uint32_t aligned = (static_cast<uint32_t>(tlen) + 3u) & ~3u;
        if (tlen > len - off || aligned > len - off) break;
        if (tag == kWmiTagReadyEv && tlen >= sizeof(WmiTlvRdyEv)) {
            WmiTlvRdyEv ev = {};
            memcpy(&ev, buf + off, sizeof(ev));
            // Always match NabuEthernet's LAA MAC if FW reports zero/multicast (WCN3990 does).
            memcpy(s->macAddr, ev.macAddr.addr, 6u);
            const uint8_t macOr = s->macAddr[0] | s->macAddr[1] | s->macAddr[2] |
                                  s->macAddr[3] | s->macAddr[4] | s->macAddr[5];
            if (macOr == 0u || (s->macAddr[0] & 1u) != 0u) {
                memcpy(s->macAddr, kDefaultLaaMac, 6u);
            }
            s->wmiReadyStatus = ev.status;
            s->wmiReadyReceived = true;
            IOLog("NabuWifiWmi: WMI READY mac=%02x:%02x:%02x:%02x:%02x:%02x status=%u\n",
                  s->macAddr[0], s->macAddr[1], s->macAddr[2],
                  s->macAddr[3], s->macAddr[4], s->macAddr[5], ev.status);
            return;
        }
        off += aligned;
    }
}

static void handleWmiVdevStartResp(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    uint32_t off = 0;
    while (off + sizeof(WmiTlvHdr) <= len) {
        const uint16_t tlen = rdLe16(buf + off);
        const uint16_t tag = rdLe16(buf + off + 2u);
        off += sizeof(WmiTlvHdr);
        const uint32_t aligned = (static_cast<uint32_t>(tlen) + 3u) & ~3u;
        if (tlen > len - off || aligned > len - off) break;
        if (tag == kWmiTagVdevStartRespEv && tlen >= sizeof(WmiVdevStartRespEv)) {
            WmiVdevStartRespEv ev = {};
            memcpy(&ev, buf + off, sizeof(ev));
            s->vdevStartRespStatus = ev.status;
            s->vdevStartRespReady = true;
            IOLog("NabuWifiWmi: RX VDEV_START_RESP vdev=%u status=%u\n", ev.vdevId, ev.status);
            return;
        }
        off += aligned;
    }
}

static void handleWmiScanEvent(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    uint32_t off = 0;
    while (off + sizeof(WmiTlvHdr) <= len) {
        const uint16_t tlen = rdLe16(buf + off);
        const uint16_t tag = rdLe16(buf + off + 2u);
        off += sizeof(WmiTlvHdr);
        const uint32_t aligned = (static_cast<uint32_t>(tlen) + 3u) & ~3u;
        if (tlen > len - off || aligned > len - off) break;
        if (tag == kWmiTagScanEv && tlen >= sizeof(WmiScanEvent)) {
            WmiScanEvent ev = {};
            memcpy(&ev, buf + off, sizeof(ev));
            const uint32_t expectedScanId = kWmiScanReqIdPrefix | (s->scanIdCounter & 0xfffu);
            if (ev.eventType & kWmiScanEvStarted) {
                if (s->scanInProgress && ev.scanId == expectedScanId) s->scanStarted = true;
            }
            if (ev.eventType & (kWmiScanEvStartFailed | kWmiScanEvCompleted)) {
                if (!s->scanInProgress || ev.scanId != expectedScanId) {
                    return;
                }
                const bool failed = (ev.eventType & kWmiScanEvStartFailed) != 0u;
                if (failed) s->scanFailed = true;
                else s->scanCompleted = true;
                s->scanInProgress = false;
                IOLockLock(s->apiLock);
                if (s->staState == NW_STA_SCANNING) {
                    s->staState = s->powerOn ? (s->vdevUp ? NW_STA_UP : NW_STA_IDLE) : NW_STA_OFF;
                }
                IOLockUnlock(s->apiLock);
                if (failed) {
                    IOLog("NabuWifiWmi: SCAN START_FAILED reason=%u id=0x%x\n",
                          ev.reason, ev.scanId);
                } else {
                    IOLog("NabuWifiWmi: SCAN COMPLETED reason=%u APs=%u bcnProbe=%u\n",
                          ev.reason, s->apCount, s->beaconProbeCount);
                }
                if (s->eventsRegistered && s->events.on_scan_done) {
                    s->events.on_scan_done();
                }
            }
            return;
        }
        off += aligned;
    }
}

static void parseBssIes(ScanApEntry &ap, const uint8_t *ie, uint32_t ieLen) {
    ap.hasRsn = false;
    ap.hasHt = false;
    ap.hasVht = false;
    ap.hasVhtOp = false;
    ap.htSecChanOffset = 0u;
    ap.vhtCaps = 0u;
    ap.vhtChanWidth = 0u;
    ap.vhtCenterSeg0 = 0u;
    ap.rsnGroupCipher = 4u;  // default CCMP
    ap.numRates = 0u;

    uint32_t off = 0u;
    while (off + 2u <= ieLen) {
        const uint8_t id = ie[off];
        const uint8_t len = ie[off + 1u];
        off += 2u;
        if (len > ieLen - off) break;
        const uint8_t *v = ie + off;
        if (id == 0u && len > 0u) {
            const uint8_t copyLen = (len <= 32u) ? len : 32u;
            // Ignore all-zero hidden SSID placeholders
            uint8_t nz = 0u;
            for (uint8_t k = 0; k < copyLen; ++k) nz |= v[k];
            if (nz != 0u) {
                memcpy(ap.ssid, v, copyLen);
                ap.ssidLen = copyLen;
            }
        } else if (id == 1u || id == 50u) {
            for (uint8_t k = 0; k < len && ap.numRates < 16u; ++k) {
                ap.rates[ap.numRates++] = v[k] & 0x7fu;
            }
        } else if (id == 45u && len >= 26u) {
            ap.hasHt = true;
        } else if (id == 61u && len >= 2u) {
            ap.htSecChanOffset = v[1] & 0x03u;
        } else if (id == 191u && len >= 12u) {
            ap.hasVht = true;
            ap.vhtCaps = rdLe32(v);
        } else if (id == 192u && len >= 3u) {
            ap.hasVhtOp = true;
            ap.vhtChanWidth = v[0];
            ap.vhtCenterSeg0 = v[1];
        } else if (id == 48u && len >= 8u) {
            ap.hasRsn = true;
            if (v[2] == 0x00u && v[3] == 0x0fu && v[4] == 0xacu) {
                ap.rsnGroupCipher = v[5];
            }
        }
        off += len;
    }
}

static void handleWmiMgmtRx(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    s->mgmtRxCount++;
    const uint8_t *hdrPtr = nullptr, *framePtr = nullptr;
    uint32_t hdrLen = 0, frameTlvLen = 0;
    uint32_t off = 0;
    while (off + sizeof(WmiTlvHdr) <= len) {
        const uint16_t tlen = rdLe16(buf + off);
        const uint16_t tag = rdLe16(buf + off + 2u);
        off += sizeof(WmiTlvHdr);
        if (tlen > len - off) break;
        if (tag == kWmiTagMgmtRxHdr && !hdrPtr) { hdrPtr = buf + off; hdrLen = tlen; }
        else if (tag == kWmiTagArrayByte && !framePtr) { framePtr = buf + off; frameTlvLen = tlen; }
        const uint32_t aligned = (static_cast<uint32_t>(tlen) + 3u) & ~3u;
        off += (aligned <= len - off) ? aligned : tlen;
    }
    if (!hdrPtr || hdrLen < sizeof(WmiTlvMgmtRxEv) || !framePtr) return;

    WmiTlvMgmtRxEv hdr = {};
    memcpy(&hdr, hdrPtr, sizeof(hdr));
    const uint32_t frameLen = (hdr.bufLen <= frameTlvLen) ? hdr.bufLen : frameTlvLen;
    if (frameLen < 24u) return;

    const uint8_t ftype = framePtr[0] & 0xfcu;
    const uint8_t *da = framePtr + 4u;
    const uint8_t *sa = framePtr + 10u;
    const uint8_t *bssid = framePtr + 16u;
    const int32_t rssiDbm = static_cast<int32_t>(hdr.snr) - 95;

    if ((s->staState == NW_STA_AUTH || s->staState == NW_STA_ASSOC) &&
        ftype != 0x80u && ftype != 0x50u && ftype != 0x40u) {
        IOLog("NabuWifiWmi: MGMT_RX ftype=0x%02x sa=%02x:%02x:%02x:%02x:%02x:%02x da=%02x:%02x:%02x:%02x:%02x:%02x len=%u\n",
              static_cast<unsigned>(ftype),
              sa[0], sa[1], sa[2], sa[3], sa[4], sa[5],
              da[0], da[1], da[2], da[3], da[4], da[5], frameLen);
    }

    // 1. Auth Response (0xb0) during NW_STA_AUTH
    if (ftype == 0xb0u && frameLen >= 30u && s->staState == NW_STA_AUTH) {
        if (memcmp(da, s->macAddr, 6u) == 0 && memcmp(sa, s->assocBssid, 6u) == 0) {
            const uint16_t authSeq = rdLe16(framePtr + 26u);
            const uint16_t status = rdLe16(framePtr + 28u);
            if (authSeq == 2u) {
                s->authRespStatus = status;
                s->authRespReceived = true;
                IOLog("NabuWifiWmi: RX 802.11 AuthResp status=%u\n", status);
            }
        }
        return;
    }

    // 2. Assoc Response (0x10) / Reassoc Response (0x30) during NW_STA_ASSOC
    if ((ftype == 0x10u || ftype == 0x30u) && frameLen >= 30u && s->staState == NW_STA_ASSOC) {
        if (memcmp(da, s->macAddr, 6u) == 0 && memcmp(sa, s->assocBssid, 6u) == 0) {
            const uint16_t status = rdLe16(framePtr + 26u);
            const uint16_t aid = rdLe16(framePtr + 28u) & 0x3fffu;
            s->assocRespStatus = status;
            s->assocRespAid = aid;
            s->assocRespReceived = true;
            IOLog("NabuWifiWmi: RX 802.11 AssocResp status=%u aid=%u\n", status, aid);
        }
        return;
    }

    // 3. Deauth (0xc0) / Disassoc (0xa0) from our AP while connected/handshaking
    if ((ftype == 0xc0u || ftype == 0xa0u) && frameLen >= 26u && s->vdevUp) {
        if (memcmp(sa, s->assocBssid, 6u) == 0 &&
            (memcmp(da, s->macAddr, 6u) == 0 || (da[0] == 0xffu && da[1] == 0xffu))) {
            const uint16_t reason = rdLe16(framePtr + 24u);
            IOLog("NabuWifiWmi: RX AP %s reason=%u\n", ftype == 0xc0u ? "Deauth" : "Disassoc", reason);
            if (s->staState == NW_STA_UP) {
                IOLockLock(s->apiLock);
                s->reqDisconnect = true;
                IOLockUnlock(s->apiLock);
            }
        }
        return;
    }

    // 4. Beacon (0x80) or Probe Response (0x50) -> update BSS cache
    if ((ftype != 0x80u && ftype != 0x50u) || frameLen < 36u) return;
    s->beaconProbeCount++;

    const uint16_t freqMhz = channelToFreq(hdr.channel);
    if (freqMhz == 0u) return;
    const uint16_t beaconInt = rdLe16(framePtr + 32u);
    const uint16_t caps = rdLe16(framePtr + 34u);
    const uint8_t *ies = framePtr + 36u;
    const uint32_t ieLenRaw = frameLen - 36u;
    const uint32_t maxLen = ieLenRaw > NW_BSS_MAX_IE_LEN ? NW_BSS_MAX_IE_LEN : ieLenRaw;
    uint32_t usable = 0u;
    while (usable + 2u <= maxLen && usable + 2u + ies[usable + 1u] <= maxLen) {
        usable += 2u + ies[usable + 1u];
    }
    const uint16_t ieLen = static_cast<uint16_t>(usable);
    const uint64_t now = nowMs();

    // Update live RSSI if this is our associated AP's beacon.
    if (s->staState == NW_STA_UP && memcmp(bssid, s->assocBssid, 6u) == 0) {
        s->assocRssiDbm = rssiDbm;
    }

    IOLockLock(s->apiLock);
    int foundIdx = -1;
    for (uint32_t i = 0; i < s->apCount; ++i) {
        if (memcmp(s->aps[i].bssid, bssid, 6u) == 0) {
            foundIdx = static_cast<int>(i);
            break;
        }
    }
    if (foundIdx < 0) {
        if (s->apCount < kMaxScanAps) {
            foundIdx = static_cast<int>(s->apCount++);
            memset(&s->aps[foundIdx], 0, sizeof(ScanApEntry));
            memcpy(s->aps[foundIdx].bssid, bssid, 6u);
        } else {
            // Evict oldest entry (excluding currently connected AP)
            uint64_t oldest = ~0ULL;
            for (uint32_t i = 0; i < s->apCount; ++i) {
                if (s->staState >= NW_STA_AUTH && memcmp(s->aps[i].bssid, s->assocBssid, 6u) == 0) continue;
                if (s->aps[i].lastSeenMs < oldest) {
                    oldest = s->aps[i].lastSeenMs;
                    foundIdx = static_cast<int>(i);
                }
            }
            if (foundIdx >= 0) {
                memset(&s->aps[foundIdx], 0, sizeof(ScanApEntry));
                memcpy(s->aps[foundIdx].bssid, bssid, 6u);
            }
        }
    }
    if (foundIdx >= 0) {
        ScanApEntry &ap = s->aps[foundIdx];
        const bool isNew = (ap.lastSeenMs == 0u);
        ap.freqMhz = freqMhz;
        ap.beaconInt = beaconInt ? beaconInt : 100u;
        ap.caps = caps;
        ap.rssiDbm = rssiDbm;
        ap.lastSeenMs = now;
        // Prefer ProbeResp or longer IE list so hidden SSIDs & RSN/HT IEs are preserved.
        if (isNew || ftype == 0x50u || ieLen >= ap.ieLen) {
            memcpy(ap.ie, ies, ieLen);
            ap.ieLen = ieLen;
            parseBssIes(ap, ap.ie, ap.ieLen);
        } else if (ap.ssidLen == 0u) {
            parseBssIes(ap, ies, ieLen);
        }
    }
    IOLockUnlock(s->apiLock);
}

static void handleWmiMgmtTxCompl(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    uint32_t off = 0u;
    while (off + sizeof(WmiTlvHdr) <= len) {
        const uint16_t tlen = rdLe16(buf + off);
        const uint16_t tag = rdLe16(buf + off + 2u);
        off += sizeof(WmiTlvHdr);
        const uint32_t aligned = (static_cast<uint32_t>(tlen) + 3u) & ~3u;
        if (tlen > len - off || aligned > len - off) break;
        if (tag == kWmiTagMgmtTxComplEv && tlen >= 8u) {
            const uint32_t descId = rdLe32(buf + off);
            const uint32_t status = rdLe32(buf + off + 4u);
            if (descId < kMgmtTxSlotCount) {
                s->mgmtTxPendingMask &= ~(1u << descId);
            }
            IOLog("NabuWifiWmi: MGMT_TX_COMPL descId=%u status=%u\n", descId, status);
            return;
        }
        off += aligned;
    }
}

static void handleWmiMgmtTxBundleCompl(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    uint32_t numReports = 0u;
    const uint8_t *descIds = nullptr, *statuses = nullptr;
    uint32_t descIdsLen = 0u, statusesLen = 0u;
    uint32_t arrIdx = 0u;
    uint32_t off = 0u;
    while (off + sizeof(WmiTlvHdr) <= len) {
        const uint16_t tlen = rdLe16(buf + off);
        const uint16_t tag = rdLe16(buf + off + 2u);
        off += sizeof(WmiTlvHdr);
        const uint32_t aligned = (static_cast<uint32_t>(tlen) + 3u) & ~3u;
        if (tlen > len - off || aligned > len - off) break;
        if (tag == kWmiTagMgmtTxComplBundleEv && tlen >= 4u) {
            numReports = rdLe32(buf + off);
        } else if (tag == kWmiTagArrayUint32) {
            if (arrIdx == 0u) { descIds = buf + off; descIdsLen = tlen; }
            else if (arrIdx == 1u) { statuses = buf + off; statusesLen = tlen; }
            arrIdx++;
        }
        off += aligned;
    }
    if (!descIds || !statuses) return;
    for (uint32_t i = 0u; i < numReports && (i + 1u) * 4u <= descIdsLen && (i + 1u) * 4u <= statusesLen; ++i) {
        const uint32_t descId = rdLe32(descIds + i * 4u);
        const uint32_t status = rdLe32(statuses + i * 4u);
        if (descId < kMgmtTxSlotCount) {
            s->mgmtTxPendingMask &= ~(1u << descId);
        }
        IOLog("NabuWifiWmi: MGMT_TX_BUNDLE_COMPL descId=%u status=%u\n", descId, status);
    }
}

static void handleWmiEvent(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    if (len < 4u) return;
    const uint32_t evId = rdLe32(buf) & 0x00ffffffu;
    const uint8_t *tlvBuf = buf + 4u;
    const uint32_t tlvLen = len - 4u;

    switch (evId) {
    case kWmiTlvSvcAvailEvId:     handleWmiServiceAvailable(s, tlvBuf, tlvLen); break;
    case kWmiTlvSvcReadyEvId:     handleWmiServiceReady(s, tlvBuf, tlvLen); break;
    case kWmiTlvReadyEvId:        handleWmiReady(s, tlvBuf, tlvLen); break;
    case kWmiTlvScanEvId:         handleWmiScanEvent(s, tlvBuf, tlvLen); break;
    case kWmiTlvVdevStartRespEvId: handleWmiVdevStartResp(s, tlvBuf, tlvLen); break;
    case kWmiTlvVdevStoppedEvId:
        s->vdevStoppedReady = true;
        IOLog("NabuWifiWmi: RX VDEV_STOPPED\n");
        break;
    case kWmiTlvMgmtRxEvId:       handleWmiMgmtRx(s, tlvBuf, tlvLen); break;
    case kWmiTlvInstallKeyComplEvId:
        s->secIndReceived = true;
        break;
    case kWmiTlvPeerStaKickoutEvId:
        IOLog("NabuWifiWmi: RX PEER_STA_KICKOUT\n");
        if (s->staState == NW_STA_UP) {
            IOLockLock(s->apiLock);
            s->reqDisconnect = true;
            IOLockUnlock(s->apiLock);
        }
        break;
    case kWmiTlvPeerAssocConfEvId:
        s->peerAssocConfReady = true;
        IOLog("NabuWifiWmi: RX PEER_ASSOC_CONF\n");
        break;
    case kWmiTlvPeerDeleteRespEvId:
        s->peerDeleteRespReady = true;
        IOLog("NabuWifiWmi: RX PEER_DELETE_RESP\n");
        break;
    case kWmiTlvMgmtTxComplEvId:
        handleWmiMgmtTxCompl(s, tlvBuf, tlvLen);
        break;
    case kWmiTlvMgmtTxBundleComplEvId:
        handleWmiMgmtTxBundleCompl(s, tlvBuf, tlvLen);
        break;
    case kWmiTlvChanInfoEvId:
        break;
    default:
        break;
    }
}

// ---- EAPOL-Key (WPA2-PSK 4-Way Handshake + GTK Rekey) RX Handler ----
static void handleRxEapol(WifiWmiState *s, const uint8_t *eth, size_t ethLen) {
    nabu_wpa2::EapolParsed ep = {};
    if (!nabu_wpa2::parseEapolKey(eth, ethLen, &ep)) return;

    const bool isPairwise = (ep.keyInfo & nabu_wpa2::kKeyInfoPairwise) != 0u;
    const bool hasAck     = (ep.keyInfo & nabu_wpa2::kKeyInfoAck) != 0u;
    const bool hasMic     = (ep.keyInfo & nabu_wpa2::kKeyInfoMic) != 0u;
    const bool hasInstall = (ep.keyInfo & nabu_wpa2::kKeyInfoInstall) != 0u;
    const bool hasSecure  = (ep.keyInfo & nabu_wpa2::kKeyInfoSecure) != 0u;
    const bool hasEncKd   = (ep.keyInfo & nabu_wpa2::kKeyInfoEncKeyData) != 0u;

    // 1. M1: Pairwise + Ack, !MIC, !Install
    if (s->staState == NW_STA_KEYS && isPairwise && hasAck && !hasMic && !hasInstall) {
        memcpy(s->anonce, ep.nonce, 32u);
        memcpy(s->eapolM1Replay, ep.replay, 8u);
        if (!s->eapolM1Got) {
            // Generate fresh SNonce using SHA-1 of timestamp + MAC + ANonce
            uint64_t t = mach_absolute_time();
            nabu_wpa2::Sha1Ctx c1, c2;
            uint8_t h1[20], h2[20];
            nabu_wpa2::sha1Init(&c1);
            nabu_wpa2::sha1Update(&c1, reinterpret_cast<const uint8_t *>(&t), sizeof(t));
            nabu_wpa2::sha1Update(&c1, s->macAddr, 6u);
            nabu_wpa2::sha1Update(&c1, s->anonce, 32u);
            nabu_wpa2::sha1Final(&c1, h1);
            t ^= 0x9e3779b97f4a7c15ULL;
            nabu_wpa2::sha1Init(&c2);
            nabu_wpa2::sha1Update(&c2, h1, 20u);
            nabu_wpa2::sha1Update(&c2, reinterpret_cast<const uint8_t *>(&t), sizeof(t));
            nabu_wpa2::sha1Final(&c2, h2);
            memcpy(s->snonce, h1, 20u);
            memcpy(s->snonce + 20u, h2, 12u);
            nabu_wpa2::derivePtk384(s->pmk, s->assocBssid, s->macAddr, s->anonce, s->snonce, s->ptk);
            s->eapolM1Got = true;
        }
        uint8_t m2[256];
        const size_t m2Len = nabu_wpa2::buildEapolKeyMsg(
            m2, sizeof(m2), s->assocBssid, s->macAddr,
            0x010au,  // ver 2 (HMAC-SHA1 + AES-KW) | Pairwise | MIC
            s->eapolM1Replay, s->snonce, s->rsnIe, sizeof(s->rsnIe), s->ptk);
        IOLog("NabuWifiWmi: WPA2 RX M1 -> TX M2 (%zuB)\n", m2Len);
        if (m2Len > 0u) httSendEthFrame(s, m2, static_cast<uint32_t>(m2Len), /*noEncrypt=*/true);
        return;
    }

    // 2. M3: Pairwise + Ack + MIC + Install
    if (s->staState == NW_STA_KEYS && s->eapolM1Got && isPairwise && hasAck && hasMic && hasInstall) {
        if (!nabu_wpa2::verifyEapolMicSha1(s->ptk, eth, ep.eapolTotalLen, ep.mic)) {
            IOLog("NabuWifiWmi: WPA2 M3 MIC verification FAILED (bad passphrase)\n");
            s->eapolBadMic = true;
            return;
        }
        memcpy(s->eapolM3Replay, ep.replay, 8u);
        s->gtkLen = 0u;
        if (hasEncKd && ep.keyDataLen >= 16u) {
            uint8_t unwrapped[512];
            size_t plainLen = 0u;
            if (nabu_wpa2::aes128KeyUnwrap(s->ptk + 16u, ep.keyData, ep.keyDataLen, unwrapped, &plainLen)) {
                nabu_wpa2::extractGtkKde(unwrapped, plainLen, &s->gtkIdx, s->gtk, &s->gtkLen);
            } else {
                IOLog("NabuWifiWmi: WPA2 M3 AES-KW unwrap FAILED (kdLen=%u)\n", ep.keyDataLen);
                s->eapolBadMic = true;
                return;
            }
            nabu_wpa2::secureZero(unwrapped, sizeof(unwrapped));
        }
        uint8_t m4[256];
        const size_t m4Len = nabu_wpa2::buildEapolKeyMsg(
            m4, sizeof(m4), s->assocBssid, s->macAddr,
            0x030au,  // ver 2 | Pairwise | MIC | Secure
            s->eapolM3Replay, nullptr, nullptr, 0u, s->ptk);
        IOLog("NabuWifiWmi: WPA2 RX M3 (MIC OK, gtkIdx=%u gtkLen=%u) -> TX M4 (%zuB)\n",
              s->gtkIdx, s->gtkLen, m4Len);
        if (m4Len > 0u) httSendEthFrame(s, m4, static_cast<uint32_t>(m4Len), /*noEncrypt=*/!s->ptkInstalled);
        s->eapolM3Got = true;
        return;
    }

    // 3. Group Key Rekey (G1) while NW_STA_UP: queue to worker loop (never call htcSendWmi from drainRxPipe!)
    if (s->staState == NW_STA_UP && s->ptkInstalled && !isPairwise && hasAck && hasMic && hasSecure && hasEncKd) {
        if (!nabu_wpa2::verifyEapolMicSha1(s->ptk, eth, ep.eapolTotalLen, ep.mic)) return;
        uint8_t unwrapped[512];
        size_t plainLen = 0u;
        uint8_t gIdx = 0u, gLen = 0u, gKey[32] = {};
        if (ep.keyDataLen >= 16u &&
            nabu_wpa2::aes128KeyUnwrap(s->ptk + 16u, ep.keyData, ep.keyDataLen, unwrapped, &plainLen) &&
            nabu_wpa2::extractGtkKde(unwrapped, plainLen, &gIdx, gKey, &gLen) &&
            (gLen == 16u || gLen == 32u)) {
            s->rekeyGtkIdx = gIdx;
            s->rekeyGtkLen = gLen;
            memcpy(s->rekeyGtk, gKey, gLen);
            memcpy(s->rekeyReplay, ep.replay, 8u);
            memcpy(s->rekeyBssid, s->assocBssid, 6u);
            s->pendingGtkRekey = true;
        }
        nabu_wpa2::secureZero(unwrapped, sizeof(unwrapped));
        nabu_wpa2::secureZero(gKey, sizeof(gKey));
    }
}

// ---- HTT 64-bit Data Plane (RX on CE1 + TX on CE4) ----
static uint8_t *httRxPaddrToVa(WifiWmiState *s, uint64_t paddr) {
    for (uint32_t slab = 0u; slab < kHttRxSlabCount; ++slab) {
        const uint64_t base = s->httRxBufSlabs[slab].pa;
        const uint64_t end = base + static_cast<uint64_t>(kHttRxSlabBufs) * kHttRxBufSize;
        if (paddr >= base && paddr < end && ((paddr - base) % kHttRxBufSize) == 0u) {
            return s->httRxBufSlabs[slab].va + static_cast<size_t>(paddr - base);
        }
    }
    return nullptr;
}

static void handleHttRxInOrd(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    if (len < 8u) return;
    const uint8_t info = buf[1];
    const bool offload = ((info >> 5) & 1u) != 0u;
    const uint16_t msduCount = rdLe16(buf + 6u);
    volatile uint64_t *paddrs = reinterpret_cast<volatile uint64_t *>(s->httRxPaddrsRing.va);
    bool refilled = false;
    bool needFlush = false;

    for (uint16_t i = 0; i < msduCount; ++i) {
        const uint32_t descOff = 8u + static_cast<uint32_t>(i) * 12u;
        if (descOff + 12u > len) break;
        const uint64_t paddr = rdLe64(buf + descOff);
        uint16_t msduLen = rdLe16(buf + descOff + 8u);

        uint8_t *bufVa = httRxPaddrToVa(s, paddr);
        if (!bufVa) continue;

        const uint32_t maxPay = kHttRxBufSize - kHttRxDescV2Size;
        const uint32_t clampedMsduLen = (msduLen > maxPay) ? maxPay : static_cast<uint32_t>(msduLen);
        cleanToPoc(bufVa, kHttRxDescV2Size + clampedMsduLen);
        const uint32_t attn = rdLe32(bufVa + kHttRxAttentionOff);
        const uint32_t decapFmt = (rdLe32(bufVa + kHttRxMsduStartInfo1Off) >> 8) & 3u;
        const uint8_t *eth = nullptr;
        uint32_t ethLen = 0u;
        uint16_t ethType = 0u;
        if (!offload && msduLen >= 14u) {
            msduLen = static_cast<uint16_t>(clampedMsduLen);
            const bool bad = (attn & (kRxAttentionFcsErr | kRxAttentionDecryptErr | kRxAttentionTkipMicErr | kRxAttentionMgmtType)) != 0u;
            if (!bad && (attn & kRxAttentionMsduDone) != 0u) {
                const uint8_t *pay = bufVa + kHttRxDescV2Size;
                if (decapFmt == 2u) {
                    // RX_MSDU_DECAP_ETHERNET2_DIX: ready-to-use 802.3 Ethernet II frame!
                    eth = pay;
                    ethLen = msduLen;
                } else if (decapFmt == 3u && msduLen >= 22u &&
                           pay[14] == 0xaau && pay[15] == 0xaau && pay[16] == 0x03u &&
                           pay[17] == 0x00u && pay[18] == 0x00u && pay[19] == 0x00u) {
                    // RX_MSDU_DECAP_8023_SNAP -> normalize to standard 14B Ethernet II
                    memcpy(s->rxNormScratch, pay, 12u);
                    s->rxNormScratch[12] = pay[20];
                    s->rxNormScratch[13] = pay[21];
                    memcpy(s->rxNormScratch + 14u, pay + 22u, msduLen - 22u);
                    eth = s->rxNormScratch;
                    ethLen = msduLen - 8u;
                }
                if (eth && ethLen >= 14u) {
                    ethType = static_cast<uint16_t>((static_cast<uint16_t>(eth[12]) << 8) | eth[13]);
                }
            }
        }
        if (s->staState == NW_STA_KEYS && s->keysRxLogCount < 5u) {
            s->keysRxLogCount++;
            IOLog("NabuWifiWmi: KEYS_RX[%u] offload=%u msduLen=%u attn=0x%08x decapFmt=%u ethType=0x%04x\n",
                  s->keysRxLogCount, offload ? 1u : 0u, static_cast<unsigned>(msduLen),
                  attn, decapFmt, static_cast<unsigned>(ethType));
        }
        if (eth && ethLen >= 14u) {
            s->httRxDataFrames++;
            if (ethType == 0x888eu) {
                handleRxEapol(s, eth, ethLen);
            } else if (s->staState == NW_STA_UP && s->eventsRegistered && s->events.on_rx) {
                s->events.on_rx(eth, ethLen);
                needFlush = true;
            }
        }

        // Recycle buffer immediately back into HTT RX ring (127 < 256/2 guarantees no overrun).
        wrLe32(bufVa + kHttRxAttentionOff, 0u);
        cleanToPoc(bufVa + kHttRxAttentionOff, 4u);
        const uint32_t idx = s->httRxAllocSwIdx;
        paddrs[idx] = paddr;
        s->httRxAllocSwIdx = (idx + 1u) & (kHttRxRingSize - 1u);
        refilled = true;
    }

    if (refilled) {
        dmaWmb();
        *reinterpret_cast<volatile uint32_t *>(s->httRxAllocIdx.va) = s->httRxAllocSwIdx;
        dmaMb();
    }
    if (needFlush && s->eventsRegistered && s->events.on_rx_flush) {
        s->events.on_rx_flush();
    }
}

static inline bool httTxSlotInFlight(const WifiWmiState *s, uint32_t id) {
    return ((s->httTxInFlightMask[id >> 6] >> (id & 63u)) & 1ULL) != 0ULL;
}

static inline void httTxSetInFlight(WifiWmiState *s, uint32_t id) {
    s->httTxInFlightMask[id >> 6] |= (1ULL << (id & 63u));
}

static inline void httTxClearInFlight(WifiWmiState *s, uint32_t id) {
    s->httTxInFlightMask[id >> 6] &= ~(1ULL << (id & 63u));
}

static inline bool httTxHasFreeSlot(const WifiWmiState *s) {
    return (s->httTxInFlightMask[0] != ~0ULL) ||
           (s->httTxInFlightMask[1] != ~0ULL) ||
           (s->httTxInFlightMask[2] != ~0ULL) ||
           (s->httTxInFlightMask[3] != ~0ULL);
}

static void handleHttRx(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    s->ce1RxCount++;
    if (len == 0u) return;
    const uint8_t msgType = buf[0];
    switch (msgType) {
    case kHttT2hMsgVersionConf:
        if (len >= 4u) {
            s->httVerMinor = buf[1];
            s->httVerMajor = buf[2];
            s->httVerReceived = true;
            IOLog("NabuWifiWmi: RX HTT_T2H_VERSION_CONF %u.%u\n", s->httVerMajor, s->httVerMinor);
        }
        break;
    case kHttT2hMsgTxComplInd:
        if (len >= 4u) {
            const uint8_t numMsdus = buf[2];
            for (uint8_t i = 0; i < numMsdus; ++i) {
                const uint32_t off = 4u + static_cast<uint32_t>(i) * 2u;
                if (off + 2u > len) break;
                const uint16_t id = rdLe16(buf + off);
                if (id < kHttTxSlotCount) {
                    httTxClearInFlight(s, id);
                    s->httTxCompletedFrames++;
                }
            }
        }
        break;
    case kHttT2hMsgRxInOrdPaddrInd:
        handleHttRxInOrd(s, buf, len);
        break;
    case kHttT2hMsgSecInd:
        s->secIndReceived = true;
        break;
    case kHttT2hMsgPeerMap:
        if (len >= 4u) {
            const uint8_t vdevId = buf[1];
            const uint16_t peerId = rdLe16(buf + 2u);
            s->peerMapId = peerId;
            s->peerMapped = true;
            if (len >= 10u) {
                IOLog("NabuWifiWmi: RX HTT_PEER_MAP vdev=%u peerId=%u mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
                      vdevId, peerId, buf[4], buf[5], buf[6], buf[7], buf[8], buf[9]);
            } else {
                IOLog("NabuWifiWmi: RX HTT_PEER_MAP vdev=%u peerId=%u\n", vdevId, peerId);
            }
        } else {
            s->peerMapped = true;
        }
        break;
    case kHttT2hMsgPeerUnmap: {
        const uint16_t peerId = (len >= 4u) ? rdLe16(buf + 2u) : 0xffffu;
        s->peerUnmapped = true;
        IOLog("NabuWifiWmi: RX HTT_PEER_UNMAP peerId=%u\n", peerId);
        break;
    }
    case kHttT2hMsgMgmtTxComplInd:
    case kHttT2hMsgRxInd:
        break;
    default:
        break;
    }
}

static bool httSendEthFrame(WifiWmiState *s, const uint8_t *eth, uint32_t len, bool noEncrypt) {
    if (!s->httReady || len < 14u || len > kHttTxSlotBufSize) return false;

    // Reclaim stale in-flight slots (> 3s old) so ring can never wedge.
    const uint64_t now = nowMs();
    if (!httTxHasFreeSlot(s)) {
        for (uint32_t i = 0; i < kHttTxSlotCount; ++i) {
            if (httTxSlotInFlight(s, i) && (now - s->httTxSubmitMs[i]) > 3000ULL) {
                httTxClearInFlight(s, i);
            }
        }
    }
    if (!httTxHasFreeSlot(s)) {
        s->httTxDrops++;
        return false;
    }

    uint32_t id = kHttTxSlotCount;
    for (uint32_t w = 0u; w < 4u; ++w) {
        const uint64_t freeBits = ~s->httTxInFlightMask[w];
        if (freeBits != 0ULL) {
            id = (w << 6) + static_cast<uint32_t>(__builtin_ctzll(freeBits));
            break;
        }
    }
    if (id >= kHttTxSlotCount) return false;

    uint8_t *slotVa = s->httTxBufs.va + id * kHttTxSlotBufSize;
    const uint64_t slotPa = s->httTxBufs.pa + id * kHttTxSlotBufSize;
    memcpy(slotVa, eth, len);
    cleanToPoc(slotVa, len);

    HttMsduExtDesc64 *ext = &reinterpret_cast<HttMsduExtDesc64 *>(s->httFragDesc.va)[id];
    memset(ext, 0, sizeof(*ext));
    ext->frags[0].paddrLo = static_cast<uint32_t>(slotPa & 0xffffffffULL);
    ext->frags[0].paddrHi = static_cast<uint16_t>((slotPa >> 32) & 0xffffULL);
    ext->frags[0].len16 = static_cast<uint16_t>(len);
    cleanToPoc(ext, sizeof(*ext));

    const uint32_t rawPrefetch = (len < kHttPrefetchLenMax) ? len : kHttPrefetchLenMax;
    const uint32_t prefetchLen = (rawPrefetch + 3u) & ~3u;
    const uint32_t totalLen = static_cast<uint32_t>(sizeof(HtcHdr)) + 1u +
                              static_cast<uint32_t>(sizeof(HttDataTxDesc64)) + prefetchLen;
    uint8_t cmdBuf[128];
    memset(cmdBuf, 0, totalLen);

    HtcHdr *htc = reinterpret_cast<HtcHdr *>(cmdBuf);
    htc->eid = s->httEid;
    htc->flags = 0u;
    htc->len = static_cast<uint16_t>(1u + sizeof(HttDataTxDesc64) + prefetchLen);
    htc->seqNo = s->httSeq++;

    cmdBuf[sizeof(HtcHdr)] = kHttH2tMsgTxFrm;

    const bool isMcast = (eth[0] & 1u) != 0u;
    const uint8_t tid = (s->assocIsQos && !isMcast) ? 0u : kHttTxExtTidNonQosMcast;
    uint8_t flags0 = static_cast<uint8_t>(kHttTxModeEthernet << 5);
    if (noEncrypt) flags0 |= kHttTxFlags0NoEncrypt;
    const uint16_t flags1 = static_cast<uint16_t>((0u & 0x3fu) | ((static_cast<uint16_t>(tid) & 0x1fu) << 6) | kHttTxFlags1Postponed);

    HttDataTxDesc64 tx = {};
    tx.flags0 = flags0;
    tx.flags1 = flags1;
    tx.len = static_cast<uint16_t>(len);
    tx.id = static_cast<uint16_t>(id);
    tx.fragsPaddr = s->httFragDesc.pa + static_cast<uint64_t>(id) * sizeof(HttMsduExtDesc64);
    tx.peerid = kHttInvalidPeerId;
    tx.freq = 0u;
    memcpy(cmdBuf + sizeof(HtcHdr) + 1u, &tx, sizeof(tx));
    memcpy(cmdBuf + sizeof(HtcHdr) + 1u + sizeof(tx), slotVa, rawPrefetch);

    httTxSetInFlight(s, id);
    s->httTxSubmitMs[id] = now;
    if (!ceSendPacket(s, 4u, 0u, cmdBuf, totalLen)) {
        httTxClearInFlight(s, id);
        s->httTxDrops++;
        return false;
    }
    s->httTxSentFrames++;
    return true;
}

static void handleHtcControlRx(WifiWmiState *s, const uint8_t *buf, uint32_t len) {
    if (len < 2u) return;
    const uint16_t msgId = rdLe16(buf);
    if (msgId == kHtcMsgReady && len >= 8u) {
        s->htcFwCreditCount = rdLe16(buf + 2u);
        s->htcCreditSize = rdLe16(buf + 4u);
        s->htcMaxEndpoints = buf[6u];
        s->htcTotalCredits = 1u;  // WCN3990 use_fw_tx_credits=false
        s->htcReady = true;
    } else if (msgId == kHtcMsgConnSvcResp && len >= 8u) {
        s->connRespSvc = rdLe16(buf + 2u);
        s->connRespStatus = buf[4u];
        s->connRespEid = buf[5u];
        s->connRespMaxMsg = rdLe16(buf + 6u);
        s->connRespReady = true;
    }
}

static void handleHtcRxPacket(WifiWmiState *s, uint32_t ceId, const uint8_t *buf, uint32_t len) {
    (void)ceId;
    if (len < sizeof(HtcHdr)) return;
    HtcHdr hdr = {};
    memcpy(&hdr, buf, sizeof(hdr));
    uint32_t payloadLen = hdr.len;
    if (sizeof(HtcHdr) + payloadLen > len) return;
    const uint8_t *payload = buf + sizeof(HtcHdr);
    if ((hdr.flags & kHtcRxFlagTrailer) != 0u) {
        const uint32_t tlen = hdr.trailerLen;
        if (tlen >= 4u && tlen <= payloadLen) {
            htcProcessTrailer(s, payload + payloadLen - tlen, tlen);
            payloadLen -= tlen;
        }
    }
    if (payloadLen == 0u) return;
    if (hdr.eid == 0u) handleHtcControlRx(s, payload, payloadLen);
    else if (s->wmiEid != 0u && hdr.eid == s->wmiEid) handleWmiEvent(s, payload, payloadLen);
    else if (s->httEid != 0u && hdr.eid == s->httEid) handleHttRx(s, payload, payloadLen);
}

// ---- HTC / WMI / HTT Command Builders ----
static bool htcConnectService(WifiWmiState *s, uint16_t svcId, uint16_t flags, uint8_t *eidOut) {
    s->connRespReady = false;
    uint8_t msg[8] = {};
    wrLe16(msg + 0u, kHtcMsgConnSvc);
    wrLe16(msg + 2u, svcId);
    wrLe16(msg + 4u, flags);
    if (!htcSendEp0(s, msg, sizeof(msg))) return false;
    const uint64_t deadline = nowMs() + 3000ULL;
    while (!s->connRespReady && nowMs() < deadline) waitAndPump(s, 10u);
    if (!s->connRespReady || s->connRespSvc != svcId || s->connRespStatus != 0u) return false;
    *eidOut = s->connRespEid;
    return true;
}

static bool runHtcHandshake(WifiWmiState *s) {
    const uint64_t deadline = nowMs() + 5000ULL;
    while (!s->htcReady && nowMs() < deadline) waitAndPump(s, 10u);
    if (!s->htcReady) return false;
    if (!htcConnectService(s, kHtcSvcHttData, kHtcConnFlagDisCredit, &s->httEid)) return false;
    if (!htcConnectService(s, kHtcSvcWmiControl, static_cast<uint16_t>(1u << 8), &s->wmiEid)) return false;
    s->wmiCredits = 1;
    uint8_t setupMsg[12] = {};
    wrLe16(setupMsg + 0u, kHtcMsgSetupCompleteEx);
    return htcSendEp0(s, setupMsg, sizeof(setupMsg));
}

static bool sendWmiInit(WifiWmiState *s) {
    uint8_t *buf = s->payloadScratch;
    zeroMem(buf, sizeof(s->payloadScratch));
    uint8_t *p = buf;
    const uint32_t chunksLen = s->hostMemChunkCount * static_cast<uint32_t>(sizeof(WmiTlvHdr) + sizeof(WmiHostMemChunkTlv));
    if ((4u + sizeof(WmiTlvInitCmd)) + (4u + sizeof(WmiTlvResourceConfig)) + (4u + chunksLen) > sizeof(s->payloadScratch)) {
        return false;
    }
    p = putTlvHdr(p, kWmiTagInitCmd, sizeof(WmiTlvInitCmd));
    WmiTlvInitCmd initCmd = {};
    initCmd.abi.abiVer0 = kWmiTlvAbiVer0; initCmd.abi.abiVer1 = kWmiTlvAbiVer1;
    initCmd.abi.abiVerNs0 = kWmiTlvAbiNs0; initCmd.abi.abiVerNs1 = kWmiTlvAbiNs1;
    initCmd.abi.abiVerNs2 = kWmiTlvAbiNs2; initCmd.abi.abiVerNs3 = kWmiTlvAbiNs3;
    initCmd.numHostMemChunks = s->hostMemChunkCount;
    memcpy(p, &initCmd, sizeof(initCmd)); p += sizeof(initCmd);

    p = putTlvHdr(p, kWmiTagResourceConfig, sizeof(WmiTlvResourceConfig));
    WmiTlvResourceConfig cfg = {};
    cfg.numVdevs = kTargetTlvNumVdevs;
    cfg.numPeers = kTargetHlTlvNumPeers;
    if (s->hasRxFullReorder) {
        cfg.numOffloadPeers = kTargetTlvNumVdevs;
        cfg.numOffloadReorderBufs = kTargetTlvNumVdevs;
    }
    cfg.numPeerKeys = 2u;
    cfg.numTids = kTargetHlTlvNumPeers * 2u;
    cfg.astSkidLimit = kTargetHlTlvAstSkid;
    const uint32_t rfChains = (s->numRfChains >= 1u && s->numRfChains <= 4u) ? s->numRfChains : 2u;
    const uint32_t chainMask = (1u << rfChains) - 1u;
    cfg.txChainMask = chainMask;
    cfg.rxChainMask = chainMask;
    cfg.rxTimeoutPri[0] = 0x64u; cfg.rxTimeoutPri[1] = 0x64u;
    cfg.rxTimeoutPri[2] = 0x64u; cfg.rxTimeoutPri[3] = 0x28u;
    cfg.rxDecapMode = kRxDecapModeEthernet;  // 802.3 Ethernet decapsulation in WCN3990 HW!
    cfg.scanMaxPendingReqs = 4u;
    cfg.bmissOffloadMaxVdev = kTargetTlvNumVdevs;
    cfg.roamOffloadMaxVdev = kTargetTlvNumVdevs;
    cfg.roamOffloadMaxApProfiles = 8u;
    cfg.txDbgLogSize = 0x400u;
    cfg.numWdsEntries = kTargetHlTlvNumWds;
    cfg.gtkOffloadMaxVdev = 2u;
    cfg.numMsduDesc = kTargetTlvNumMsduDesc;
    cfg.maxFragEntries = 2u;
    cfg.numTdlsVdevs = kTargetTlvNumTdlsVdevs;
    cfg.numTdlsConnTableEntries = 0x20u;
    cfg.beaconTxOffloadMaxVdev = 2u;
    cfg.numMulticastFilterEntries = 5u;
    cfg.numWowFilters = kTargetTlvNumWowPatterns;
    cfg.numKeepAlivePattern = 6u;
    cfg.maxTdlsConcurrentSleepSta = 1u;
    cfg.maxTdlsConcurrentBufferSta = 1u;
    cfg.hostCapab = kWmiFlagMgmtBundleTxCompl | (s->hasTxAckRssi ? kWmiRsrcFlagTxAckRssi : 0u);
    memcpy(p, &cfg, sizeof(cfg)); p += sizeof(cfg);

    p = putTlvHdr(p, kWmiTagArrayStruct, static_cast<uint16_t>(chunksLen));
    for (uint32_t i = 0; i < s->hostMemChunkCount; ++i) {
        p = putTlvHdr(p, kWmiTagHostMemChunk, sizeof(WmiHostMemChunkTlv));
        WmiHostMemChunkTlv ch = {};
        ch.reqId = s->hostMemChunks[i].reqId;
        ch.ptrLo = static_cast<uint32_t>(s->hostMemChunks[i].buf.pa & 0xffffffffULL);
        ch.size = s->hostMemChunks[i].buf.size;
        ch.ptrHi = static_cast<uint32_t>((s->hostMemChunks[i].buf.pa >> 32) & 0xffffffffULL);
        memcpy(p, &ch, sizeof(ch)); p += sizeof(ch);
    }
    return htcSendWmi(s, kWmiTlvInitCmdId, buf, static_cast<uint32_t>(p - buf));
}

static bool runHttSetup(WifiWmiState *s) {
    if (!allocDma(&s->httFragDesc, kTargetTlvNumMsduDesc * kHttMsduExtDesc64Size, "HTT-frag")) return false;
    if (!allocDmaCoherent(&s->httRxPaddrsRing, kHttRxRingSize * sizeof(uint64_t), "HTT-rx-ring")) return false;
    if (!allocDmaCoherent(&s->httRxAllocIdx, 4096u, "HTT-rx-idx")) return false;
    if (!allocDma(&s->httTxBufs, kHttTxSlotCount * kHttTxSlotBufSize, "HTT-tx-bufs")) return false;
    if (!allocDma(&s->mgmtTxBuf, kMgmtTxSlotCount * kMgmtTxSlotBufSize, "WMI-mgmt-tx")) return false;

    volatile uint64_t *paddrs = reinterpret_cast<volatile uint64_t *>(s->httRxPaddrsRing.va);
    uint32_t filled = 0u;
    for (uint32_t slab = 0u; slab < kHttRxSlabCount; ++slab) {
        char lbl[24];
        snprintf(lbl, sizeof(lbl), "HTT-rx-slab%u", slab);
        if (!allocDma(&s->httRxBufSlabs[slab], kHttRxSlabBufs * kHttRxBufSize, lbl)) return false;
        for (uint32_t j = 0u; j < kHttRxSlabBufs && filled < kHttRxFillCount; ++j) {
            paddrs[filled++] = s->httRxBufSlabs[slab].pa + static_cast<uint64_t>(j) * kHttRxBufSize;
        }
    }
    s->httRxAllocSwIdx = filled;
    dmaWmb();
    *reinterpret_cast<volatile uint32_t *>(s->httRxAllocIdx.va) = filled;
    dmaMb();

    s->httVerReceived = false;
    const uint8_t verReq[4] = {kHttH2tMsgVersionReq, 0u, 0u, 0u};
    if (!htcSendHtt(s, verReq, sizeof(verReq))) return false;
    const uint64_t deadline = nowMs() + 3000ULL;
    while (!s->httVerReceived && nowMs() < deadline) waitAndPump(s, 10u);
    if (!s->httVerReceived) return false;

    HttFragDescBankCfg64Cmd fcfg = {};
    fcfg.msgType = kHttH2tMsgFragDescBankCfg;
    fcfg.numBanks = 1u;
    fcfg.descSize = static_cast<uint8_t>(kHttMsduExtDesc64Size);
    fcfg.bankBaseAddrs[0] = s->httFragDesc.pa;
    fcfg.bankId[0].bankMinId = 0u;
    fcfg.bankId[0].bankMaxId = static_cast<uint16_t>(kTargetTlvNumMsduDesc - 1u);
    fcfg.qState.recordSize = 1u;
    if (!htcSendHtt(s, reinterpret_cast<const uint8_t *>(&fcfg), sizeof(fcfg))) return false;

    HttRxRingCfg64Cmd rcfg = {};
    rcfg.msgType = kHttH2tMsgRxRingCfg;
    rcfg.numRings = 1u;
    rcfg.fwIdxShadowRegPaddr = s->httRxAllocIdx.pa;
    rcfg.rxRingBasePaddr = s->httRxPaddrsRing.pa;
    rcfg.rxRingLen = static_cast<uint16_t>(kHttRxRingSize);
    rcfg.rxRingBufSize = static_cast<uint16_t>(kHttRxBufSize);
    rcfg.flags = kHttRxRingFlagsAll;
    rcfg.fwIdxInitVal = static_cast<uint16_t>(filled);
    rcfg.offsets.mac80211HdrOff = 74u;
    rcfg.offsets.msduPayloadOff = 90u;
    rcfg.offsets.ppduStartOff   = 27u;
    rcfg.offsets.ppduEndOff     = 37u;
    rcfg.offsets.mpduStartOff   = 4u;
    rcfg.offsets.mpduEndOff     = 26u;
    rcfg.offsets.msduStartOff   = 7u;
    rcfg.offsets.msduEndOff     = 12u;
    rcfg.offsets.rxAttentionOff = 1u;
    rcfg.offsets.fragInfoOff    = 2u;
    if (!htcSendHtt(s, reinterpret_cast<const uint8_t *>(&rcfg), sizeof(rcfg))) return false;

    const uint8_t aggrCmd[4] = {kHttH2tMsgAggrCfg, 64u, 3u, 0u};
    if (!htcSendHtt(s, aggrCmd, sizeof(aggrCmd))) return false;

    s->httReady = true;
    IOLog("NabuWifiWmi: HTT setup COMPLETE (%u.%u, ETHERNET decap, %u TX / %u RX slots)\n",
          s->httVerMajor, s->httVerMinor, kHttTxSlotCount, kHttRxFillCount);
    waitAndPump(s, 30u);
    return true;
}

static bool sendWmiPdevSetParam(WifiWmiState *s, uint32_t paramId, uint32_t paramValue) {
    uint8_t buf[32] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagPdevSetParamCmd, sizeof(WmiTlvPdevSetParamCmd));
    WmiTlvPdevSetParamCmd cmd = {0u, paramId, paramValue};
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvPdevSetParamCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiPdevSetRegdomain(WifiWmiState *s) {
    // Use FCC3_FCCA (0x3a) with FCC CTL (0x10) matching nw_wifi_country_get()="US"
    // so 5 GHz UNII-1 (ch 36-48) & UNII-3 (ch 149-165) permit active probing.
    constexpr uint32_t kRegdFcc3Fcca = 0x3au;
    constexpr uint32_t kCtlFcc = 0x10u;
    uint8_t buf[48] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagPdevSetRdCmd, sizeof(WmiTlvPdevSetRdCmd));
    WmiTlvPdevSetRdCmd cmd = {0u, kRegdFcc3Fcca, kRegdFcc3Fcca, kRegdFcc3Fcca, kCtlFcc, kCtlFcc};
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvPdevSetRdCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiVdevSetParam(WifiWmiState *s, uint32_t vdevId, uint32_t paramId, uint32_t paramValue) {
    uint8_t buf[32] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagVdevSetParamCmd, sizeof(WmiVdevSetParamCmd));
    WmiVdevSetParamCmd cmd = {vdevId, paramId, paramValue};
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvVdevSetParamCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiStaPowersaveMode(WifiWmiState *s, uint32_t vdevId, uint32_t staPsMode) {
    uint8_t buf[16] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagStaPowersaveModeCmd, sizeof(WmiStaPowersaveModeCmd));
    WmiStaPowersaveModeCmd cmd = {vdevId, staPsMode};
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvStaPowersaveModeCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiStaPowersaveParam(WifiWmiState *s, uint32_t vdevId, uint32_t paramId, uint32_t paramValue) {
    uint8_t buf[32] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagStaPowersaveParamCmd, sizeof(WmiStaPowersaveParamCmd));
    WmiStaPowersaveParamCmd cmd = {vdevId, paramId, paramValue};
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvStaPowersaveParamCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiScanChanList(WifiWmiState *s) {
    static_assert(sizeof(s->payloadScratch) >= kScanChannelCount * (sizeof(WmiTlvHdr) + sizeof(WmiChannel)) + 64u,
                  "payloadScratch too small for scan channel list");
    uint8_t *buf = s->payloadScratch;
    zeroMem(buf, sizeof(s->payloadScratch));
    uint8_t *p = putTlvHdr(buf, kWmiTagScanChanListCmd, 4u);
    wrLe32(p, kScanChannelCount); p += 4u;
    const uint32_t chansLen = kScanChannelCount * static_cast<uint32_t>(sizeof(WmiTlvHdr) + sizeof(WmiChannel));
    p = putTlvHdr(p, kWmiTagArrayStruct, static_cast<uint16_t>(chansLen));
    for (uint32_t i = 0; i < kScanChannelCount; ++i) {
        const uint32_t mhz = kScanChannelsMhz[i];
        const uint32_t mode = (mhz < 5000u) ? kWmiPhyMode11G : kWmiPhyMode11A;
        const bool isDfs = (mhz >= 5260u && mhz <= 5320u) || (mhz >= 5500u && mhz <= 5720u);
        WmiChannel ch = {};
        ch.mhz = mhz; ch.bandCenterFreq1 = mhz;
        ch.flags = (mode & 0x3fu) | kWmiChanFlagAllowHt | kWmiChanFlagAllowVht |
                   (isDfs ? (kWmiChanFlagPassive | kWmiChanFlagDfs) : kWmiChanFlagAdhocAllowed);
        ch.reginfo0 = (40u << 8) | (40u << 16);
        ch.reginfo1 = (40u << 8);
        p = putTlvHdr(p, kWmiTagChannel, sizeof(WmiChannel));
        memcpy(p, &ch, sizeof(ch)); p += sizeof(ch);
    }
    return htcSendWmi(s, kWmiTlvScanChanListCmdId, buf, static_cast<uint32_t>(p - buf));
}

static bool sendWmiVdevCreate(WifiWmiState *s) {
    uint8_t buf[64] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagVdevCreateCmd, sizeof(WmiVdevCreateCmd));
    WmiVdevCreateCmd cmd = {};
    cmd.vdevId = 0u; cmd.vdevType = kWmiVdevTypeSta; cmd.vdevSubtype = kWmiVdevSubtypeNone;
    memcpy(cmd.vdevMacAddr.addr, s->macAddr, 6u);
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvVdevCreateCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiStopScan(WifiWmiState *s) {
    uint8_t buf[32] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagStopScanCmd, sizeof(WmiStopScanCmd));
    WmiStopScanCmd cmd = {};
    cmd.scanReqId = kWmiScanReqIdPrefix | 1u;
    cmd.scanId = kWmiScanReqIdPrefix | (s->scanIdCounter & 0xfffu);
    cmd.reqType = kWmiScanStopAll;
    cmd.vdevId = 0u;
    memcpy(p, &cmd, sizeof(cmd));
    const bool ok = htcSendWmi(s, kWmiTlvStopScanCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
    if (ok && s->scanInProgress) {
        const uint64_t stopEnd = nowMs() + 1500ULL;
        while (s->scanInProgress && nowMs() < stopEnd) waitAndPump(s, 10u);
    }
    if (s->scanInProgress) {
        s->scanInProgress = false;
        IOLockLock(s->apiLock);
        if (s->staState == NW_STA_SCANNING) {
            s->staState = s->powerOn ? (s->vdevUp ? NW_STA_UP : NW_STA_IDLE) : NW_STA_OFF;
        }
        IOLockUnlock(s->apiLock);
        if (s->eventsRegistered && s->events.on_scan_done) s->events.on_scan_done();
    }
    return ok;
}

static bool sendWmiStartScan(WifiWmiState *s, const uint8_t *ssid, uint8_t ssidLen,
                             const uint32_t *reqFreqs, uint32_t reqFreqCount) {
    const bool connected = (s->staState == NW_STA_UP);
    uint16_t chans[kScanChannelCount];
    uint32_t nChans = 0u;
    if (reqFreqs && reqFreqCount > 0u) {
        for (uint32_t i = 0; i < reqFreqCount && nChans < kScanChannelCount; ++i) {
            for (uint32_t j = 0; j < kScanChannelCount; ++j) {
                if (reqFreqs[i] == kScanChannelsMhz[j]) {
                    bool dup = false;
                    for (uint32_t k = 0; k < nChans; ++k) {
                        if (chans[k] == kScanChannelsMhz[j]) { dup = true; break; }
                    }
                    if (!dup) chans[nChans++] = kScanChannelsMhz[j];
                    break;
                }
            }
        }
        if (nChans == 0u) {
            if (s->eventsRegistered && s->events.on_scan_done) {
                s->events.on_scan_done();
            }
            return true;
        }
    } else {
        for (uint32_t j = 0; j < kScanChannelCount; ++j) {
            const uint16_t mhz = kScanChannelsMhz[j];
            if (connected && ((mhz >= 5260u && mhz <= 5320u) || (mhz >= 5500u && mhz <= 5720u))) {
                continue;
            }
            chans[nChans++] = mhz;
        }
    }

    uint8_t *buf = s->payloadScratch;
    zeroMem(buf, sizeof(s->payloadScratch));
    uint8_t *p = buf;
    const uint32_t numSsids = (ssid && ssidLen > 0u && ssidLen <= 32u) ? 2u : 1u;

    s->scanIdCounter = (s->scanIdCounter + 1u) & 0xfffu;
    p = putTlvHdr(p, kWmiTagStartScanCmd, sizeof(WmiTlvStartScanCmd));
    WmiTlvStartScanCmd cmd = {};
    cmd.common.scanId = kWmiScanReqIdPrefix | s->scanIdCounter;
    cmd.common.scanReqId = kWmiScanReqIdPrefix | 1u;
    cmd.common.vdevId = 0u;
    cmd.common.scanPriority = kWmiScanPriorityLow;
    cmd.common.notifyScanEvents = kWmiScanEvStarted | kWmiScanEvCompleted |
                                  kWmiScanEvBssChan | kWmiScanEvForeignChan |
                                  kWmiScanEvDequeued | kWmiScanEvStartFailed |
                                  kWmiScanEvForeignChanExit;
    if (connected) {
        cmd.common.dwellTimeActive = 25u;
        cmd.common.dwellTimePassive = 60u;
        cmd.common.minRestTime = 50u;
        cmd.common.maxRestTime = 200u;
        cmd.numProbes = 1u;
    } else {
        cmd.common.dwellTimeActive = 40u;
        cmd.common.dwellTimePassive = 120u;
        cmd.common.minRestTime = 50u;
        cmd.common.maxRestTime = 500u;
        cmd.numProbes = 2u;
    }
    cmd.common.repeatProbeTime = 20u;
    cmd.common.probeSpacingTime = 5u;
    cmd.common.maxScanTime = 10000u;
    cmd.common.probeDelay = 5u;
    cmd.common.scanCtrlFlags = kWmiScanCtrlChanStatEv | kWmiScanCtrlAddCckRates |
                               kWmiScanCtrlAddOfdmRates | kWmiScanCtrlAddBcastProbeReq |
                               kWmiScanCtrlContinueOnError;
    cmd.numChannels = nChans;
    cmd.numBssids = 1u;
    cmd.numSsids = numSsids;
    memcpy(p, &cmd, sizeof(cmd)); p += sizeof(cmd);

    p = putTlvHdr(p, kWmiTagArrayUint32, static_cast<uint16_t>(nChans * 4u));
    for (uint32_t i = 0; i < nChans; ++i) { wrLe32(p, chans[i]); p += 4u; }

    p = putTlvHdr(p, kWmiTagArrayFixedStruct, static_cast<uint16_t>(numSsids * sizeof(WmiSsid)));
    if (numSsids == 2u) {
        WmiSsid target = {};
        target.ssidLen = ssidLen;
        memcpy(target.ssid, ssid, ssidLen);
        memcpy(p, &target, sizeof(target)); p += sizeof(target);
    }
    WmiSsid wild = {};
    memcpy(p, &wild, sizeof(wild)); p += sizeof(wild);

    p = putTlvHdr(p, kWmiTagArrayFixedStruct, sizeof(WmiMacAddr));
    WmiMacAddr bcast = {};
    memset(bcast.addr, 0xff, 6u);
    memcpy(p, &bcast, sizeof(bcast)); p += sizeof(bcast);

    p = putTlvHdr(p, kWmiTagArrayByte, 0u);

    s->scanStarted = false;
    s->scanCompleted = false;
    s->scanFailed = false;
    s->scanInProgress = true;
    s->scanStartedMs = nowMs();
    if (s->staState == NW_STA_IDLE) setStaState(s, NW_STA_SCANNING);
    if (!htcSendWmi(s, kWmiTlvStartScanCmdId, buf, static_cast<uint32_t>(p - buf))) {
        s->scanInProgress = false;
        if (s->staState == NW_STA_SCANNING) setStaState(s, s->vdevUp ? NW_STA_UP : NW_STA_IDLE);
        if (s->eventsRegistered && s->events.on_scan_done) s->events.on_scan_done();
        return false;
    }
    return true;
}

static bool sendWmiPeerCreate(WifiWmiState *s, const uint8_t bssid[6]) {
    uint8_t buf[32] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagPeerCreateCmd, sizeof(WmiTlvPeerCreateCmd));
    WmiTlvPeerCreateCmd cmd = {};
    cmd.vdevId = 0u;
    memcpy(cmd.peerAddr.addr, bssid, 6u);
    cmd.peerType = 0u;  // WMI_PEER_TYPE_DEFAULT
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvPeerCreateCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiPeerDelete(WifiWmiState *s, const uint8_t bssid[6]) {
    uint8_t buf[32] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagPeerDeleteCmd, sizeof(WmiPeerDeleteCmd));
    WmiPeerDeleteCmd cmd = {};
    cmd.vdevId = 0u;
    memcpy(cmd.peerMacaddr.addr, bssid, 6u);
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvPeerDeleteCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiPeerFlushTids(WifiWmiState *s, const uint8_t bssid[6], uint32_t tidBitmap) {
    uint8_t buf[32] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagPeerFlushTidsCmd, sizeof(WmiPeerFlushTidsCmd));
    WmiPeerFlushTidsCmd cmd = {};
    cmd.vdevId = 0u;
    memcpy(cmd.peerMacaddr.addr, bssid, 6u);
    cmd.peerTidBitmap = tidBitmap;
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvPeerFlushTidsCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiPeerSetParam(WifiWmiState *s, const uint8_t bssid[6], uint32_t paramId, uint32_t val) {
    uint8_t buf[48] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagPeerSetParamCmd, sizeof(WmiPeerSetParamCmd));
    WmiPeerSetParamCmd cmd = {};
    cmd.vdevId = 0u;
    memcpy(cmd.peerMacaddr.addr, bssid, 6u);
    cmd.paramId = paramId;
    cmd.paramValue = val;
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvPeerSetParamCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiVdevStart(WifiWmiState *s, uint16_t freqMhz, uint32_t bandCenterFreq1,
                             uint32_t phyMode, uint16_t bcnInt) {
    uint8_t buf[160] = {};
    uint8_t *p = buf;
    p = putTlvHdr(p, kWmiTagVdevStartReqCmd, sizeof(WmiTlvVdevStartCmd));
    WmiTlvVdevStartCmd cmd = {};
    cmd.vdevId = 0u;
    cmd.bcnIntval = bcnInt ? bcnInt : 100u;
    cmd.dtimPeriod = 1u;
    // STA VDEV_START leaves cmd.ssid zeroed (ssidLen = 0), matching ath10k/mac.c:1524-1545.
    memcpy(p, &cmd, sizeof(cmd)); p += sizeof(cmd);

    p = putTlvHdr(p, kWmiTagChannel, sizeof(WmiChannel));
    WmiChannel ch = {};
    ch.mhz = freqMhz;
    ch.bandCenterFreq1 = bandCenterFreq1 ? bandCenterFreq1 : freqMhz;
    ch.flags = (phyMode & 0x3fu);
    ch.reginfo0 = (40u << 8) | (40u << 16);
    ch.reginfo1 = (40u << 8);
    memcpy(p, &ch, sizeof(ch)); p += sizeof(ch);

    p = putTlvHdr(p, kWmiTagArrayStruct, 0u);

    s->vdevStartRespReady = false;
    s->vdevStartRespStatus = 0xffffffffu;
    return htcSendWmi(s, kWmiTlvVdevStartReqCmdId, buf, static_cast<uint32_t>(p - buf));
}

static bool sendWmiVdevUp(WifiWmiState *s, uint16_t aid, const uint8_t bssid[6]) {
    uint8_t buf[32] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagVdevUpCmd, sizeof(WmiVdevUpCmd));
    WmiVdevUpCmd cmd = {};
    cmd.vdevId = 0u;
    cmd.vdevAssocId = aid;
    memcpy(cmd.vdevBssid.addr, bssid, 6u);
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvVdevUpCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiVdevDown(WifiWmiState *s) {
    uint8_t buf[16] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagVdevDownCmd, sizeof(WmiVdevSimpleCmd));
    WmiVdevSimpleCmd cmd = {0u};
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvVdevDownCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiVdevStop(WifiWmiState *s) {
    uint8_t buf[16] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagVdevStopCmd, sizeof(WmiVdevSimpleCmd));
    WmiVdevSimpleCmd cmd = {0u};
    memcpy(p, &cmd, sizeof(cmd));
    return htcSendWmi(s, kWmiTlvVdevStopCmdId, buf, static_cast<uint32_t>(4u + sizeof(cmd)));
}

static bool sendWmiPeerAssoc(WifiWmiState *s, const ScanApEntry &ap, uint16_t aid,
                             uint32_t phyMode, bool isSecured) {
    uint8_t legacyRates[16];
    uint32_t numLegacy = 0u;
    if (ap.numRates > 0u) {
        numLegacy = ap.numRates;
        memcpy(legacyRates, ap.rates, numLegacy);
    } else if (ap.freqMhz >= 5000u) {
        static const uint8_t r5[8] = {12, 18, 24, 36, 48, 72, 96, 108};
        numLegacy = 8u; memcpy(legacyRates, r5, 8u);
    } else {
        static const uint8_t r2[12] = {2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108};
        numLegacy = 12u; memcpy(legacyRates, r2, 12u);
    }

    uint8_t htRates[16];
    uint32_t numHt = 0u;
    const uint32_t nss = (s->numRfChains >= 2u) ? 2u : 1u;
    if (ap.hasHt) {
        numHt = (nss >= 2u) ? 16u : 8u;
        for (uint32_t i = 0; i < numHt; ++i) htRates[i] = static_cast<uint8_t>(i);
    }

    const uint32_t legAligned = (numLegacy + 3u) & ~3u;
    const uint32_t htAligned = (numHt + 3u) & ~3u;
    uint8_t *buf = s->payloadScratch;
    zeroMem(buf, 256u);
    uint8_t *p = buf;

    const bool isVht = ap.hasVht && ap.freqMhz >= 5000u &&
                       (phyMode == kWmiPhyMode11AC_VHT20 ||
                        phyMode == kWmiPhyMode11AC_VHT40 ||
                        phyMode == kWmiPhyMode11AC_VHT80);
    const bool isBw80 = isVht && (phyMode == kWmiPhyMode11AC_VHT80);
    const bool isBw40 = isVht && (phyMode == kWmiPhyMode11AC_VHT40 || phyMode == kWmiPhyMode11AC_VHT80);

    p = putTlvHdr(p, kWmiTagPeerAssocCmd, sizeof(WmiTlvPeerAssocCmd));
    WmiTlvPeerAssocCmd cmd = {};
    memcpy(cmd.macAddr.addr, ap.bssid, 6u);
    cmd.vdevId = 0u;
    cmd.newAssoc = 1u;
    cmd.assocId = aid;
    cmd.flags = kWmiPeerFlagAuth |
                ((ap.hasHt || isVht) ? (kWmiPeerFlagQos | kWmiPeerFlagHt) : 0u) |
                (isVht ? (kWmiPeerFlagVht | kWmiPeerFlagLdpc) : 0u) |
                (isBw40 ? kWmiPeerFlag40Mhz : 0u) |
                (isBw80 ? kWmiPeerFlag80Mhz : 0u) |
                (isSecured ? kWmiPeerFlagNeedPtk4Way : 0u);
    cmd.caps = ap.caps;
    cmd.listenIntval = 1u;
    if (ap.hasHt || isVht) {
        cmd.htCaps = isBw40 ? 0x0853u : 0x0013u;  // ENABLED | HT20_SGI | RX_STBC | (LDPC | HT40_SGI)
        cmd.maxMpdu = 65535u;
        cmd.mpduDensity = 4u;
        cmd.rateCaps = kWmiRcHtFlag | kWmiRcSgiFlag |
                       (isBw40 ? kWmiRcCw40Flag : 0u) |
                       ((nss >= 2u) ? kWmiRcDsFlag : 0u);
    }
    cmd.nss = nss;
    if (isVht) {
        // Intersect with WCN3990 2x2 VHT80 capabilities (7991B MPDU, RX LDPC, SGI80, TX/RX STBC, AMPDU exp 7)
        constexpr uint32_t kStaVhtCaps = 0x038001b1u;
        cmd.vhtCaps = ap.vhtCaps ? ap.vhtCaps : kStaVhtCaps;
        const uint32_t ampduExp = (cmd.vhtCaps >> 23) & 7u;
        const uint32_t vhtMaxMpdu = (1u << (13u + ampduExp)) - 1u;
        if (vhtMaxMpdu > cmd.maxMpdu) cmd.maxMpdu = vhtMaxMpdu;
    } else {
        cmd.vhtCaps = 0u;
    }
    cmd.phyMode = phyMode;
    cmd.numLegacyRates = numLegacy;
    cmd.numHtRates = numHt;
    memcpy(p, &cmd, sizeof(cmd)); p += sizeof(cmd);

    p = putTlvHdr(p, kWmiTagArrayByte, static_cast<uint16_t>(legAligned));
    memcpy(p, legacyRates, numLegacy); p += legAligned;

    p = putTlvHdr(p, kWmiTagArrayByte, static_cast<uint16_t>(htAligned));
    if (numHt > 0u) memcpy(p, htRates, numHt);
    p += htAligned;

    p = putTlvHdr(p, kWmiTagVhtRateSet, sizeof(WmiVhtRateSet));
    WmiVhtRateSet vht = {0u, 0xffffu, 0u, 0xffffu};
    if (isVht) {
        const uint32_t mcsMap = (nss >= 2u) ? 0xfffau : 0xfffcu;
        const uint32_t maxRate = (nss >= 2u) ? 780u : 390u;
        vht.rxMaxRate = maxRate;
        vht.rxMcsSet = mcsMap;
        vht.txMaxRate = maxRate;
        vht.txMcsSet = mcsMap;
    }
    memcpy(p, &vht, sizeof(vht)); p += sizeof(vht);

    return htcSendWmi(s, kWmiTlvPeerAssocCmdId, buf, static_cast<uint32_t>(p - buf));
}

static bool sendWmiVdevInstallKey(WifiWmiState *s, const uint8_t bssid[6], uint32_t keyIdx,
                                  uint32_t keyFlags, uint32_t cipher, const uint8_t *key, uint32_t keyLen) {
    const uint32_t keyAligned = (keyLen + 3u) & ~3u;
    uint8_t buf[192] = {};
    uint8_t *p = buf;
    p = putTlvHdr(p, kWmiTagVdevInstallKeyCmd, sizeof(WmiVdevInstallKeyCmd));
    WmiVdevInstallKeyCmd cmd = {};
    cmd.vdevId = 0u;
    memcpy(cmd.peerMacaddr.addr, bssid, 6u);
    cmd.keyIdx = keyIdx;
    cmd.keyFlags = keyFlags;
    cmd.keyCipher = cipher;
    cmd.keyLen = keyLen;
    if (cipher == kWmiTlvCipherTkip && keyLen == 32u) {
        cmd.keyTxmicLen = 8u;
        cmd.keyRxmicLen = 8u;
    }
    memcpy(p, &cmd, sizeof(cmd)); p += sizeof(cmd);
    p = putTlvHdr(p, kWmiTagArrayByte, static_cast<uint16_t>(keyAligned));
    if (key && keyLen > 0u) memcpy(p, key, keyLen);
    p += keyAligned;

    s->secIndReceived = false;
    return htcSendWmi(s, kWmiTlvVdevInstallKeyCmdId, buf, static_cast<uint32_t>(p - buf));
}

static bool sendMgmtFrame(WifiWmiState *s, const uint8_t *frame, uint32_t len) {
    if (!s->mgmtTxBuf.va || len < 24u || len > 1024u) return false;
    const uint32_t descId = (s->mgmtDescId++) % kMgmtTxSlotCount;
    if ((s->mgmtTxPendingMask & (1u << descId)) != 0u) {
        const uint64_t dl = nowMs() + 200ULL;
        while ((s->mgmtTxPendingMask & (1u << descId)) != 0u && nowMs() < dl) {
            waitAndPump(s, 5u);
        }
    }
    uint8_t *slotVa = s->mgmtTxBuf.va + descId * kMgmtTxSlotBufSize;
    const uint64_t slotPa = s->mgmtTxBuf.pa + descId * kMgmtTxSlotBufSize;
    memcpy(slotVa, frame, len);
    cleanToPoc(slotVa, len);

    // WCN3990 ALWAYS uses WMI_TLV_MGMT_TX_SEND_CMD (0x7008, MGMT_TX_BY_REF).
    // Never fall back to HTT TX_FRM over CE4 (crashes WCN3990 firmware).
    const uint32_t rawCopy = (len <= 64u) ? len : 64u;
    const uint32_t copyAligned = (rawCopy + 3u) & ~3u;
    uint8_t buf[128] = {};
    uint8_t *p = putTlvHdr(buf, kWmiTagMgmtTxCmd, sizeof(WmiTlvMgmtTxCmd));
    WmiTlvMgmtTxCmd cmd = {};
    cmd.vdevId = 0u;
    cmd.descId = descId;
    cmd.chanfreq = 0u;
    cmd.paddr = slotPa;
    cmd.frameLen = len;
    cmd.bufLen = copyAligned;
    memcpy(p, &cmd, sizeof(cmd)); p += sizeof(cmd);
    p = putTlvHdr(p, kWmiTagArrayByte, static_cast<uint16_t>(copyAligned));
    memcpy(p, frame, rawCopy); p += copyAligned;
    s->mgmtTxPendingMask |= (1u << descId);
    IOLog("NabuWifiWmi: MGMT_TX desc=%u ftype=0x%02x len=%u\n",
          descId, static_cast<unsigned>(frame[0] & 0xfcu), len);
    if (!htcSendWmi(s, kWmiTlvMgmtTxSendCmdId, buf, static_cast<uint32_t>(p - buf))) {
        s->mgmtTxPendingMask &= ~(1u << descId);
        return false;
    }
    return true;
}

static inline bool disconnectRequested(const WifiWmiState *s) {
    return __atomic_load_n(&s->reqDisconnect, __ATOMIC_ACQUIRE) ||
           !__atomic_load_n(&s->powerOn, __ATOMIC_ACQUIRE);
}

// ---- Station Disconnect & Connect State Machines ----
static void doDisconnect(WifiWmiState *s, bool notifyLost, int reason) {
    const bool hadActive = s->vdevUp || s->vdevStarted || s->peerCreated;
    // 1. Best-effort Deauth ONLY if NW_STA_UP
    if (s->staState == NW_STA_UP) {
        uint8_t deauth[26] = {};
        deauth[0] = 0xc0u;
        memcpy(deauth + 4u, s->assocBssid, 6u);
        memcpy(deauth + 10u, s->macAddr, 6u);
        memcpy(deauth + 16u, s->assocBssid, 6u);
        wrLe16(deauth + 22u, static_cast<uint16_t>((++s->mgmtSeqNum) << 4));
        wrLe16(deauth + 24u, 3u);  // Deauth leaving BSS
        sendMgmtFrame(s, deauth, sizeof(deauth));
    }
    // 2. Drain pending MGMT_TX completions (up to 500ms) BEFORE VDEV_DOWN / PEER_DELETE
    if (s->mgmtTxPendingMask != 0u) {
        const uint64_t dl = nowMs() + 500ULL;
        while (s->mgmtTxPendingMask != 0u && nowMs() < dl) {
            waitAndPump(s, 10u);
        }
    }
    // 3. VDEV_DOWN (if UP)
    const bool didVdevDown = s->vdevUp;
    if (s->vdevUp) {
        sendWmiVdevDown(s);
        s->vdevUp = false;
    }
    // 4. PEER_FLUSH_TIDS + PEER_DELETE (wait up to 3000ms for HTT_PEER_UNMAP + sync PEER_DELETE_RESP)
    bool didPeerFlush = false;
    bool didPeerDelete = false;
    if (s->peerCreated) {
        didPeerFlush = sendWmiPeerFlushTids(s, s->assocBssid, ~(1u << 17));
        s->peerUnmapped = false;
        s->peerDeleteRespReady = false;
        const bool ok = sendWmiPeerDelete(s, s->assocBssid);
        didPeerDelete = ok;
        s->peerCreated = false;
        if (ok) {
            const uint64_t dl = nowMs() + 3000ULL;
            while (!(s->peerUnmapped && (!s->hasSyncDeleteCmds || s->peerDeleteRespReady)) &&
                   nowMs() < dl) {
                waitAndPump(s, 10u);
            }
        }
    }
    // 5. VDEV_STOP (wait up to 1000ms for WMI_VDEV_STOPPED_EVENT)
    bool didVdevStop = false;
    if (s->vdevStarted) {
        s->vdevStoppedReady = false;
        const bool ok = sendWmiVdevStop(s);
        didVdevStop = ok;
        s->vdevStarted = false;
        if (ok) {
            const uint64_t dl = nowMs() + 1000ULL;
            while (!s->vdevStoppedReady && nowMs() < dl) {
                waitAndPump(s, 10u);
            }
        }
    }
    if (hadActive) {
        IOLog("NabuWifiWmi: disconnect teardown vdevDown=%u peerFlush=%u peerDelete=%u(unmap=%u resp=%u) vdevStop=%u(stopped=%u) mgmtPend=0x%x\n",
              didVdevDown ? 1u : 0u, didPeerFlush ? 1u : 0u, didPeerDelete ? 1u : 0u,
              s->peerUnmapped ? 1u : 0u, s->peerDeleteRespReady ? 1u : 0u,
              didVdevStop ? 1u : 0u, s->vdevStoppedReady ? 1u : 0u, s->mgmtTxPendingMask);
        waitAndPump(s, 20u);
    }

    IOLockLock(s->apiLock);
    s->staState = s->powerOn ? NW_STA_IDLE : NW_STA_OFF;
    s->assocAid = 0u;
    s->assocSsidLen = 0u;
    s->assocFreqMhz = 0u;
    s->assocRssiDbm = 0;
    s->assocTxRate100k = 0u;
    s->assocMcs = 0u;
    s->ptkInstalled = false;
    s->pendingGtkRekey = false;
    s->teardownPending = false;
    s->reqDisconnect = false;
    s->txHead = s->txTail = 0u;
    memset(s->assocBssid, 0, 6u);
    memset(s->assocSsid, 0, sizeof(s->assocSsid));
    nabu_wpa2::secureZero(s->pmk, sizeof(s->pmk));
    nabu_wpa2::secureZero(s->ptk, sizeof(s->ptk));
    nabu_wpa2::secureZero(s->gtk, sizeof(s->gtk));
    nabu_wpa2::secureZero(s->rekeyGtk, sizeof(s->rekeyGtk));
    IOLockUnlock(s->apiLock);

    if (notifyLost && s->eventsRegistered && s->events.on_link_lost) {
        s->events.on_link_lost(reason);
    }
}

static int doConnect(WifiWmiState *s, const PendingConnectReq &req) {
    // 0. Tear down any previous association and stop any active scan first.
    if (s->vdevUp || s->vdevStarted || s->peerCreated) {
        doDisconnect(s, false, 0);
    }
    if (s->scanInProgress) {
        sendWmiStopScan(s);
    }
    if (disconnectRequested(s)) return NW_RES_FAILED;

    // 1. Find target BSS in cache (exact BSSID if given, else strongest RSSI matching SSID).
    ScanApEntry target = {};
    bool found = false;
    IOLockLock(s->apiLock);
    int bestRssi = -200;
    for (uint32_t i = 0; i < s->apCount; ++i) {
        const ScanApEntry &ap = s->aps[i];
        if (req.hasBssid && memcmp(ap.bssid, req.bssid, 6u) != 0) continue;
        if (ap.ssidLen == req.ssidLen && memcmp(ap.ssid, req.ssid, req.ssidLen) == 0) {
            if (!found || ap.rssiDbm > bestRssi) {
                target = ap;
                bestRssi = ap.rssiDbm;
                found = true;
            }
        }
    }
    IOLockUnlock(s->apiLock);
    if (!found) {
        IOLog("NabuWifiWmi: connect failed — SSID \"%.*s\" not in BSS cache (%u APs)\n",
              req.ssidLen, reinterpret_cast<const char *>(req.ssid), s->apCount);
        if (req.hasBssid) {
            IOLockLock(s->apiLock);
            s->staState = NW_STA_AUTH;
            memcpy(s->assocBssid, req.bssid, 6u);
            IOLockUnlock(s->apiLock);
        }
        return NW_RES_FAILED;
    }

    const bool isSecured = (req.passLen > 0u);
    const bool is2x2 = (s->numRfChains >= 2u);
    uint32_t phyMode = (target.freqMhz >= 5000u)
                           ? (target.hasHt ? kWmiPhyMode11NA_HT20 : kWmiPhyMode11A)
                           : (target.hasHt ? kWmiPhyMode11NG_HT20 : kWmiPhyMode11G);
    uint32_t bandCenterFreq1 = target.freqMhz;
    uint8_t bwCode = NW_BW_20;
    uint8_t nwPhyMode = target.hasHt ? NW_PHY_11N : (target.freqMhz >= 5000u ? NW_PHY_11A : NW_PHY_11G);
    uint32_t txRate100k = target.hasHt ? (is2x2 ? 1444u : 722u) : 540u;
    uint32_t mcs = target.hasHt ? 7u : 0u;

    if (target.freqMhz >= 5000u && target.hasVht) {
        bool vhtSelected = false;
        if (target.hasVhtOp && target.vhtChanWidth >= 1u &&
            target.vhtCenterSeg0 >= 36u && target.vhtCenterSeg0 <= 165u) {
            const uint32_t cf1 = 5000u + static_cast<uint32_t>(target.vhtCenterSeg0) * 5u;
            const uint32_t diff = (cf1 > target.freqMhz) ? (cf1 - target.freqMhz) : (target.freqMhz - cf1);
            if ((diff == 10u || diff == 30u) && cf1 >= 5170u && cf1 <= 5835u) {
                bandCenterFreq1 = cf1;
                phyMode = kWmiPhyMode11AC_VHT80;
                bwCode = NW_BW_80;
                nwPhyMode = NW_PHY_11AC;
                txRate100k = is2x2 ? 8667u : 4333u;
                mcs = 9u;
                vhtSelected = true;
            }
        }
        if (!vhtSelected && (target.htSecChanOffset == 1u || target.htSecChanOffset == 3u)) {
            const uint32_t cf1 = (target.htSecChanOffset == 1u)
                                     ? (static_cast<uint32_t>(target.freqMhz) + 10u)
                                     : (static_cast<uint32_t>(target.freqMhz) - 10u);
            if (cf1 >= 5170u && cf1 <= 5835u) {
                bandCenterFreq1 = cf1;
                phyMode = kWmiPhyMode11AC_VHT40;
                bwCode = NW_BW_40;
                nwPhyMode = NW_PHY_11AC;
                txRate100k = is2x2 ? 4000u : 2000u;
                mcs = 9u;
                vhtSelected = true;
            }
        }
        if (!vhtSelected) {
            bandCenterFreq1 = target.freqMhz;
            phyMode = kWmiPhyMode11AC_VHT20;
            bwCode = NW_BW_20;
            nwPhyMode = NW_PHY_11AC;
            txRate100k = is2x2 ? 1733u : 867u;
            mcs = 8u;
        }
    }

    IOLockLock(s->apiLock);
    s->staState = NW_STA_AUTH;
    memcpy(s->assocBssid, target.bssid, 6u);
    memcpy(s->assocSsid, target.ssid, target.ssidLen);
    s->assocSsidLen = target.ssidLen;
    s->assocFreqMhz = target.freqMhz;
    s->assocRssiDbm = target.rssiDbm;
    s->assocIsQos = target.hasHt || (nwPhyMode == NW_PHY_11AC);
    s->assocIsSecured = isSecured;
    s->assocBwCode = bwCode;
    s->assocPhyMode = nwPhyMode;
    s->assocTxRate100k = txRate100k;
    s->assocMcs = mcs;
    IOLockUnlock(s->apiLock);

    IOLog("NabuWifiWmi: connecting to \"%.*s\" (%02x:%02x:%02x:%02x:%02x:%02x) %uMHz cf1=%uMHz phy=%u rssi=%ddBm %s\n",
          target.ssidLen, reinterpret_cast<const char *>(target.ssid),
          target.bssid[0], target.bssid[1], target.bssid[2],
          target.bssid[3], target.bssid[4], target.bssid[5],
          target.freqMhz, bandCenterFreq1, phyMode, target.rssiDbm, isSecured ? "WPA2-PSK" : "Open");

    // 2. WMI_TLV_VDEV_START_REQUEST_CMDID FIRST -> wait for VDEV_START_RESP
    if (!sendWmiVdevStart(s, target.freqMhz, bandCenterFreq1, phyMode, target.beaconInt)) {
        return NW_RES_FAILED;
    }
    {
        const uint64_t deadline = nowMs() + 3000ULL;
        while (!s->vdevStartRespReady && !disconnectRequested(s) && nowMs() < deadline) {
            waitAndPump(s, 10u);
        }
        if (disconnectRequested(s)) {
            s->vdevStarted = !s->vdevStartRespReady || (s->vdevStartRespStatus == 0u);
            IOLog("NabuWifiWmi: connect aborted during VDEV_START\n");
            return NW_RES_FAILED;
        }
        if (!s->vdevStartRespReady || s->vdevStartRespStatus != 0u) {
            IOLog("NabuWifiWmi: VDEV_START failed (ready=%u st=%u)\n",
                  s->vdevStartRespReady ? 1u : 0u, s->vdevStartRespStatus);
            return NW_RES_TIMEOUT;
        }
    }
    s->vdevStarted = true;
    sendWmiStaPowersaveMode(s, 0u, 0u /* DISABLED */);
    const uint32_t mgmtRateCode = (target.freqMhz >= 5000u) ? 0x03u /* 6M OFDM */ : 0x43u /* 1M CCK */;
    sendWmiVdevSetParam(s, 0u, kWmiVdevParamMgmtRate, mgmtRateCode);

    // 3. THEN WMI_TLV_PEER_CREATE_CMDID -> wait up to 3000ms for HTT_T2H_MSG_TYPE_PEER_MAP
    s->peerMapped = false;
    s->peerMapId = kHttInvalidPeerId;
    if (!sendWmiPeerCreate(s, target.bssid)) {
        return NW_RES_FAILED;
    }
    {
        const uint64_t deadline = nowMs() + 3000ULL;
        while (!s->peerMapped && !disconnectRequested(s) && nowMs() < deadline) {
            waitAndPump(s, 10u);
        }
        if (s->peerMapped) {
            s->peerCreated = true;
        }
        if (disconnectRequested(s)) {
            IOLog("NabuWifiWmi: connect aborted during PEER_MAP wait (mapped=%u)\n",
                  s->peerMapped ? 1u : 0u);
            return NW_RES_FAILED;
        }
        if (!s->peerMapped) {
            IOLog("NabuWifiWmi: HTT_PEER_MAP timeout (3000ms), aborting connect without PEER_DELETE\n");
            return NW_RES_TIMEOUT;
        }
    }

    // 4. Send 802.11 Open System Authentication (seq 1) -> wait for AuthResp (seq 2, status 0)
    s->authRespReceived = false;
    s->authRespStatus = 0xffffu;
    uint8_t authFrame[30] = {};
    authFrame[0] = 0xb0u;
    memcpy(authFrame + 4u, target.bssid, 6u);
    memcpy(authFrame + 10u, s->macAddr, 6u);
    memcpy(authFrame + 16u, target.bssid, 6u);
    wrLe16(authFrame + 24u, 0u);  // Open System
    wrLe16(authFrame + 26u, 1u);  // Seq 1
    wrLe16(authFrame + 28u, 0u);  // Status 0
    for (int attempt = 0; attempt < 2 && !s->authRespReceived && !disconnectRequested(s); ++attempt) {
        wrLe16(authFrame + 22u, static_cast<uint16_t>((++s->mgmtSeqNum) << 4));
        sendMgmtFrame(s, authFrame, sizeof(authFrame));
        const uint64_t dl = nowMs() + 1000ULL;
        while (!s->authRespReceived && !disconnectRequested(s) && nowMs() < dl) {
            waitAndPump(s, 10u);
        }
    }
    if (disconnectRequested(s)) {
        IOLog("NabuWifiWmi: connect aborted during 802.11 Auth\n");
        return NW_RES_FAILED;
    }
    if (!s->authRespReceived || s->authRespStatus != 0u) {
        IOLog("NabuWifiWmi: 802.11 Auth failed (rx=%u status=%u)\n",
              s->authRespReceived ? 1u : 0u, s->authRespStatus);
        return s->authRespReceived ? NW_RES_FAILED : NW_RES_TIMEOUT;
    }

    // 5. Build & send 802.11 Association Request -> wait for AssocResp (status 0 + AID)
    setStaState(s, NW_STA_ASSOC);
    uint8_t assoc[256] = {};
    uint8_t *q = assoc;
    q[0] = 0x00u;  // AssocReq
    memcpy(q + 4u, target.bssid, 6u);
    memcpy(q + 10u, s->macAddr, 6u);
    memcpy(q + 16u, target.bssid, 6u);
    wrLe16(q + 24u, isSecured ? 0x0431u : 0x0421u);  // ESS | ShortPreamble | ShortSlot | (Privacy)
    wrLe16(q + 26u, 1u);  // Listen interval
    q += 28u;
    // SSID IE
    *q++ = 0u; *q++ = target.ssidLen;
    memcpy(q, target.ssid, target.ssidLen); q += target.ssidLen;
    // Supported Rates + Extended Rates
    if (target.freqMhz >= 5000u) {
        static const uint8_t r5[8] = {0x8cu, 0x12u, 0x98u, 0x24u, 0xb0u, 0x48u, 0x60u, 0x6cu};
        *q++ = 1u; *q++ = 8u; memcpy(q, r5, 8u); q += 8u;
    } else {
        static const uint8_t r2a[8] = {0x82u, 0x84u, 0x8bu, 0x96u, 0x0cu, 0x12u, 0x18u, 0x24u};
        static const uint8_t r2b[4] = {0x30u, 0x48u, 0x60u, 0x6cu};
        *q++ = 1u; *q++ = 8u; memcpy(q, r2a, 8u); q += 8u;
        *q++ = 50u; *q++ = 4u; memcpy(q, r2b, 4u); q += 4u;
    }
    // RSN IE (WPA2-PSK CCMP-128)
    if (isSecured) {
        const uint8_t grp = (target.rsnGroupCipher == 2u) ? 2u : 4u;
        const uint8_t rsn[22] = {
            0x30u, 0x14u, 0x01u, 0x00u,
            0x00u, 0x0fu, 0xacu, grp,            // Group cipher (CCMP or TKIP)
            0x01u, 0x00u, 0x00u, 0x0fu, 0xacu, 0x04u,  // 1 Pairwise: CCMP-128
            0x01u, 0x00u, 0x00u, 0x0fu, 0xacu, 0x02u,  // 1 AKM: PSK (SHA-1)
            0x00u, 0x00u,                        // RSN Capabilities
        };
        memcpy(s->rsnIe, rsn, sizeof(rsn));
        memcpy(q, rsn, sizeof(rsn)); q += sizeof(rsn);
    }
    // HT Capabilities + WMM Info Element if AP supports HT
    if (target.hasHt) {
        uint8_t ht[28] = {};
        ht[0] = 45u; ht[1] = 26u;
        const uint16_t htCapInfo = (bwCode >= NW_BW_40) ? 0x016fu : 0x002cu;
        wrLe16(ht + 2u, htCapInfo);  // SGI20 | SMPS dis | (LDPC | 40MHz | SGI40 | RX STBC 1)
        ht[4] = 0x13u;               // Max A-MPDU 64K, spacing 4us
        ht[5] = 0xffu;               // MCS 0..7
        ht[6] = is2x2 ? 0xffu : 0x00u;  // MCS 8..15 if 2x2
        memcpy(q, ht, sizeof(ht)); q += sizeof(ht);

        static const uint8_t wmm[9] = {221u, 7u, 0x00u, 0x50u, 0xf2u, 0x02u, 0x00u, 0x01u, 0x00u};
        memcpy(q, wmm, sizeof(wmm)); q += sizeof(wmm);
    }
    // VHT Capabilities IE (14B: id=191, len=12) on 5 GHz if AP supports VHT
    if (target.freqMhz >= 5000u && target.hasVht) {
        uint8_t vhtIe[14] = {};
        vhtIe[0] = 191u;
        vhtIe[1] = 12u;
        // Max MPDU 7991 (1), RX LDPC (1<<4), SGI80 (1<<5), TX STBC (1<<7), RX STBC 1 (1<<8), Max AMPDU exp 7 (7<<23)
        wrLe32(vhtIe + 2u, 0x038001b1u);
        const uint16_t mcsMap = is2x2 ? 0xfffau : 0xfffcu;  // 2x2 MCS 0-9 (or 1x1)
        const uint16_t maxRate = is2x2 ? 780u : 390u;
        wrLe16(vhtIe + 6u, mcsMap);   // Rx VHT-MCS Map
        wrLe16(vhtIe + 8u, maxRate);  // Rx Highest Supported Long GI Data Rate
        wrLe16(vhtIe + 10u, mcsMap);  // Tx VHT-MCS Map
        wrLe16(vhtIe + 12u, maxRate); // Tx Highest Supported Long GI Data Rate
        memcpy(q, vhtIe, sizeof(vhtIe)); q += sizeof(vhtIe);
    }
    const uint32_t assocLen = static_cast<uint32_t>(q - assoc);

    s->assocRespReceived = false;
    s->assocRespStatus = 0xffffu;
    s->assocRespAid = 0u;
    for (int attempt = 0; attempt < 2 && !s->assocRespReceived && !disconnectRequested(s); ++attempt) {
        wrLe16(assoc + 22u, static_cast<uint16_t>((++s->mgmtSeqNum) << 4));
        sendMgmtFrame(s, assoc, assocLen);
        const uint64_t dl = nowMs() + 1000ULL;
        while (!s->assocRespReceived && !disconnectRequested(s) && nowMs() < dl) {
            waitAndPump(s, 10u);
        }
    }
    if (disconnectRequested(s)) {
        IOLog("NabuWifiWmi: connect aborted during 802.11 Assoc\n");
        return NW_RES_FAILED;
    }
    if (!s->assocRespReceived || s->assocRespStatus != 0u) {
        IOLog("NabuWifiWmi: 802.11 Assoc failed (rx=%u status=%u)\n",
              s->assocRespReceived ? 1u : 0u, s->assocRespStatus);
        return s->assocRespReceived ? NW_RES_FAILED : NW_RES_TIMEOUT;
    }
    s->assocAid = s->assocRespAid ? s->assocRespAid : 1u;

    // 6. WMI_TLV_PEER_ASSOC_CMDID (wait up to 1000ms for PEER_ASSOC_CONF if supported)
    s->peerAssocConfReady = false;
    if (!sendWmiPeerAssoc(s, target, s->assocAid, phyMode, isSecured)) {
        return NW_RES_FAILED;
    }
    if (s->hasPeerAssocConf) {
        const uint64_t deadline = nowMs() + 1000ULL;
        while (!s->peerAssocConfReady && !disconnectRequested(s) && nowMs() < deadline) {
            waitAndPump(s, 10u);
        }
        if (disconnectRequested(s)) {
            IOLog("NabuWifiWmi: connect aborted during PEER_ASSOC_CONF wait\n");
            return NW_RES_FAILED;
        }
        if (!s->peerAssocConfReady) {
            IOLog("NabuWifiWmi: PEER_ASSOC_CONF not received within 1000ms, continuing\n");
        }
    }

    // 7. WMI_TLV_VDEV_UP_CMDID + WMI_PEER_SET_PARAM(WMI_PEER_DUMMY_VAR, 1) (ath10k/mac.c:3179)
    if (!sendWmiVdevUp(s, s->assocAid, target.bssid)) {
        return NW_RES_FAILED;
    }
    s->vdevUp = true;
    sendWmiPeerSetParam(s, target.bssid, kWmiPeerParamDummyVar, 1u);

    // 8. Open: authorize peer immediately; WPA2-PSK: 4-way EAPOL, install PTK+GTK, authorize peer
    if (!isSecured) {
        sendWmiPeerSetParam(s, target.bssid, kWmiPeerParamAuthorize, 1u);
    } else {
        s->keysRxLogCount = 0u;
        setStaState(s, NW_STA_KEYS);
        if (!nabu_wpa2::decodeHexPmk(req.pass, req.passLen, s->pmk)) {
            nabu_wpa2::pbkdf2Sha1Pmk(reinterpret_cast<const uint8_t *>(req.pass), req.passLen,
                                     target.ssid, target.ssidLen, s->pmk);
        }
        s->eapolM1Got = false;
        s->eapolM3Got = false;
        s->eapolBadMic = false;
        s->ptkInstalled = false;
        s->gtkLen = 0u;

        const uint64_t hsDeadline = nowMs() + 8000ULL;
        while (!s->eapolM3Got && !s->eapolBadMic && !disconnectRequested(s) && nowMs() < hsDeadline) {
            waitAndPump(s, 10u);
        }
        if (disconnectRequested(s)) {
            IOLog("NabuWifiWmi: connect aborted during WPA2 4-way handshake\n");
            return NW_RES_FAILED;
        }
        if (s->eapolBadMic) {
            return NW_RES_BAD_KEY;
        }
        if (!s->eapolM3Got) {
            IOLog("NabuWifiWmi: WPA2 4-way handshake TIMEOUT (m1=%u m3=%u)\n",
                  s->eapolM1Got ? 1u : 0u, s->eapolM3Got ? 1u : 0u);
            return NW_RES_TIMEOUT;
        }
        // Let M4 finish transmitting unencrypted before installing PTK!
        waitAndPump(s, 40u);
        if (disconnectRequested(s)) return NW_RES_FAILED;

        // Install PTK (pairwise key_idx=0, CCMP-128)
        if (!sendWmiVdevInstallKey(s, target.bssid, 0u, kWmiKeyPairwise,
                                   kWmiTlvCipherAesCcm, s->ptk + 32u, 16u)) {
            return NW_RES_FAILED;
        }
        {
            const uint64_t dl = nowMs() + 300ULL;
            while (!s->secIndReceived && !disconnectRequested(s) && nowMs() < dl) {
                waitAndPump(s, 10u);
            }
        }
        if (disconnectRequested(s)) return NW_RES_FAILED;
        s->ptkInstalled = true;

        // Install GTK (group key from M3 KDE)
        if (s->gtkLen == 16u || s->gtkLen == 32u) {
            const uint32_t gCipher = (s->gtkLen == 32u) ? kWmiTlvCipherTkip : kWmiTlvCipherAesCcm;
            sendWmiVdevInstallKey(s, target.bssid, s->gtkIdx, kWmiKeyGroup, gCipher, s->gtk, s->gtkLen);
            const uint64_t dl = nowMs() + 300ULL;
            while (!s->secIndReceived && !disconnectRequested(s) && nowMs() < dl) {
                waitAndPump(s, 10u);
            }
        }
        if (disconnectRequested(s)) return NW_RES_FAILED;

        // Authorize peer in WCN3990 firmware
        sendWmiPeerSetParam(s, target.bssid, kWmiPeerParamAuthorize, 1u);
    }

    // 9. Link is UP!
    setStaState(s, NW_STA_UP);
    IOLog("NabuWifiWmi: *** CONNECTED! \"%.*s\" aid=%u %uMHz %s ***\n",
          target.ssidLen, reinterpret_cast<const char *>(target.ssid),
          s->assocAid, target.freqMhz, isSecured ? "WPA2-CCMP" : "Open");
    return NW_RES_OK;
}

static void drainHostTxQueue(WifiWmiState *s) {
    if (s->staState != NW_STA_UP) return;
    while (true) {
        IOLockLock(s->apiLock);
        const bool empty = (s->txTail == s->txHead);
        const uint32_t tail = s->txTail;
        const uint16_t frameLen = empty ? 0u : s->txQueue[tail].len;
        IOLockUnlock(s->apiLock);
        if (empty) break;

        if (!httTxHasFreeSlot(s)) {
            serviceAllCes(s, true);
            if (!httTxHasFreeSlot(s)) break;
        }

        if (frameLen > 0u) {
            if (!httSendEthFrame(s, s->txQueue[tail].data, frameLen, /*noEncrypt=*/false)) {
                break;
            }
        }

        IOLockLock(s->apiLock);
        if (s->txTail == tail && s->txTail != s->txHead) {
            s->txTail = (tail + 1u) & (kTxQueueDepth - 1u);
        }
        IOLockUnlock(s->apiLock);
    }
}

// ---- Dedicated Kernel Thread (`nabu-wifi-wmi`) ----
static void wifiWmiThread(void *arg, wait_result_t) {
    WifiWmiState *s = static_cast<WifiWmiState *>(arg);
    IOLog("NabuWifiWmi: === WCN3990 Stage 3B thread started (Native macOS Wi-Fi) ===\n");

    if (!initCopyEngines(s) || !runHtcHandshake(s)) {
        IOLog("NabuWifiWmi: CE/HTC init FAILED\n");
        return;
    }
    {
        const uint64_t dl = nowMs() + 5000ULL;
        while (!s->svcReadyReceived && nowMs() < dl) waitAndPump(s, 10u);
        if (!s->svcReadyReceived) { IOLog("NabuWifiWmi: SVC_READY timeout\n"); return; }
    }
    if (!sendWmiInit(s)) { IOLog("NabuWifiWmi: sendWmiInit FAILED\n"); return; }
    {
        const uint64_t dl = nowMs() + 5000ULL;
        while (!s->wmiReadyReceived && nowMs() < dl) waitAndPump(s, 10u);
        if (!s->wmiReadyReceived) { IOLog("NabuWifiWmi: WMI_READY timeout\n"); return; }
    }
    if (!runHttSetup(s)) { IOLog("NabuWifiWmi: HTT setup FAILED\n"); return; }

    const uint32_t rfChains = (s->numRfChains >= 1u && s->numRfChains <= 4u) ? s->numRfChains : 2u;
    const uint32_t chainMask = (1u << rfChains) - 1u;
    if (!sendWmiPdevSetParam(s, kWmiPdevParamPmfQos, 1u) ||
        !sendWmiPdevSetParam(s, kWmiPdevParamDynamicBw, 1u) ||
        !sendWmiPdevSetParam(s, kWmiPdevParamTxChainMask, chainMask) ||
        !sendWmiPdevSetParam(s, kWmiPdevParamRxChainMask, chainMask) ||
        !sendWmiPdevSetParam(s, kWmiPdevParamTxpowerLimit2g, 40u) ||
        !sendWmiPdevSetParam(s, kWmiPdevParamTxpowerLimit5g, 40u) ||
        !sendWmiPdevSetParam(s, kWmiPdevParamArpAcOverride, 0u) ||
        !sendWmiPdevSetParam(s, kWmiPdevParamAniEnable, 1u) ||
        !sendWmiPdevSetRegdomain(s) ||
        !sendWmiScanChanList(s) ||
        !sendWmiVdevCreate(s) ||
        !sendWmiStaPowersaveParam(s, 0u, 0u /* RX_WAKE_POLICY */, 0u /* WAKE */) ||
        !sendWmiStaPowersaveParam(s, 0u, 1u /* TX_WAKE_THRESHOLD */, 1u /* ALWAYS */) ||
        !sendWmiStaPowersaveParam(s, 0u, 2u /* PSPOLL_COUNT */, 0u /* NO_MAX */) ||
        !sendWmiVdevSetParam(s, 0u, kWmiVdevParamTxEncapType, kTxEncapNativeWifi) ||
        !sendWmiVdevSetParam(s, 0u, kWmiVdevParamNss, rfChains)) {
        IOLog("NabuWifiWmi: PDEV/VDEV bring-up FAILED\n");
        return;
    }

    s->powerOn = true;
    setStaState(s, NW_STA_IDLE);

    // Attach macOS WifiNet / NabuEthernet en0 IO80211Controller!
    nabu_wifi_net_start(s->macAddr);

    // Run an initial background scan so BSS cache is populated immediately for macOS Menu Bar.
    sendWmiStartScan(s, nullptr, 0u, nullptr, 0u);

    // Main event/control/TX loop
    while (true) {
        serviceAllCes(s, false);

        // Execute queued WPA2 GTK rekey safely on the worker loop (never recursively inside drainRxPipe)
        if (s->pendingGtkRekey) {
            s->pendingGtkRekey = false;
            if (s->staState == NW_STA_UP && s->ptkInstalled &&
                memcmp(s->rekeyBssid, s->assocBssid, 6u) == 0 &&
                (s->rekeyGtkLen == 16u || s->rekeyGtkLen == 32u)) {
                const uint32_t cipher = (s->rekeyGtkLen == 32u) ? kWmiTlvCipherTkip : kWmiTlvCipherAesCcm;
                sendWmiVdevInstallKey(s, s->rekeyBssid, s->rekeyGtkIdx, kWmiKeyGroup,
                                      cipher, s->rekeyGtk, s->rekeyGtkLen);
                uint8_t g2[256];
                const size_t g2Len = nabu_wpa2::buildEapolKeyMsg(
                    g2, sizeof(g2), s->rekeyBssid, s->macAddr,
                    0x0302u,  // ver 2 | Group | MIC | Secure
                    s->rekeyReplay, nullptr, nullptr, 0u, s->ptk);
                if (g2Len > 0u) httSendEthFrame(s, g2, static_cast<uint32_t>(g2Len), /*noEncrypt=*/false);
                IOLog("NabuWifiWmi: WPA2 GTK rekey OK (idx=%u len=%u)\n", s->rekeyGtkIdx, s->rekeyGtkLen);
            }
            nabu_wpa2::secureZero(s->rekeyGtk, sizeof(s->rekeyGtk));
        }

        drainHostTxQueue(s);

        // Scan timeout safeguard (12s)
        if (s->scanInProgress && (nowMs() - s->scanStartedMs) > 12000ULL) {
            IOLog("NabuWifiWmi: scan watchdog timeout (APs=%u)\n", s->apCount);
            sendWmiStopScan(s);
        }

        // Pull pending control commands from WifiNet.cpp
        int powerReq = -1;
        bool discReq = false;
        bool cancelScanDone = false;
        PendingConnectReq connReq = {};
        PendingScanReq scanReq = {};

        IOLockLock(s->apiLock);
        if (s->reqPower >= 0) { powerReq = s->reqPower; s->reqPower = -1; }
        if (s->reqDisconnect) { discReq = true; s->reqDisconnect = false; }
        if (!discReq && s->reqConnect.pending) { connReq = s->reqConnect; s->reqConnect.pending = false; }
        if (!discReq && !connReq.pending && s->reqScan.pending) {
            if (!s->powerOn || powerReq == 0) {
                s->reqScan.pending = false;
                cancelScanDone = true;
            } else if (!s->scanInProgress && (s->staState == NW_STA_IDLE || s->staState == NW_STA_UP)) {
                scanReq = s->reqScan;
                s->reqScan.pending = false;
            }
        }
        IOLockUnlock(s->apiLock);

        bool notifiedScanDone = false;
        if (powerReq >= 0) {
            if (powerReq == 0) {
                if (s->scanInProgress) {
                    sendWmiStopScan(s);
                    notifiedScanDone = true;
                }
                if (s->vdevUp || s->vdevStarted || s->peerCreated) doDisconnect(s, false, 0);
                IOLockLock(s->apiLock);
                if (!s->powerOn) s->staState = NW_STA_OFF;
                else if (s->staState == NW_STA_OFF || (s->staState == NW_STA_SCANNING && !s->scanInProgress)) {
                    s->staState = s->vdevUp ? NW_STA_UP : NW_STA_IDLE;
                }
                IOLockUnlock(s->apiLock);
            } else {
                IOLockLock(s->apiLock);
                if (s->powerOn && (s->staState == NW_STA_OFF || (s->staState == NW_STA_SCANNING && !s->scanInProgress))) {
                    s->staState = s->vdevUp ? NW_STA_UP : NW_STA_IDLE;
                }
                IOLockUnlock(s->apiLock);
            }
        }
        if (cancelScanDone && !notifiedScanDone) {
            if (s->eventsRegistered && s->events.on_scan_done) s->events.on_scan_done();
        }
        if (discReq) {
            const bool wasUp = (s->staState == NW_STA_UP) && !s->teardownPending;
            doDisconnect(s, wasUp, 3);
        }
        if (connReq.pending && s->powerOn) {
            const int rc = doConnect(s, connReq);
            nabu_wpa2::secureZero(&connReq, sizeof(connReq));
            // Notify macOS BEFORE doDisconnect() clears s->assocBssid so assoc_event27 gets the real target BSSID.
            if (s->eventsRegistered && s->events.on_connect_done) {
                s->events.on_connect_done(rc);
            }
            if (rc == NW_RES_OK && s->eventsRegistered && s->events.on_link_update) {
                nw_wifi_status st = {};
                IOLockLock(s->apiLock);
                fillStatusLocked(s, &st);
                IOLockUnlock(s->apiLock);
                s->events.on_link_update(&st);
            }
            if (rc != NW_RES_OK &&
                (s->vdevUp || s->vdevStarted || s->peerCreated || s->staState >= NW_STA_AUTH)) {
                doDisconnect(s, false, 0);
            }
        }
        if (scanReq.pending) {
            if (s->powerOn && !s->scanInProgress &&
                (s->staState == NW_STA_IDLE || s->staState == NW_STA_UP)) {
                sendWmiStartScan(s, scanReq.ssidLen ? scanReq.ssid : nullptr,
                                 scanReq.ssidLen, scanReq.freqCount ? scanReq.freqs : nullptr,
                                 scanReq.freqCount);
            } else {
                if (s->eventsRegistered && s->events.on_scan_done) s->events.on_scan_done();
            }
        }

        // Wait briefly for CE interrupts or host wakeups
        bool hasWork = false;
        IOLockLock(s->apiLock);
        const bool hasTxWork = (s->staState == NW_STA_UP) && (s->txHead != s->txTail) && httTxHasFreeSlot(s);
        hasWork = hasTxWork || s->pendingGtkRekey || s->reqDisconnect || s->reqConnect.pending ||
                  (s->reqScan.pending && (!s->powerOn || (!s->scanInProgress && (s->staState == NW_STA_IDLE || s->staState == NW_STA_UP)))) ||
                  (s->reqPower >= 0);
        IOLockUnlock(s->apiLock);
        if (!hasWork) {
            waitAndPump(s, s->staState == NW_STA_UP ? 5u : 50u);
        }
    }
}

}  // namespace

// ---- Exported C ABI (nw_abi.h + NabuWifiWmi.h) ----
extern "C" {

void nabu_wifi_wake(void) {
    WifiWmiState *s = gWmi;
    if (!s) return;
    __atomic_fetch_or(&s->pendingCeMask, kHostWakeBit, __ATOMIC_RELEASE);
    thread_wakeup(reinterpret_cast<event_t>(&s->pendingCeMask));
}

void nw_wifi_set_events(const struct nw_wifi_events *events) {
    WifiWmiState *s = gWmi;
    if (!s || !events) return;
    IOLockLock(s->apiLock);
    s->events = *events;
    s->eventsRegistered = true;
    IOLockUnlock(s->apiLock);
}

int nw_wifi_power(int on) {
    WifiWmiState *s = gWmi;
    if (!s) return -1;
    IOLockLock(s->apiLock);
    if (on != 0) {
        s->powerOn = true;
        if (s->staState == NW_STA_OFF || (s->staState == NW_STA_SCANNING && !s->scanInProgress)) {
            s->staState = s->vdevUp ? NW_STA_UP : NW_STA_IDLE;
        }
        if (!s->vdevUp && !s->vdevStarted && !s->peerCreated) {
            s->reqDisconnect = false;
            s->teardownPending = false;
        }
        s->reqPower = 1;
    } else {
        s->powerOn = false;
        s->reqScan.pending = false;
        s->reqConnect.pending = false;
        if (!s->vdevUp && !s->vdevStarted && !s->peerCreated) {
            s->staState = NW_STA_OFF;
        }
        s->reqPower = 0;
    }
    IOLockUnlock(s->apiLock);
    nabu_wifi_wake();
    return 0;
}

int nw_wifi_scan_frequencies(const uint8_t *ssid, size_t ssid_len, const uint32_t *mhz, size_t count) {
    WifiWmiState *s = gWmi;
    if (!s) return -1;
    IOLockLock(s->apiLock);
    if (!s->powerOn) {
        IOLockUnlock(s->apiLock);
        return -1;
    }
    const uint8_t newSsidLen = (ssid && ssid_len > 0u && ssid_len <= 32u) ? static_cast<uint8_t>(ssid_len) : 0u;
    const bool hasFreqs = (mhz != nullptr && count > 0u);
    if (s->reqScan.pending) {
        // Merge (union) frequency lists so a rapid 5 GHz batch is never dropped by an earlier 2.4 GHz batch.
        if (newSsidLen > 0u) {
            s->reqScan.ssidLen = newSsidLen;
            memcpy(s->reqScan.ssid, ssid, newSsidLen);
        }
        if (!hasFreqs) {
            s->reqScan.freqCount = 0u;  // Wildcard covers all bands.
        } else if (s->reqScan.freqCount > 0u) {
            for (size_t i = 0; i < count && s->reqScan.freqCount < NW_WIFI_SCAN_FREQUENCIES_MAX; ++i) {
                bool dup = false;
                for (uint32_t j = 0; j < s->reqScan.freqCount; ++j) {
                    if (s->reqScan.freqs[j] == mhz[i]) { dup = true; break; }
                }
                if (!dup) s->reqScan.freqs[s->reqScan.freqCount++] = mhz[i];
            }
        }
    } else {
        s->reqScan.pending = true;
        s->reqScan.ssidLen = newSsidLen;
        if (newSsidLen > 0u) memcpy(s->reqScan.ssid, ssid, newSsidLen);
        const size_t n = hasFreqs ? (count < NW_WIFI_SCAN_FREQUENCIES_MAX ? count : NW_WIFI_SCAN_FREQUENCIES_MAX) : 0u;
        s->reqScan.freqCount = static_cast<uint32_t>(n);
        if (n > 0u) memcpy(s->reqScan.freqs, mhz, n * sizeof(uint32_t));
    }
    IOLockUnlock(s->apiLock);
    nabu_wifi_wake();
    return 0;
}

int nw_wifi_scan(const uint8_t *ssid, size_t ssid_len) {
    return nw_wifi_scan_frequencies(ssid, ssid_len, nullptr, 0u);
}

int nw_wifi_bss_count(void) {
    WifiWmiState *s = gWmi;
    if (!s) return 0;
    IOLockLock(s->apiLock);
    const int n = static_cast<int>(s->apCount);
    IOLockUnlock(s->apiLock);
    return n;
}

int nw_wifi_bss_get(int index, struct nw_bss_info *out) {
    WifiWmiState *s = gWmi;
    if (!s || !out || index < 0) return -1;
    IOLockLock(s->apiLock);
    if (static_cast<uint32_t>(index) >= s->apCount) {
        IOLockUnlock(s->apiLock);
        return -1;
    }
    const ScanApEntry &ap = s->aps[index];
    memset(out, 0, sizeof(*out));
    memcpy(out->bssid, ap.bssid, 6u);
    memcpy(out->ssid, ap.ssid, ap.ssidLen);
    out->ssid_len = ap.ssidLen;
    out->freq_mhz = ap.freqMhz;
    out->beacon_int = ap.beaconInt;
    out->caps = ap.caps;
    out->signal_dbm = static_cast<int16_t>(ap.rssiDbm);
    const bool isCurrent = (s->staState == NW_STA_UP && memcmp(ap.bssid, s->assocBssid, 6u) == 0);
    const uint64_t now = nowMs();
    out->age_ms = isCurrent ? 0u : static_cast<uint32_t>(now >= ap.lastSeenMs ? (now - ap.lastSeenMs) : 0ULL);
    out->ie_len = ap.ieLen;
    memcpy(out->ie, ap.ie, ap.ieLen);
    IOLockUnlock(s->apiLock);
    return 0;
}

int nw_wifi_connect(const uint8_t *ssid, size_t ssid_len, const uint8_t *bssid,
                    const char *pass, size_t pass_len) {
    WifiWmiState *s = gWmi;
    if (!s || !ssid || ssid_len == 0u || ssid_len > 32u || pass_len > 64u) return -1;
    IOLockLock(s->apiLock);
    s->reqConnect.pending = true;
    s->reqConnect.ssidLen = static_cast<uint8_t>(ssid_len);
    memcpy(s->reqConnect.ssid, ssid, ssid_len);
    s->reqConnect.hasBssid = (bssid != nullptr);
    if (bssid) memcpy(s->reqConnect.bssid, bssid, 6u);
    s->reqConnect.passLen = (pass && pass_len > 0u) ? static_cast<uint8_t>(pass_len) : 0u;
    if (s->reqConnect.passLen) memcpy(s->reqConnect.pass, pass, s->reqConnect.passLen);
    s->reqConnect.pass[s->reqConnect.passLen] = '\0';
    IOLockUnlock(s->apiLock);
    nabu_wifi_wake();
    return 0;
}

void nw_wifi_disconnect(void) {
    WifiWmiState *s = gWmi;
    if (!s) return;
    IOLockLock(s->apiLock);
    s->reqConnect.pending = false;
    if (!s->vdevUp && !s->vdevStarted && !s->peerCreated && s->staState < NW_STA_AUTH) {
        IOLockUnlock(s->apiLock);
        return;
    }
    s->reqDisconnect = true;
    s->teardownPending = true;
    IOLockUnlock(s->apiLock);
    nabu_wifi_wake();
}

int nw_wifi_teardown_pending(void) {
    WifiWmiState *s = gWmi;
    if (!s) return 0;
    IOLockLock(s->apiLock);
    const int p = s->teardownPending ? 1 : 0;
    IOLockUnlock(s->apiLock);
    return p;
}

void nw_wifi_status_get(struct nw_wifi_status *out) {
    WifiWmiState *s = gWmi;
    if (!out) return;
    if (!s) { memset(out, 0, sizeof(*out)); return; }
    IOLockLock(s->apiLock);
    fillStatusLocked(s, out);
    IOLockUnlock(s->apiLock);
}

void nw_wifi_country_get(char cc[3]) {
    cc[0] = 'U'; cc[1] = 'S'; cc[2] = '\0';
}

int nw_wifi_tx_packet_ex(void *context, size_t length, nw_packet_reader reader,
                         nw_packet_releaser releaser, uint32_t, int *wake_needed) {
    WifiWmiState *s = gWmi;
    if (!s || !reader || length < 14u || length > kTxMaxFrameBytes) return -22;  // -EINVAL
    if (s->staState != NW_STA_UP) return -105;  // -ENOBUFS

    IOLockLock(s->apiLock);
    const uint32_t nextHead = (s->txHead + 1u) & (kTxQueueDepth - 1u);
    if (nextHead == s->txTail) {
        IOLockUnlock(s->apiLock);
        return -105;  // -ENOBUFS
    }
    TxQueueSlot &slot = s->txQueue[s->txHead];
    if (reader(context, 0u, slot.data, length) != 0) {
        IOLockUnlock(s->apiLock);
        return -22;
    }
    slot.len = static_cast<uint16_t>(length);
    s->txHead = nextHead;
    IOLockUnlock(s->apiLock);

    if (releaser) releaser(context);
    if (wake_needed) *wake_needed = 1;
    return 0;
}

void nw_wifi_tx_reasons(char *out, size_t size) {
    WifiWmiState *s = gWmi;
    if (!out || size == 0u) return;
    if (!s) { snprintf(out, size, "uninit"); return; }
    snprintf(out, size, "sent=%u compl=%u drops=%u rxData=%u",
             s->httTxSentFrames, s->httTxCompletedFrames, s->httTxDrops, s->httRxDataFrames);
}

void nw_wifi_buffer_stats_get(struct nw_buffer_stats *out) {
    if (out) memset(out, 0, sizeof(*out));
}

void nw_wifi_buffer_pool_trim(void) {}

void nw_wifi_control_stats_get(struct nw_control_stats *out) {
    if (out) memset(out, 0, sizeof(*out));
}

}  // extern "C"

bool nabu_wifi_wmi_start(void) {
    if (__atomic_exchange_n(&gWmiStarted, 1u, __ATOMIC_ACQ_REL) != 0u) {
        IOLog("NabuWifiWmi: already started\n");
        return true;
    }
    WifiWmiState *s = static_cast<WifiWmiState *>(IOMallocData(sizeof(WifiWmiState)));
    if (!s) {
        __atomic_store_n(&gWmiStarted, 0u, __ATOMIC_RELEASE);
        return false;
    }
    zeroMem(s, sizeof(WifiWmiState));
    s->apiLock = IOLockAlloc();
    s->reqPower = -1;
    if (!s->apiLock) {
        IOFreeData(s, sizeof(WifiWmiState));
        __atomic_store_n(&gWmiStarted, 0u, __ATOMIC_RELEASE);
        return false;
    }
    gWmi = s;

    thread_t th = nullptr;
    if (kernel_thread_start(wifiWmiThread, s, &th) != KERN_SUCCESS) {
        IOLockFree(s->apiLock);
        gWmi = nullptr;
        IOFreeData(s, sizeof(WifiWmiState));
        __atomic_store_n(&gWmiStarted, 0u, __ATOMIC_RELEASE);
        return false;
    }
    thread_deallocate(th);
    IOLog("NabuWifiWmi: spawned nabu-wifi-wmi thread (Stage 3B)\n");
    return true;
}
