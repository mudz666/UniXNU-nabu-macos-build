// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu, SM8150) WCN3990 Wi-Fi Stage 2 — QMI WLFW Cold Boot,
// apps_smmu SID 0x0640/0x0641, PMIC VRM + rfclka2 + QMP qdss Power-On,
// WLAN_CFG + WLAN_MODE(MISSION), and Safe WCN3990 CE0..11 MMIO Verification.
#ifndef NABU_WIFI_WLFW_H
#define NABU_WIFI_WLFW_H

#include <stdint.h>

extern "C" {
#include "QcomQrtr.h"
}

constexpr uint32_t kNabuWlfwClientPort = 0x20u;

struct NabuWlfwHostOps {
    void *ctx;
    QcomQrtr *qrtr;

    // Pump SMP2P + GLINK + QRTR + TFTP + RMTFS in the owner thread (no nested blocking).
    // Returns false if MPSS fatal or WDOG was observed.
    bool (*pumpOnce)(void *ctx, uint32_t waitMs);

    // Returns current pending GLINK TX queue count (for tighter polling while TX is in flight).
    uint32_t (*txPending)(void *ctx);

    // 7-arg QCOM_SCM_MP_ASSIGN (0x42000c16) for a physical region.
    bool (*scmMpAssign)(void *ctx, uint64_t addr, uint64_t size,
                        const uint32_t *srcVmids, uint32_t srcCount,
                        const uint32_t *dstVmids, const uint32_t *dstPerms, uint32_t dstCount,
                        const char *label);

    // Polled SM8150 RSC DRV2 TCS 1 RPMh active request (count <= 4).
    bool (*rpmhSend)(void *ctx, const uint32_t *addrs, const uint32_t *vals,
                     unsigned count, const char *label);

    // Send a single AOSS QMP message via the already-mapped QMP channel.
    bool (*qmpSend)(void *ctx, const char *msg);
};

// QRTR receive callback bound to local client port kNabuWlfwClientPort (service=0).
void nabu_wifi_wlfw_rx(void *context, QcomQrtr *q, uint32_t port, uint32_t node,
                       uint32_t fromPort, const uint8_t *data, uint32_t length);

// Execute full WCN3990 Stage 2 (Phase A cold boot + Phase B SMMU/power/MISSION/MMIO verify).
// Returns true on full Stage 2 success.
bool nabu_wifi_wlfw_run(const NabuWlfwHostOps *ops, uint32_t wlfwNode,
                        uint32_t wlfwPort, uint32_t wlfwInst);

#endif  // NABU_WIFI_WLFW_H
