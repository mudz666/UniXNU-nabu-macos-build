/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Clean C ABI between WifiNet.cpp (macOS Apple80211 / ifnet layer) and NabuWifiWmi.cpp (WCN3990 backend). */
#ifndef NABU_NW_ABI_H
#define NABU_NW_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NW_WIFI_SCAN_FREQUENCIES_MAX 64u
#define NW_BSS_MAX_IE_LEN            1024u

enum nw_sta_state {
    NW_STA_OFF      = 0,
    NW_STA_IDLE     = 1,
    NW_STA_SCANNING = 2,
    NW_STA_AUTH     = 3,
    NW_STA_ASSOC    = 4,
    NW_STA_KEYS     = 5,
    NW_STA_UP       = 6,
};

enum nw_connect_result {
    NW_RES_OK      = 0,
    NW_RES_FAILED  = 1,
    NW_RES_TIMEOUT = 2,
    NW_RES_BAD_KEY = 3,
};

enum nw_phy_mode {
    NW_PHY_UNKNOWN = 0,
    NW_PHY_11A     = 1,
    NW_PHY_11B     = 2,
    NW_PHY_11G     = 3,
    NW_PHY_11N     = 4,
    NW_PHY_11AC    = 5,
    NW_PHY_11AX    = 6,
    NW_PHY_11BE    = 7,
};

enum nw_bw_code {
    NW_BW_UNKNOWN = 0,
    NW_BW_20      = 1,
    NW_BW_40      = 2,
    NW_BW_80      = 3,
    NW_BW_160     = 4,
    NW_BW_320     = 5,
};

#define NW_CSUM_RX_VALID (1u << 0)
#define NW_CSUM_TX_TCP4  (1u << 0)
#define NW_CSUM_TX_UDP4  (1u << 1)
#define NW_CSUM_TX_TCP6  (1u << 2)
#define NW_CSUM_TX_UDP6  (1u << 3)

struct nw_bss_info {
    uint8_t  bssid[6];
    uint8_t  ssid[32];
    uint8_t  ssid_len;
    uint16_t freq_mhz;
    uint16_t beacon_int;
    uint16_t caps;
    int16_t  signal_dbm;
    uint32_t age_ms;
    uint16_t ie_len;
    uint8_t  ie[NW_BSS_MAX_IE_LEN];
};

struct nw_wifi_status {
    uint32_t state;
    uint8_t  bssid[6];
    uint8_t  ssid[32];
    uint8_t  ssid_len;
    uint32_t freq_mhz;
    int32_t  signal_dbm;
    uint32_t tx_rate_100kbps;
    uint32_t mcs;
    uint8_t  phy_mode;
    uint8_t  bw_code;
};

struct nw_buffer_stats {
    uint64_t live_dma;
    uint64_t peak_dma;
    uint64_t dma_allocations;
    uint64_t allocation_failures;
    uint64_t clones;
    uint64_t cow;
    uint64_t expansions;
    uint64_t copied_bytes;
    uint64_t pool_hits;
    uint64_t pool_misses;
    uint64_t pool_cached_bytes;
    uint64_t pool_cached_blocks;
};

struct nw_control_stats {
    uint64_t active_session;
    uint64_t connections;
    uint64_t disconnections;
    uint32_t rx_items;
    uint32_t tx_items;
    uint64_t accepted;
    uint64_t dispatched;
    uint32_t last_operation;
    uint32_t last_status;
};

typedef int (*nw_packet_reader)(void *context, size_t offset, void *destination, size_t length);
typedef void (*nw_packet_releaser)(void *context);

struct nw_wifi_events {
    void (*on_scan_done)(void);
    void (*on_connect_done)(int result);
    void (*on_link_lost)(int reason);
    void (*on_rx)(const uint8_t *eth, size_t length);
    void (*on_rx_flush)(void);
    void (*on_rx_packet)(void *context, size_t length, nw_packet_reader reader);
    void (*on_link_update)(const struct nw_wifi_status *status);
    void (*on_rx_packet_ex)(void *context, size_t length, nw_packet_reader reader, uint32_t csum_flags);
};

void nw_wifi_set_events(const struct nw_wifi_events *events);
int  nw_wifi_power(int on);
int  nw_wifi_scan(const uint8_t *ssid, size_t ssid_len);
int  nw_wifi_scan_frequencies(const uint8_t *ssid, size_t ssid_len, const uint32_t *mhz, size_t count);
int  nw_wifi_bss_count(void);
int  nw_wifi_bss_get(int index, struct nw_bss_info *out);
int  nw_wifi_connect(const uint8_t *ssid, size_t ssid_len, const uint8_t *bssid,
                     const char *pass, size_t pass_len);
void nw_wifi_disconnect(void);
int  nw_wifi_teardown_pending(void);
void nw_wifi_status_get(struct nw_wifi_status *out);
void nw_wifi_country_get(char cc[3]);
int  nw_wifi_tx_packet_ex(void *context, size_t length, nw_packet_reader reader,
                          nw_packet_releaser releaser, uint32_t csum_flags, int *wake_needed);
void nw_wifi_tx_reasons(char *out, size_t size);
void nw_wifi_buffer_stats_get(struct nw_buffer_stats *out);
void nw_wifi_buffer_pool_trim(void);
void nw_wifi_control_stats_get(struct nw_control_stats *out);
void nabu_wifi_wake(void);
void nabu_wifi_net_start(const uint8_t mac[6]);

#ifdef __cplusplus
}
#endif

#endif /* NABU_NW_ABI_H */
