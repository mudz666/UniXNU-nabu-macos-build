// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu, SM8150) WCN3990 Wi-Fi Stage 3A —
// Copy Engine (CE0..CE4) + HTC + WMI-TLV + Real MAC Address + Real SSID Scan.
#ifndef NABU_WIFI_WMI_H
#define NABU_WIFI_WMI_H

// Spawns the dedicated `nabu-wifi-wmi` kernel thread to bring up WCN3990
// Copy Engines, complete HTC + WMI-TLV startup, log the real MAC address,
// and run an active/passive 2.4GHz + 5GHz SSID scan.
// Must be called ONLY after WLFW_WLAN_MODE_REQ(MISSION) succeeds and
// step15MmioVerify() has unmapped its temporary 0x18800000 window.
bool nabu_wifi_wmi_start(void);

#endif  // NABU_WIFI_WMI_H
