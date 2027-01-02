// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu) 33W Fast Charging controller:
// PM8150B SMB5 + USB-PD 3.0 Fixed/PPS Sink + LN8000 2:1 Charge Pump.
#pragma once

#include <stddef.h>
#include <stdint.h>

class IOWorkLoop;
class OSObject;

extern "C" {
void nabu_fastchg_init(OSObject *owner, IOWorkLoop *workLoop);
void nabu_fastchg_update_battery(uint32_t vbatMv, int32_t ibatMa, uint32_t socPct,
                                 int32_t tempCentiC, bool tempValid);
void nabu_fastchg_get_adapter(uint32_t *watts, uint32_t *mv, uint32_t *ma);
void nabu_fastchg_format_status(char *buf, size_t len);
bool nabu_fastchg_is_pps_active(void);
bool nabu_fastchg_is_attached(void);
void nabu_fastchg_shutdown(void);
}
