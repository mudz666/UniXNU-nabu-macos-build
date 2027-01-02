// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdio>
#include "../package/NabuBluetoothBootRx.h"
#include "../package/NabuBluetoothTransport.h"
#include "../package/NabuPcmGain.h"
#include "../package/NabuSscProtocol.h"
#include "../package/WifiScanPolicy.h"

static void bluetooth() {
    NabuBluetoothRx ring;
    ring.head = ring.capacity - 2;
    assert(!ring.push_word(0x12, 5));
    assert(ring.push_word(0x12345678, 4));
    uint8_t bytes[4] = {};
    assert(ring.peek(bytes, 4) == 4 && bytes[0] == 0x78 && bytes[3] == 0x12);
    ring.consume(5);
    assert(ring.count == 4);
    ring.consume(4);
    assert(!ring.count && ring.head == 2);
    NabuBluetoothBootRx rx;
    rx.begin(0x1001);
    // A QCA diagnostic packet contains a fake completion. Only accept the next event.
    const uint8_t stream[] = {2, 0xdc, 0x2e, 7, 0, 4, 14, 4, 1, 1, 16, 7,
                             4, 14, 4, 1, 2, 16, 0, 4, 14, 4, 1, 1, 16, 0};
    for (auto byte : stream) rx.take(byte);
    assert(!rx.failed && rx.debug_frames == 1 && rx.other_events == 1);
    assert(rx.response_bytes == 7 && rx.response[6] == 0);
    rx.take(0xff);
    assert(rx.failed);
}

static void sensors() {
    using namespace NabuSsc;
    uint8_t lookup[256] = {};
    assert(encode_lookup(lookup, sizeof lookup, 1, "accel"));
    assert(!encode_lookup(lookup, 2, 2, "ambient_light"));
    const uint8_t sample[] = {10, 12, 0,0,128,63, 0,0,0,0, 0,0,128,191, 16,3};
    Sample parsed;
    assert(parse_sample({sample, sizeof sample}, parsed));
    assert(parsed.count == 3 && parsed.values[0] == 1 && parsed.values[2] == -1);
    assert(!parse_sample({sample, sizeof sample - 1}, parsed));
    const uint8_t invalid[] = {13, 0,0,128,127, 16,3};
    assert(!parse_sample({invalid, sizeof invalid}, parsed));
}

static void scan() {
    sheng_wifi_air air{};
    const uint32_t pair[] = {2412, 5745};
    assert(sheng_wifi_scan_on_air(&air, ShengWifiLinkNone, 0, false, pair, 2, 1));
    assert(!sheng_wifi_scan_on_air(&air, ShengWifiLinkJoining, 0, false, pair, 2, 2));
    assert(!sheng_wifi_scan_on_air(&air, ShengWifiLinkUp, 14999, false, pair, 2, 15000));
    assert(sheng_wifi_scan_on_air(&air, ShengWifiLinkUp, 15000, false, pair, 2, 15001));
    sheng_wifi_air_mark(&air, pair, 1, 15001);
    assert(sheng_wifi_scan_on_air(&air, ShengWifiLinkUp, 16000, true, pair, 2, 16001));
    sheng_wifi_air_mark(&air, pair, 2, 16002);
    assert(!sheng_wifi_scan_on_air(&air, ShengWifiLinkUp, 17000, true, pair, 2, 17001));
    assert(sheng_wifi_scan_on_air(&air, ShengWifiLinkUp, 76002, true, pair, 2, 76002));
}

int main() {
    bluetooth();
    sensors();
    scan();
    using namespace NabuPcmGain;
    uint64_t clipped = 0;
    assert(sample(-32768, gain(0, false), clipped) == -32768);
    assert(sample(32767, gain(0, true), clipped) == 0);
    assert(gain(48, false) < Maximum && gain(48, false) > 0 && !clipped);
    puts("PASS: HCI framing, SSC samples, dual-band scan scheduling and PCM attenuation");
}
