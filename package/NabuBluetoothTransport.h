// SPDX-License-Identifier: BSD-2-Clause-Patent
// Source: buhuo666/xiaomi-pad5-nabu-ipad-os@f13daed969a573c8b95f51b1144946480f25573f
// patches/nabu-wireless/NabuBluetoothTransport.h, adapted for nabu macOS.
#pragma once
#include <stdint.h>

// One producer and one serialized consumer, both protected by the driver's RX lock.
// No HCI parsing: ACL/event headers and payloads may span any number of reads.
struct NabuBluetoothRx {
    static constexpr unsigned capacity = 65536;
    uint8_t data[capacity]{};
    unsigned head = 0, count = 0;
    uint32_t generation = 0;

    bool push_word(uint32_t word, unsigned bytes) {
        if (!bytes || bytes > 4 || bytes > capacity - count) return false;
        for (unsigned i = 0; i < bytes; ++i)
            data[(head + count++) % capacity] = uint8_t(word >> (8 * i));
        return true;
    }
    unsigned peek(uint8_t *out, unsigned bytes) const {
        if (bytes > count) bytes = count;
        for (unsigned i = 0; i < bytes; ++i) out[i] = data[(head + i) % capacity];
        return bytes;
    }
    void consume(unsigned bytes) { if (bytes > count) return; head = (head + bytes) % capacity; count -= bytes; }
    void clear() { head = count = 0; ++generation; }
};
