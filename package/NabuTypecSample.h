// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stdint.h>

// A nonzero sink status takes precedence over source status on PM8150B.
// Never infer unplug from an uninitialized byte after a failed transaction.
struct NabuTypecSample {
    uint8_t sink = 0, source = 0;
    unsigned errors = 0;

    template<class Reader>
    bool read(Reader byte) {
        errors = 0;
        for (unsigned attempt = 0; attempt < 2; ++attempt) {
            sink = source = 0;
            if (byte(0x06, &sink) && ((sink & 15u) || byte(0x08, &source)))
                return true;
            ++errors;
        }
        return false;
    }
};
