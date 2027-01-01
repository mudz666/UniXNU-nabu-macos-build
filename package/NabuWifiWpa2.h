// SPDX-License-Identifier: BSD-2-Clause-Patent
// Freestanding WPA2-PSK (IEEE 802.11i) crypto & 4-way EAPOL-Key helper for WCN3990.
// Pure general-purpose registers only (-mgeneral-regs-only), zero heap allocations, zero global ctors.
// Implements: SHA-1, HMAC-SHA1, PBKDF2-HMAC-SHA1 (4096 iter), PRF-384, AES-128, RFC 3394 AES Key Unwrap,
// and EAPOL-Key M1/M2/M3/M4 + Group Key G1/G2 parsing/generation.
#ifndef NABU_WIFI_WPA2_H
#define NABU_WIFI_WPA2_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace nabu_wpa2 {

static inline uint32_t rol32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}

static inline uint32_t rdBe32(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

static inline uint16_t rdBe16(const uint8_t *p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

static inline void wrBe32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[3] = static_cast<uint8_t>(v & 0xffu);
}

static inline void wrBe16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xffu);
    p[1] = static_cast<uint8_t>(v & 0xffu);
}

static inline void wrBe64(uint8_t *p, uint64_t v) {
    wrBe32(p, static_cast<uint32_t>(v >> 32));
    wrBe32(p + 4, static_cast<uint32_t>(v & 0xffffffffu));
}

static inline void secureZero(void *p, size_t n) {
    volatile uint8_t *v = static_cast<volatile uint8_t *>(p);
    for (size_t i = 0; i < n; ++i) v[i] = 0u;
}

// ---- SHA-1 (FIPS 180-4) ----
struct Sha1Ctx {
    uint32_t h[5];
    uint64_t totalLen;
    uint8_t  buf[64];
    size_t   bufLen;
};

static inline void sha1Transform(uint32_t h[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (unsigned i = 0; i < 16u; ++i) w[i] = rdBe32(block + i * 4u);
    for (unsigned i = 16u; i < 80u; ++i) {
        w[i] = rol32(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (unsigned i = 0; i < 80u; ++i) {
        uint32_t f = 0, k = 0;
        if (i < 20u) {
            f = (b & c) | ((~b) & d);
            k = 0x5a827999u;
        } else if (i < 40u) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1u;
        } else if (i < 60u) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdcu;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6u;
        }
        const uint32_t t = rol32(a, 5u) + f + e + k + w[i];
        e = d; d = c; c = rol32(b, 30u); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

static inline void sha1Init(Sha1Ctx *c) {
    c->h[0] = 0x67452301u;
    c->h[1] = 0xefcdab89u;
    c->h[2] = 0x98badcfeu;
    c->h[3] = 0x10325476u;
    c->h[4] = 0xc3d2e1f0u;
    c->totalLen = 0u;
    c->bufLen = 0u;
}

static inline void sha1Update(Sha1Ctx *c, const uint8_t *data, size_t len) {
    c->totalLen += len;
    size_t off = 0u;
    if (c->bufLen > 0u) {
        const size_t take = (64u - c->bufLen < len) ? (64u - c->bufLen) : len;
        memcpy(c->buf + c->bufLen, data, take);
        c->bufLen += take;
        off += take;
        if (c->bufLen == 64u) {
            sha1Transform(c->h, c->buf);
            c->bufLen = 0u;
        }
    }
    while (off + 64u <= len) {
        sha1Transform(c->h, data + off);
        off += 64u;
    }
    if (off < len) {
        c->bufLen = len - off;
        memcpy(c->buf, data + off, c->bufLen);
    }
}

static inline void sha1Final(Sha1Ctx *c, uint8_t out[20]) {
    const uint64_t bitLen = c->totalLen * 8ULL;
    c->buf[c->bufLen++] = 0x80u;
    if (c->bufLen > 56u) {
        while (c->bufLen < 64u) c->buf[c->bufLen++] = 0u;
        sha1Transform(c->h, c->buf);
        c->bufLen = 0u;
    }
    while (c->bufLen < 56u) c->buf[c->bufLen++] = 0u;
    wrBe64(c->buf + 56u, bitLen);
    sha1Transform(c->h, c->buf);
    for (unsigned i = 0; i < 5u; ++i) wrBe32(out + i * 4u, c->h[i]);
}

// ---- HMAC-SHA1 (RFC 2104) ----
static inline void hmacSha1Vec(const uint8_t *key, size_t keyLen,
                               unsigned numElem, const uint8_t *const *addr, const size_t *lens,
                               uint8_t out[20]) {
    uint8_t kPad[64];
    memset(kPad, 0, sizeof(kPad));
    if (keyLen > 64u) {
        Sha1Ctx kc;
        sha1Init(&kc);
        sha1Update(&kc, key, keyLen);
        sha1Final(&kc, kPad);
    } else if (keyLen > 0u) {
        memcpy(kPad, key, keyLen);
    }
    uint8_t iPad[64], oPad[64];
    for (unsigned i = 0; i < 64u; ++i) {
        iPad[i] = kPad[i] ^ 0x36u;
        oPad[i] = kPad[i] ^ 0x5cu;
    }
    Sha1Ctx ic;
    sha1Init(&ic);
    sha1Update(&ic, iPad, 64u);
    for (unsigned i = 0; i < numElem; ++i) {
        if (lens[i] > 0u) sha1Update(&ic, addr[i], lens[i]);
    }
    uint8_t inner[20];
    sha1Final(&ic, inner);

    Sha1Ctx oc;
    sha1Init(&oc);
    sha1Update(&oc, oPad, 64u);
    sha1Update(&oc, inner, 20u);
    sha1Final(&oc, out);
    secureZero(kPad, sizeof(kPad));
    secureZero(iPad, sizeof(iPad));
    secureZero(oPad, sizeof(oPad));
}

static inline void hmacSha1(const uint8_t *key, size_t keyLen,
                            const uint8_t *data, size_t dataLen, uint8_t out[20]) {
    const uint8_t *a[1] = {data};
    const size_t l[1] = {dataLen};
    hmacSha1Vec(key, keyLen, 1u, a, l, out);
}

// ---- PBKDF2-HMAC-SHA1 (RFC 2898, 4096 iterations -> 32-byte WPA2 PMK) ----
static inline void pbkdf2Sha1Pmk(const uint8_t *pass, size_t passLen,
                                 const uint8_t *ssid, size_t ssidLen,
                                 uint8_t pmk[32]) {
    uint8_t u[20], t[20];
    for (uint32_t blk = 1u; blk <= 2u; ++blk) {
        uint8_t ctr[4];
        wrBe32(ctr, blk);
        const uint8_t *a[2] = {ssid, ctr};
        const size_t l[2] = {ssidLen, 4u};
        hmacSha1Vec(pass, passLen, 2u, a, l, u);
        memcpy(t, u, 20u);
        for (uint32_t iter = 1u; iter < 4096u; ++iter) {
            hmacSha1(pass, passLen, u, 20u, u);
            for (unsigned j = 0; j < 20u; ++j) t[j] ^= u[j];
        }
        if (blk == 1u) memcpy(pmk, t, 20u);
        else memcpy(pmk + 20u, t, 12u);
    }
    secureZero(u, sizeof(u));
    secureZero(t, sizeof(t));
}

static inline int hexNibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline bool decodeHexPmk(const char *s, size_t len, uint8_t pmk[32]) {
    if (len != 64u) return false;
    for (unsigned i = 0; i < 32u; ++i) {
        const int hi = hexNibble(s[2u * i]);
        const int lo = hexNibble(s[2u * i + 1u]);
        if (hi < 0 || lo < 0) return false;
        pmk[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

// ---- IEEE 802.11i PRF-384 (Pairwise key expansion -> 48-byte PTK: KCK[16]|KEK[16]|TK[16]) ----
static inline void derivePtk384(const uint8_t pmk[32],
                                const uint8_t bssid[6], const uint8_t staMac[6],
                                const uint8_t anonce[32], const uint8_t snonce[32],
                                uint8_t ptk[48]) {
    static const uint8_t label[23] = "Pairwise key expansion";  // includes trailing NUL (23 bytes)
    uint8_t data[76];
    if (memcmp(bssid, staMac, 6u) < 0) {
        memcpy(data + 0u, bssid, 6u);
        memcpy(data + 6u, staMac, 6u);
    } else {
        memcpy(data + 0u, staMac, 6u);
        memcpy(data + 6u, bssid, 6u);
    }
    if (memcmp(anonce, snonce, 32u) < 0) {
        memcpy(data + 12u, anonce, 32u);
        memcpy(data + 44u, snonce, 32u);
    } else {
        memcpy(data + 12u, snonce, 32u);
        memcpy(data + 44u, anonce, 32u);
    }
    uint8_t out[60];
    for (uint8_t i = 0; i < 3u; ++i) {
        const uint8_t *a[3] = {label, data, &i};
        const size_t l[3] = {23u, sizeof(data), 1u};
        hmacSha1Vec(pmk, 32u, 3u, a, l, out + i * 20u);
    }
    memcpy(ptk, out, 48u);
    secureZero(out, sizeof(out));
}

// ---- AES-128 Decrypt (FIPS 197) + RFC 3394 AES Key Unwrap ----
static inline uint8_t gfMul2(uint8_t x) {
    return static_cast<uint8_t>((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

static inline uint8_t gfMul(uint8_t a, uint8_t b) {
    uint8_t p = 0u;
    for (unsigned i = 0; i < 8u; ++i) {
        if (b & 1u) p ^= a;
        a = gfMul2(a);
        b >>= 1;
    }
    return p;
}

static const uint8_t kAesSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

static const uint8_t kAesInvSbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
};

static inline void aes128ExpandKey(const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16u);
    uint8_t rcon = 1u;
    for (unsigned i = 16u; i < 176u; i += 4u) {
        uint8_t t[4] = {rk[i - 4u], rk[i - 3u], rk[i - 2u], rk[i - 1u]};
        if ((i & 15u) == 0u) {
            const uint8_t tmp = t[0];
            t[0] = kAesSbox[t[1]] ^ rcon;
            t[1] = kAesSbox[t[2]];
            t[2] = kAesSbox[t[3]];
            t[3] = kAesSbox[tmp];
            rcon = gfMul2(rcon);
        }
        for (unsigned j = 0; j < 4u; ++j) rk[i + j] = rk[i - 16u + j] ^ t[j];
    }
}

static inline void aes128DecryptBlock(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (unsigned i = 0; i < 16u; ++i) s[i] = in[i] ^ rk[160u + i];
    for (int r = 9; r >= 0; --r) {
        // InvShiftRows
        uint8_t t[16];
        t[0]  = s[0];  t[1]  = s[13]; t[2]  = s[10]; t[3]  = s[7];
        t[4]  = s[4];  t[5]  = s[1];  t[6]  = s[14]; t[7]  = s[11];
        t[8]  = s[8];  t[9]  = s[5];  t[10] = s[2];  t[11] = s[15];
        t[12] = s[12]; t[13] = s[9];  t[14] = s[6];  t[15] = s[3];
        // InvSubBytes + AddRoundKey
        const uint8_t *kr = rk + static_cast<unsigned>(r) * 16u;
        for (unsigned i = 0; i < 16u; ++i) s[i] = kAesInvSbox[t[i]] ^ kr[i];
        // InvMixColumns (for rounds 9..1)
        if (r > 0) {
            for (unsigned c = 0; c < 4u; ++c) {
                const uint8_t a0 = s[c * 4u + 0u];
                const uint8_t a1 = s[c * 4u + 1u];
                const uint8_t a2 = s[c * 4u + 2u];
                const uint8_t a3 = s[c * 4u + 3u];
                s[c * 4u + 0u] = gfMul(a0, 14u) ^ gfMul(a1, 11u) ^ gfMul(a2, 13u) ^ gfMul(a3, 9u);
                s[c * 4u + 1u] = gfMul(a0, 9u)  ^ gfMul(a1, 14u) ^ gfMul(a2, 11u) ^ gfMul(a3, 13u);
                s[c * 4u + 2u] = gfMul(a0, 13u) ^ gfMul(a1, 9u)  ^ gfMul(a2, 14u) ^ gfMul(a3, 11u);
                s[c * 4u + 3u] = gfMul(a0, 11u) ^ gfMul(a1, 13u) ^ gfMul(a2, 9u)  ^ gfMul(a3, 14u);
            }
        }
    }
    memcpy(out, s, 16u);
}

// RFC 3394 AES-128 Key Unwrap: cipherLen = (n + 1) * 8, plainLen = n * 8.
static inline bool aes128KeyUnwrap(const uint8_t kek[16], const uint8_t *cipher, size_t cipherLen,
                                   uint8_t *plain, size_t *plainLenOut) {
    if (cipherLen < 16u || (cipherLen & 7u) != 0u || cipherLen > 512u) return false;
    const size_t n = (cipherLen / 8u) - 1u;
    uint8_t rk[176];
    aes128ExpandKey(kek, rk);
    uint8_t a[8];
    memcpy(a, cipher, 8u);
    memcpy(plain, cipher + 8u, n * 8u);
    for (int j = 5; j >= 0; --j) {
        for (size_t i = n; i >= 1u; --i) {
            const uint64_t t = static_cast<uint64_t>(n) * static_cast<uint64_t>(j) + i;
            uint8_t blk[16], dec[16];
            memcpy(blk, a, 8u);
            for (unsigned b = 0; b < 8u; ++b) {
                blk[7u - b] ^= static_cast<uint8_t>((t >> (8u * b)) & 0xffu);
            }
            memcpy(blk + 8u, plain + (i - 1u) * 8u, 8u);
            aes128DecryptBlock(rk, blk, dec);
            memcpy(a, dec, 8u);
            memcpy(plain + (i - 1u) * 8u, dec + 8u, 8u);
        }
    }
    secureZero(rk, sizeof(rk));
    uint8_t diff = 0u;
    for (unsigned i = 0; i < 8u; ++i) diff |= (a[i] ^ 0xa6u);
    if (diff != 0u) return false;
    *plainLenOut = n * 8u;
    return true;
}

// ---- EAPOL-Key Constants & Builders ----
constexpr uint16_t kKeyInfoVerMask     = 0x0007u;
constexpr uint16_t kKeyInfoPairwise    = 0x0008u;
constexpr uint16_t kKeyInfoInstall     = 0x0040u;
constexpr uint16_t kKeyInfoAck         = 0x0080u;
constexpr uint16_t kKeyInfoMic         = 0x0100u;
constexpr uint16_t kKeyInfoSecure      = 0x0200u;
constexpr uint16_t kKeyInfoEncKeyData  = 0x1000u;

// Minimum EAPOL-Key frame: 14B Ethernet + 4B EAPOL hdr + 95B Key Desc = 113 bytes.
constexpr size_t kEapolEthHdrLen = 14u;
constexpr size_t kEapolHdrLen    = 4u;
constexpr size_t kEapolKeyMinLen = 95u;  // 1(type)+2(info)+2(klen)+8(replay)+32(nonce)+16(iv)+8(rsc)+8(id)+16(mic)+2(kdlen)

struct EapolParsed {
    uint16_t keyInfo;
    uint16_t keyLen;
    uint8_t  replay[8];
    uint8_t  nonce[32];
    uint8_t  mic[16];
    const uint8_t *keyData;
    uint16_t keyDataLen;
    uint16_t eapolTotalLen;  // 4 + bodyLen
};

static inline bool parseEapolKey(const uint8_t *ethFrame, size_t ethLen, EapolParsed *out) {
    if (ethLen < kEapolEthHdrLen + kEapolHdrLen + kEapolKeyMinLen) return false;
    if (ethFrame[12] != 0x88u || ethFrame[13] != 0x8eu) return false;
    const uint8_t *ep = ethFrame + kEapolEthHdrLen;
    const uint8_t epType = ep[1];
    const uint16_t epBodyLen = rdBe16(ep + 2u);
    if (epType != 3u) return false;  // EAPOL-Key
    if (epBodyLen < kEapolKeyMinLen || kEapolEthHdrLen + kEapolHdrLen + epBodyLen > ethLen) return false;
    const uint8_t *kd = ep + kEapolHdrLen;
    if (kd[0] != 2u && kd[0] != 254u) return false;  // RSN (2) or WPA (254)
    const uint16_t kdLen = rdBe16(kd + 93u);
    if (kEapolKeyMinLen + kdLen > epBodyLen) return false;
    out->keyInfo = rdBe16(kd + 1u);
    out->keyLen = rdBe16(kd + 3u);
    memcpy(out->replay, kd + 5u, 8u);
    memcpy(out->nonce, kd + 13u, 32u);
    memcpy(out->mic, kd + 77u, 16u);
    out->keyData = kd + 95u;
    out->keyDataLen = kdLen;
    out->eapolTotalLen = static_cast<uint16_t>(kEapolHdrLen + epBodyLen);
    return true;
}

static inline bool verifyEapolMicSha1(const uint8_t kck[16], const uint8_t *ethFrame,
                                      uint16_t eapolTotalLen, const uint8_t expectedMic[16]) {
    if (eapolTotalLen < kEapolHdrLen + kEapolKeyMinLen || eapolTotalLen > 1024u) return false;
    uint8_t copy[1024];
    memcpy(copy, ethFrame + kEapolEthHdrLen, eapolTotalLen);
    memset(copy + kEapolHdrLen + 77u, 0, 16u);
    uint8_t digest[20];
    hmacSha1(kck, 16u, copy, eapolTotalLen, digest);
    uint8_t diff = 0u;
    for (unsigned i = 0; i < 16u; ++i) diff |= (digest[i] ^ expectedMic[i]);
    return diff == 0u;
}

static inline size_t buildEapolKeyMsg(uint8_t *outEth, size_t maxLen,
                                      const uint8_t bssid[6], const uint8_t staMac[6],
                                      uint16_t keyInfo, const uint8_t replay[8],
                                      const uint8_t snonce[32],
                                      const uint8_t *keyData, uint16_t keyDataLen,
                                      const uint8_t kck[16]) {
    const size_t bodyLen = kEapolKeyMinLen + keyDataLen;
    const size_t totalLen = kEapolEthHdrLen + kEapolHdrLen + bodyLen;
    if (totalLen > maxLen) return 0u;
    memset(outEth, 0, totalLen);
    memcpy(outEth + 0u, bssid, 6u);
    memcpy(outEth + 6u, staMac, 6u);
    outEth[12] = 0x88u;
    outEth[13] = 0x8eu;

    uint8_t *ep = outEth + kEapolEthHdrLen;
    ep[0] = 1u;  // 802.1X-2001 (broadest AP compatibility)
    ep[1] = 3u;  // EAPOL-Key
    wrBe16(ep + 2u, static_cast<uint16_t>(bodyLen));

    uint8_t *kd = ep + kEapolHdrLen;
    kd[0] = 2u;  // RSN Key Descriptor
    wrBe16(kd + 1u, keyInfo);
    wrBe16(kd + 3u, 0u);  // Key Length = 0 in M2/M4/G2
    memcpy(kd + 5u, replay, 8u);
    if (snonce) memcpy(kd + 13u, snonce, 32u);
    wrBe16(kd + 93u, keyDataLen);
    if (keyDataLen > 0u && keyData) memcpy(kd + 95u, keyData, keyDataLen);

    uint8_t digest[20];
    hmacSha1(kck, 16u, ep, kEapolHdrLen + bodyLen, digest);
    memcpy(kd + 77u, digest, 16u);
    return totalLen;
}

// Parse GTK KDE (OUI 00:0F:AC, data type 1) from unwrapped M3/G1 Key Data.
static inline bool extractGtkKde(const uint8_t *kd, size_t kdLen,
                                 uint8_t *gtkIdxOut, uint8_t gtkOut[32], uint8_t *gtkLenOut) {
    size_t off = 0u;
    while (off + 2u <= kdLen) {
        const uint8_t id = kd[off];
        if (id == 0xddu) {
            const uint8_t len = kd[off + 1u];
            off += 2u;
            if (len > kdLen - off) break;
            if (len >= 6u && kd[off] == 0x00u && kd[off + 1u] == 0x0fu &&
                kd[off + 2u] == 0xacu && kd[off + 3u] == 0x01u) {
                const uint8_t keyId = kd[off + 4u] & 0x03u;
                const size_t keyBytes = static_cast<size_t>(len) - 6u;
                if (keyBytes == 16u || keyBytes == 32u) {
                    *gtkIdxOut = keyId;
                    *gtkLenOut = static_cast<uint8_t>(keyBytes);
                    memcpy(gtkOut, kd + off + 6u, keyBytes);
                    return true;
                }
            }
            off += len;
        } else {
            const uint8_t len = kd[off + 1u];
            if (off + 2u + len > kdLen) break;
            off += 2u + len;
        }
    }
    return false;
}

}  // namespace nabu_wpa2

#endif  // NABU_WIFI_WPA2_H
