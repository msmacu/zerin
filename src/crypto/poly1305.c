#include "crypto.h"
#include <string.h>

// Poly1305 per RFC 8439
// Using 32-bit limb arithmetic to avoid 128-bit multiplication issues

static uint32_t load_le32(const uint8_t *p) {
    return ((uint32_t)p[0])       | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

void poly1305_init(poly1305_ctx_t *ctx, const uint8_t key[32]) {
    // r = key[0..15] clamped
    uint32_t t0 = load_le32(key + 0);
    uint32_t t1 = load_le32(key + 4);
    uint32_t t2 = load_le32(key + 8);
    uint32_t t3 = load_le32(key + 12);

    // Clamp r
    ctx->r[0] = t0 & 0x3ffffff;
    ctx->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
    ctx->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
    ctx->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
    ctx->r[4] = (t3 >> 8) & 0x00fffff;

    // h = 0
    ctx->h[0] = 0;
    ctx->h[1] = 0;
    ctx->h[2] = 0;
    ctx->h[3] = 0;
    ctx->h[4] = 0;

    // pad = key[16..31]
    ctx->pad[0] = load_le32(key + 16);
    ctx->pad[1] = load_le32(key + 20);
    ctx->pad[2] = load_le32(key + 24);
    ctx->pad[3] = load_le32(key + 28);

    ctx->buflen = 0;
    ctx->total = 0;
}

static void poly1305_blocks(poly1305_ctx_t *ctx, const uint8_t *data,
                            size_t nblocks, uint32_t hibit) {
    uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2];
    uint32_t r3 = ctx->r[3], r4 = ctx->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2];
    uint32_t h3 = ctx->h[3], h4 = ctx->h[4];

    while (nblocks > 0) {
        // h += m[i]
        uint32_t t0 = load_le32(data + 0);
        uint32_t t1 = load_le32(data + 4);
        uint32_t t2 = load_le32(data + 8);
        uint32_t t3 = load_le32(data + 12);

        h0 += t0 & 0x3ffffff;
        h1 += ((t0 >> 26) | (t1 << 6)) & 0x3ffffff;
        h2 += ((t1 >> 20) | (t2 << 12)) & 0x3ffffff;
        h3 += ((t2 >> 14) | (t3 << 18)) & 0x3ffffff;
        h4 += (t3 >> 8) | (hibit << 24);

        // h *= r (mod 2^130 - 5)
        uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
        uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
        uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
        uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
        uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

        // Carry propagation
        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff; d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff; d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff; d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff; d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff; h0 += c * 5;
        c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;

        data += 16;
        nblocks--;
    }

    ctx->h[0] = h0; ctx->h[1] = h1; ctx->h[2] = h2;
    ctx->h[3] = h3; ctx->h[4] = h4;
}

void poly1305_update(poly1305_ctx_t *ctx, const uint8_t *data, size_t len) {
    // Buffer partial blocks
    if (ctx->buflen > 0) {
        size_t want = 16 - ctx->buflen;
        if (want > len) want = len;
        memcpy(ctx->buffer + ctx->buflen, data, want);
        ctx->buflen += want;
        data += want;
        len -= want;
        ctx->total += want;

        if (ctx->buflen == 16) {
            poly1305_blocks(ctx, ctx->buffer, 1, 1);
            ctx->buflen = 0;
        }
    }

    // Process full blocks
    if (len >= 16) {
        size_t nblocks = len / 16;
        poly1305_blocks(ctx, data, nblocks, 1);
        data += nblocks * 16;
        len -= nblocks * 16;
        ctx->total += nblocks * 16;
    }

    // Buffer remainder
    if (len > 0) {
        memcpy(ctx->buffer, data, len);
        ctx->buflen = len;
        ctx->total += len;
    }
}

void poly1305_final(poly1305_ctx_t *ctx, uint8_t tag[16]) {
    // Process remaining bytes
    if (ctx->buflen > 0) {
        uint8_t block[16];
        memset(block, 0, 16);
        memcpy(block, ctx->buffer, ctx->buflen);
        block[ctx->buflen] = 1; // Padding bit
        poly1305_blocks(ctx, block, 1, 0);
    }

    // Finalize: compute h mod (2^130 - 5), then add pad
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2];
    uint32_t h3 = ctx->h[3], h4 = ctx->h[4];

    // Full carry
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;

    // Compute h + -(2^130-5) = h - (2^130-5)
    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    uint32_t g4 = h4 + c - (1 << 26);

    // Select h if h < 2^130-5, else g
    uint32_t mask = (g4 >> 31) - 1; // 0 if g4 is negative (h < p), all 1s otherwise
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    // Assemble into 4 32-bit words
    uint32_t f0 = (h0) | (h1 << 26);
    uint32_t f1 = (h1 >> 6) | (h2 << 20);
    uint32_t f2 = (h2 >> 12) | (h3 << 14);
    uint32_t f3 = (h3 >> 18) | (h4 << 8);

    // Add pad
    uint64_t t;
    t = (uint64_t)f0 + ctx->pad[0];             f0 = (uint32_t)t;
    t = (uint64_t)f1 + ctx->pad[1] + (t >> 32); f1 = (uint32_t)t;
    t = (uint64_t)f2 + ctx->pad[2] + (t >> 32); f2 = (uint32_t)t;
    t = (uint64_t)f3 + ctx->pad[3] + (t >> 32); f3 = (uint32_t)t;

    store_le32(tag + 0, f0);
    store_le32(tag + 4, f1);
    store_le32(tag + 8, f2);
    store_le32(tag + 12, f3);

    secure_zero(ctx, sizeof(*ctx));
}
