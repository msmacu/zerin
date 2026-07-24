#include "crypto.h"
#include <string.h>

// ChaCha20 per RFC 8439

#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

#define QR(a, b, c, d) do {    \
    a += b; d ^= a; d = ROTL32(d, 16); \
    c += d; b ^= c; b = ROTL32(b, 12); \
    a += b; d ^= a; d = ROTL32(d, 8);  \
    c += d; b ^= c; b = ROTL32(b, 7);  \
} while(0)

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

void chacha20_init(chacha20_ctx_t *ctx, const uint8_t key[32],
                   const uint8_t nonce[12], uint32_t counter) {
    // "expand 32-byte k"
    ctx->state[0] = 0x61707865;
    ctx->state[1] = 0x3320646e;
    ctx->state[2] = 0x79622d32;
    ctx->state[3] = 0x6b206574;

    // Key
    for (int i = 0; i < 8; i++)
        ctx->state[4 + i] = load_le32(key + i * 4);

    // Counter
    ctx->state[12] = counter;

    // Nonce
    ctx->state[13] = load_le32(nonce);
    ctx->state[14] = load_le32(nonce + 4);
    ctx->state[15] = load_le32(nonce + 8);
}

static void chacha20_block(const uint32_t input[16], uint8_t output[64]) {
    uint32_t x[16];
    memcpy(x, input, 64);

    // 20 rounds (10 double rounds)
    for (int i = 0; i < 10; i++) {
        // Column rounds
        QR(x[0], x[4], x[ 8], x[12]);
        QR(x[1], x[5], x[ 9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        // Diagonal rounds
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[ 8], x[13]);
        QR(x[3], x[4], x[ 9], x[14]);
    }

    // Add original state
    for (int i = 0; i < 16; i++)
        store_le32(output + i * 4, x[i] + input[i]);
}

void chacha20_encrypt(chacha20_ctx_t *ctx, const uint8_t *in,
                      uint8_t *out, size_t len) {
    uint8_t block[64];
    size_t offset = 0;

    while (offset < len) {
        chacha20_block(ctx->state, block);
        ctx->state[12]++; // Increment counter

        size_t chunk = len - offset;
        if (chunk > 64) chunk = 64;

        for (size_t i = 0; i < chunk; i++)
            out[offset + i] = in[offset + i] ^ block[i];

        offset += chunk;
    }

    secure_zero(block, 64);
}
