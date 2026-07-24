#include "crypto.h"
#include <string.h>
#include <stdlib.h>

// ChaCha20-Poly1305 AEAD per RFC 8439 Section 2.8

static void store_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

// Generate Poly1305 one-time key from ChaCha20 (counter=0)
static void generate_poly_key(const uint8_t key[32], const uint8_t nonce[12],
                               uint8_t poly_key[32]) {
    chacha20_ctx_t ctx;
    uint8_t zeros[64];
    uint8_t block[64];

    memset(zeros, 0, 64);
    chacha20_init(&ctx, key, nonce, 0);
    chacha20_encrypt(&ctx, zeros, block, 64);
    memcpy(poly_key, block, 32);

    secure_zero(block, 64);
    secure_zero(&ctx, sizeof(ctx));
}

// Pad to 16-byte boundary
static void poly1305_pad16(poly1305_ctx_t *ctx, size_t len) {
    size_t rem = len % 16;
    if (rem > 0) {
        uint8_t zeros[16];
        memset(zeros, 0, 16);
        poly1305_update(ctx, zeros, 16 - rem);
    }
}

int aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                 const uint8_t *aad, size_t aad_len,
                 const uint8_t *plaintext, size_t plaintext_len,
                 uint8_t *out) {
    // Step 1: Generate Poly1305 one-time key
    uint8_t poly_key[32];
    generate_poly_key(key, nonce, poly_key);

    // Step 2: Encrypt plaintext with ChaCha20 (counter=1)
    chacha20_ctx_t chacha;
    chacha20_init(&chacha, key, nonce, 1);
    chacha20_encrypt(&chacha, plaintext, out, plaintext_len);

    // Step 3: Compute Poly1305 tag over AAD + ciphertext
    poly1305_ctx_t poly;
    poly1305_init(&poly, poly_key);

    // AAD
    if (aad && aad_len > 0)
        poly1305_update(&poly, aad, aad_len);
    poly1305_pad16(&poly, aad_len);

    // Ciphertext
    poly1305_update(&poly, out, plaintext_len);
    poly1305_pad16(&poly, plaintext_len);

    // Lengths (little-endian 64-bit)
    uint8_t len_block[16];
    store_le64(len_block, aad_len);
    store_le64(len_block + 8, plaintext_len);
    poly1305_update(&poly, len_block, 16);

    // Tag appended after ciphertext
    poly1305_final(&poly, out + plaintext_len);

    secure_zero(poly_key, 32);
    secure_zero(&chacha, sizeof(chacha));
    return 0;
}

int aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                 const uint8_t *aad, size_t aad_len,
                 const uint8_t *ciphertext, size_t ciphertext_len,
                 uint8_t *out) {
    if (ciphertext_len < CRYPTO_TAG_SIZE) return -1;

    size_t plaintext_len = ciphertext_len - CRYPTO_TAG_SIZE;
    const uint8_t *tag = ciphertext + plaintext_len;

    // Step 1: Generate Poly1305 one-time key
    uint8_t poly_key[32];
    generate_poly_key(key, nonce, poly_key);

    // Step 2: Verify tag
    poly1305_ctx_t poly;
    poly1305_init(&poly, poly_key);

    if (aad && aad_len > 0)
        poly1305_update(&poly, aad, aad_len);
    poly1305_pad16(&poly, aad_len);

    poly1305_update(&poly, ciphertext, plaintext_len);
    poly1305_pad16(&poly, plaintext_len);

    uint8_t len_block[16];
    store_le64(len_block, aad_len);
    store_le64(len_block + 8, plaintext_len);
    poly1305_update(&poly, len_block, 16);

    uint8_t computed_tag[16];
    poly1305_final(&poly, computed_tag);

    // Constant-time comparison
    if (constant_time_compare(computed_tag, tag, 16) != 0) {
        secure_zero(poly_key, 32);
        secure_zero(computed_tag, 16);
        return -1; // Authentication failed
    }

    // Step 3: Decrypt
    chacha20_ctx_t chacha;
    chacha20_init(&chacha, key, nonce, 1);
    chacha20_encrypt(&chacha, ciphertext, out, plaintext_len);

    secure_zero(poly_key, 32);
    secure_zero(computed_tag, 16);
    secure_zero(&chacha, sizeof(chacha));
    return 0;
}
