#include "crypto.h"
#include <string.h>

// HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
int hkdf_extract(const uint8_t *salt, size_t salt_len,
                 const uint8_t *ikm, size_t ikm_len,
                 uint8_t prk[32]) {
    // If no salt, use a string of zeros
    uint8_t zero_salt[32];
    if (salt == NULL || salt_len == 0) {
        memset(zero_salt, 0, 32);
        salt = zero_salt;
        salt_len = 32;
    }
    hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    return 0;
}

// HKDF-Expand: OKM = T(1) || T(2) || ... truncated to okm_len
// T(i) = HMAC-SHA256(PRK, T(i-1) || info || i)
int hkdf_expand(const uint8_t prk[32],
                const uint8_t *info, size_t info_len,
                uint8_t *okm, size_t okm_len) {
    if (info_len > 256) return -1;
    if (okm_len > 255 * 32) return -1;

    uint8_t T[32];
    uint8_t block[32 + 256 + 1];  // prev_T + info + counter
    size_t T_len = 0;
    size_t offset = 0;
    uint8_t counter = 1;

    while (offset < okm_len) {
        size_t block_len = 0;

        // T(i-1)
        if (T_len > 0) {
            memcpy(block, T, T_len);
            block_len += T_len;
        }

        // info
        if (info != NULL && info_len > 0) {
            memcpy(block + block_len, info, info_len);
            block_len += info_len;
        }

        // counter byte
        block[block_len++] = counter;

        hmac_sha256(prk, 32, block, block_len, T);
        T_len = 32;

        size_t to_copy = okm_len - offset;
        if (to_copy > 32) to_copy = 32;
        memcpy(okm + offset, T, to_copy);
        offset += to_copy;
        counter++;
    }

    secure_zero(T, 32);
    secure_zero(block, sizeof(block));
    return 0;
}

// Combined HKDF: Extract then Expand
int hkdf_derive(const uint8_t *salt, size_t salt_len,
                const uint8_t *ikm, size_t ikm_len,
                const uint8_t *info, size_t info_len,
                uint8_t *okm, size_t okm_len) {
    uint8_t prk[32];
    int ret = hkdf_extract(salt, salt_len, ikm, ikm_len, prk);
    if (ret != 0) return ret;

    ret = hkdf_expand(prk, info, info_len, okm, okm_len);
    secure_zero(prk, 32);
    return ret;
}
