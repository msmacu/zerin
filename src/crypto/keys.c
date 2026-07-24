#include "zerin.h"
#include <string.h>

static const char *KDF_INFO = "zerin_session_v1";
static const uint8_t HKDF_SALT[] = "zerin_webrat_hkdf_salt_v1";

int key_exchange_init(key_exchange_t *kx, const uint8_t agent_pubkey[32]) {
    // Hash the agent's compiled-in public key
    sha256(agent_pubkey, 32, kx->agent_pubkey_hash);

    // Generate ephemeral X25519 keypair
    if (x25519_keygen(kx->ephemeral_privkey, kx->ephemeral_pubkey) != 0)
        return -1;

    memset(kx->session_key, 0, 32);
    return 0;
}

int key_exchange_derive(key_exchange_t *kx, const uint8_t server_pubkey[32]) {
    uint8_t shared_secret[32];

    // ECDH: ephemeral_priv * server_pub → shared_secret
    if (x25519_shared_secret(kx->ephemeral_privkey, server_pubkey, shared_secret) != 0) {
        secure_zero(shared_secret, 32);
        return -1;
    }

    // Reject all-zero shared secret (degenerate key / small-subgroup attack)
    uint8_t zero_check = 0;
    for (int i = 0; i < 32; i++) zero_check |= shared_secret[i];
    if (zero_check == 0) {
        secure_zero(shared_secret, 32);
        return -1;
    }

    // Derive session key: HKDF-SHA256(salt="zerin_webrat_hkdf_salt_v1", ikm=shared_secret, info="zerin_session_v1")
    int ret = hkdf_derive(
        HKDF_SALT, sizeof(HKDF_SALT) - 1,              // Domain-separation salt (must match server)
        shared_secret, 32,                              // IKM
        (const uint8_t *)KDF_INFO, strlen(KDF_INFO),   // Info
        kx->session_key, 32                             // Output
    );

    // Clean up shared secret
    secure_zero(shared_secret, 32);
    // Clean up ephemeral private key — no longer needed
    secure_zero(kx->ephemeral_privkey, 32);

    return ret;
}

void secure_zero(void *ptr, size_t len) {
#ifdef _WIN32
    SecureZeroMemory(ptr, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
#endif
}

int constant_time_compare(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++)
        diff |= a[i] ^ b[i];
    return (int)diff;
}
