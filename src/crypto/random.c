#include "zerin.h"
#include <string.h>

int crypto_random_bytes(uint8_t *buf, size_t len) {
#ifdef _WIN32
    NTSTATUS status = BCryptGenRandom(NULL, buf, (ULONG)len,
                                       BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return (status == STATUS_SUCCESS) ? 0 : -1;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t read = fread(buf, 1, len, f);
    fclose(f);
    return (read == len) ? 0 : -1;
#endif
}

double crypto_random_float(void) {
    uint32_t val = 0;
    if (crypto_random_bytes((uint8_t *)&val, sizeof(val)) != 0) {
        return 0.5;  // Safe fallback
    }
    return (double)val / (double)0xFFFFFFFFU;
}
