#include "crypto.h"
#include <string.h>

// X25519 (Curve25519 ECDH) per RFC 7748
// Field: GF(2^255 - 19)
// Representation: 10 limbs of 25.5 bits each (alternating 26/25 bit limbs)

typedef int64_t fe[10]; // Field element

static int64_t load4(const uint8_t *p) {
    return (int64_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24));
}

static int64_t load3(const uint8_t *p) {
    return (int64_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16));
}

static void fe_zero(fe f) {
    for (int i = 0; i < 10; i++) f[i] = 0;
}

static void fe_one(fe f) {
    f[0] = 1;
    for (int i = 1; i < 10; i++) f[i] = 0;
}

static void fe_copy(fe dst, const fe src) {
    for (int i = 0; i < 10; i++) dst[i] = src[i];
}

// Load 32 bytes (little-endian) into field element
static void fe_frombytes(fe f, const uint8_t s[32]) {
    int64_t h0 = load4(s) & 0x3ffffff;
    int64_t h1 = (load4(s + 3) >> 2) & 0x1ffffff;
    int64_t h2 = (load4(s + 6) >> 3) & 0x3ffffff;
    int64_t h3 = (load4(s + 9) >> 5) & 0x1ffffff;
    int64_t h4 = (load4(s + 12) >> 6) & 0x3ffffff;
    int64_t h5 = (load4(s + 16)) & 0x1ffffff;
    int64_t h6 = (load4(s + 19) >> 1) & 0x3ffffff;
    int64_t h7 = (load4(s + 22) >> 3) & 0x1ffffff;
    int64_t h8 = (load4(s + 25) >> 4) & 0x3ffffff;
    int64_t h9 = (load4(s + 28) >> 6) & 0x1ffffff;

    f[0] = h0; f[1] = h1; f[2] = h2; f[3] = h3; f[4] = h4;
    f[5] = h5; f[6] = h6; f[7] = h7; f[8] = h8; f[9] = h9;
}

// Serialize field element to 32 bytes
static void fe_tobytes(uint8_t s[32], const fe h) {
    int64_t t[10];
    int i;
    for (i = 0; i < 10; i++) t[i] = h[i];

    int64_t q = (19 * t[9] + (((int64_t)1) << 24)) >> 25;
    for (i = 0; i < 5; i++) {
        q = (t[2*i] + q) >> 26;
        q = (t[2*i+1] + q) >> 25;
    }
    t[0] += 19 * q;

    int64_t carry = 0;
    for (i = 0; i < 10; i++) {
        t[i] += carry;
        if (i & 1) {
            carry = t[i] >> 25;
            t[i] &= 0x1ffffff;
        } else {
            carry = t[i] >> 26;
            t[i] &= 0x3ffffff;
        }
    }

    s[0]  = (uint8_t)(t[0]);
    s[1]  = (uint8_t)(t[0] >> 8);
    s[2]  = (uint8_t)(t[0] >> 16);
    s[3]  = (uint8_t)((t[0] >> 24) | (t[1] << 2));
    s[4]  = (uint8_t)(t[1] >> 6);
    s[5]  = (uint8_t)(t[1] >> 14);
    s[6]  = (uint8_t)((t[1] >> 22) | (t[2] << 3));
    s[7]  = (uint8_t)(t[2] >> 5);
    s[8]  = (uint8_t)(t[2] >> 13);
    s[9]  = (uint8_t)((t[2] >> 21) | (t[3] << 5));
    s[10] = (uint8_t)(t[3] >> 3);
    s[11] = (uint8_t)(t[3] >> 11);
    s[12] = (uint8_t)((t[3] >> 19) | (t[4] << 6));
    s[13] = (uint8_t)(t[4] >> 2);
    s[14] = (uint8_t)(t[4] >> 10);
    s[15] = (uint8_t)(t[4] >> 18);
    s[16] = (uint8_t)(t[5]);
    s[17] = (uint8_t)(t[5] >> 8);
    s[18] = (uint8_t)(t[5] >> 16);
    s[19] = (uint8_t)((t[5] >> 24) | (t[6] << 1));
    s[20] = (uint8_t)(t[6] >> 7);
    s[21] = (uint8_t)(t[6] >> 15);
    s[22] = (uint8_t)((t[6] >> 23) | (t[7] << 3));
    s[23] = (uint8_t)(t[7] >> 5);
    s[24] = (uint8_t)(t[7] >> 13);
    s[25] = (uint8_t)((t[7] >> 21) | (t[8] << 4));
    s[26] = (uint8_t)(t[8] >> 4);
    s[27] = (uint8_t)(t[8] >> 12);
    s[28] = (uint8_t)((t[8] >> 20) | (t[9] << 6));
    s[29] = (uint8_t)(t[9] >> 2);
    s[30] = (uint8_t)(t[9] >> 10);
    s[31] = (uint8_t)(t[9] >> 18);
}

// fe_add: h = f + g
static void fe_add(fe h, const fe f, const fe g) {
    int i;
    for (i = 0; i < 10; i++) h[i] = f[i] + g[i];
}

// fe_sub: h = f - g
// Uses 2*p bias to keep values positive
static void fe_sub(fe h, const fe f, const fe g) {
    // 2*p in limb representation ensures non-negative intermediate results
    static const int64_t bias[10] = {
        0x7ffffda, 0x3fffffe, 0x7fffffe, 0x3fffffe, 0x7fffffe,
        0x3fffffe, 0x7fffffe, 0x3fffffe, 0x7fffffe, 0x3fffffe
    };
    int i;
    int64_t carry;
    for (i = 0; i < 10; i++) h[i] = f[i] - g[i] + bias[i];
    // Carry normalize
    for (i = 0; i < 9; i++) {
        if (i & 1) {
            carry = h[i] >> 25;
            h[i] &= 0x1ffffff;
        } else {
            carry = h[i] >> 26;
            h[i] &= 0x3ffffff;
        }
        h[i+1] += carry;
    }
    carry = h[9] >> 25;
    h[9] &= 0x1ffffff;
    h[0] += carry * 19;
}

// fe_mul: h = f * g (schoolbook with reduction)
static void fe_mul(fe h, const fe f, const fe g) {
    int64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    int64_t f5 = f[5], f6 = f[6], f7 = f[7], f8 = f[8], f9 = f[9];
    int64_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
    int64_t g5 = g[5], g6 = g[6], g7 = g[7], g8 = g[8], g9 = g[9];
    int64_t g1_19 = 19*g1, g2_19 = 19*g2, g3_19 = 19*g3, g4_19 = 19*g4;
    int64_t g5_19 = 19*g5, g6_19 = 19*g6, g7_19 = 19*g7, g8_19 = 19*g8, g9_19 = 19*g9;
    int64_t f1_2 = 2*f1, f3_2 = 2*f3, f5_2 = 2*f5, f7_2 = 2*f7, f9_2 = 2*f9;

    int64_t h0 = f0*g0 + f1_2*g9_19 + f2*g8_19 + f3_2*g7_19 + f4*g6_19 + f5_2*g5_19 + f6*g4_19 + f7_2*g3_19 + f8*g2_19 + f9_2*g1_19;
    int64_t h1 = f0*g1 + f1*g0 + f2*g9_19 + f3*g8_19 + f4*g7_19 + f5*g6_19 + f6*g5_19 + f7*g4_19 + f8*g3_19 + f9*g2_19;
    int64_t h2 = f0*g2 + f1_2*g1 + f2*g0 + f3_2*g9_19 + f4*g8_19 + f5_2*g7_19 + f6*g6_19 + f7_2*g5_19 + f8*g4_19 + f9_2*g3_19;
    int64_t h3 = f0*g3 + f1*g2 + f2*g1 + f3*g0 + f4*g9_19 + f5*g8_19 + f6*g7_19 + f7*g6_19 + f8*g5_19 + f9*g4_19;
    int64_t h4 = f0*g4 + f1_2*g3 + f2*g2 + f3_2*g1 + f4*g0 + f5_2*g9_19 + f6*g8_19 + f7_2*g7_19 + f8*g6_19 + f9_2*g5_19;
    int64_t h5 = f0*g5 + f1*g4 + f2*g3 + f3*g2 + f4*g1 + f5*g0 + f6*g9_19 + f7*g8_19 + f8*g7_19 + f9*g6_19;
    int64_t h6 = f0*g6 + f1_2*g5 + f2*g4 + f3_2*g3 + f4*g2 + f5_2*g1 + f6*g0 + f7_2*g9_19 + f8*g8_19 + f9_2*g7_19;
    int64_t h7 = f0*g7 + f1*g6 + f2*g5 + f3*g4 + f4*g3 + f5*g2 + f6*g1 + f7*g0 + f8*g9_19 + f9*g8_19;
    int64_t h8 = f0*g8 + f1_2*g7 + f2*g6 + f3_2*g5 + f4*g4 + f5_2*g3 + f6*g2 + f7_2*g1 + f8*g0 + f9_2*g9_19;
    int64_t h9 = f0*g9 + f1*g8 + f2*g7 + f3*g6 + f4*g5 + f5*g4 + f6*g3 + f7*g2 + f8*g1 + f9*g0;

    int64_t carry;
    carry = h0 >> 26; h1 += carry; h0 &= 0x3ffffff;
    carry = h4 >> 26; h5 += carry; h4 &= 0x3ffffff;
    carry = h1 >> 25; h2 += carry; h1 &= 0x1ffffff;
    carry = h5 >> 25; h6 += carry; h5 &= 0x1ffffff;
    carry = h2 >> 26; h3 += carry; h2 &= 0x3ffffff;
    carry = h6 >> 26; h7 += carry; h6 &= 0x3ffffff;
    carry = h3 >> 25; h4 += carry; h3 &= 0x1ffffff;
    carry = h7 >> 25; h8 += carry; h7 &= 0x1ffffff;
    carry = h4 >> 26; h5 += carry; h4 &= 0x3ffffff;
    carry = h8 >> 26; h9 += carry; h8 &= 0x3ffffff;
    carry = h9 >> 25; h0 += 19 * carry; h9 &= 0x1ffffff;
    carry = h0 >> 26; h1 += carry; h0 &= 0x3ffffff;

    h[0]=h0; h[1]=h1; h[2]=h2; h[3]=h3; h[4]=h4;
    h[5]=h5; h[6]=h6; h[7]=h7; h[8]=h8; h[9]=h9;
}

// fe_sq: h = f^2
static void fe_sq(fe h, const fe f) {
    fe_mul(h, f, f);
}

// fe_invert: h = f^(-1) mod p using Fermat's little theorem: f^(p-2)
static void fe_invert(fe out, const fe z) {
    fe t0, t1, t2, t3;
    int i;

    fe_sq(t0, z);
    fe_sq(t1, t0);
    fe_sq(t1, t1);
    fe_mul(t1, z, t1);
    fe_mul(t0, t0, t1);
    fe_sq(t2, t0);
    fe_mul(t1, t1, t2);
    fe_sq(t2, t1);
    for (i = 0; i < 4; i++) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t2, t1);
    for (i = 0; i < 9; i++) fe_sq(t2, t2);
    fe_mul(t2, t2, t1);
    fe_sq(t3, t2);
    for (i = 0; i < 19; i++) fe_sq(t3, t3);
    fe_mul(t2, t3, t2);
    fe_sq(t2, t2);
    for (i = 0; i < 9; i++) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t2, t1);
    for (i = 0; i < 49; i++) fe_sq(t2, t2);
    fe_mul(t2, t2, t1);
    fe_sq(t3, t2);
    for (i = 0; i < 99; i++) fe_sq(t3, t3);
    fe_mul(t2, t3, t2);
    fe_sq(t2, t2);
    for (i = 0; i < 49; i++) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t1, t1);       // z^(2^251 - 2)
    fe_sq(t1, t1);       // z^(2^252 - 4)
    fe_sq(t1, t1);       // z^(2^253 - 8)
    fe_sq(t1, t1);       // z^(2^254 - 16)
    fe_sq(t1, t1);       // z^(2^255 - 32)
    fe_mul(out, t1, t0); // z^(2^255 - 32 + 11) = z^(2^255 - 21) = z^(p-2)
}

// Constant-time conditional swap
static void fe_cswap(fe f, fe g, int b) {
    int64_t mask = -(int64_t)b;
    int i;
    for (i = 0; i < 10; i++) {
        int64_t x = mask & (f[i] ^ g[i]);
        f[i] ^= x;
        g[i] ^= x;
    }
}

// a24 = 121666 (constant for Curve25519 Montgomery ladder)
static const fe fe_a24 = { 121666, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

// X25519 scalar multiplication (Montgomery ladder)
static void x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32],
                               const uint8_t point[32]) {
    fe x1, x2, z2, x3, z3, tmp0, tmp1;
    uint8_t e[32];
    int pos, swap, b;

    memcpy(e, scalar, 32);

    fe_frombytes(x1, point);
    fe_one(x2);
    fe_zero(z2);
    fe_copy(x3, x1);
    fe_one(z3);

    swap = 0;

    for (pos = 254; pos >= 0; pos--) {
        b = (e[pos >> 3] >> (pos & 7)) & 1;
        swap ^= b;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = b;

        fe_sub(tmp0, x3, z3);
        fe_sub(tmp1, x2, z2);
        fe_add(x2, x2, z2);
        fe_add(z2, x3, z3);

        fe_mul(z3, tmp0, x2);
        fe_mul(z2, z2, tmp1);

        fe_sq(tmp0, tmp1);
        fe_sq(tmp1, x2);

        fe_add(x3, z3, z2);
        fe_sub(z2, z3, z2);

        fe_mul(x2, tmp1, tmp0);
        fe_sub(tmp1, tmp1, tmp0);
        fe_sq(z2, z2);
        fe_mul(z3, fe_a24, tmp1);
        fe_add(tmp0, tmp0, z3);
        fe_mul(z3, x1, z2);
        fe_mul(z2, tmp1, tmp0);
        fe_sq(x3, x3);
    }

    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);

    fe_invert(z2, z2);
    fe_mul(x2, x2, z2);
    fe_tobytes(out, x2);
}

// Basepoint: 9
static const uint8_t basepoint[32] = { 9 };

void x25519_clamp(uint8_t key[32]) {
    key[0]  &= 248;
    key[31] &= 127;
    key[31] |= 64;
}

int x25519_keygen(uint8_t privkey[32], uint8_t pubkey[32]) {
    if (crypto_random_bytes(privkey, 32) != 0) return -1;
    x25519_clamp(privkey);
    x25519_scalarmult(pubkey, privkey, basepoint);
    return 0;
}

int x25519_shared_secret(const uint8_t privkey[32],
                          const uint8_t peer_pubkey[32],
                          uint8_t shared[32]) {
    x25519_scalarmult(shared, privkey, peer_pubkey);

    // Check for all-zero output (low-order point attack)
    uint8_t zero_check = 0;
    int i;
    for (i = 0; i < 32; i++) zero_check |= shared[i];
    if (zero_check == 0) return -1;

    return 0;
}
