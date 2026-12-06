/* ---- cipher: Salsa20/20, 32-byte key, 8-byte nonce, 64-bit counter from 0 ---- */
#define SALSA_QR(a, b, c, d)                 \
    b ^= ROTL(a + d, 7);                     \
    c ^= ROTL(b + a, 9);                     \
    d ^= ROTL(c + b, 13);                    \
    a ^= ROTL(d + c, 18);

static void salsa20_block(const uint8_t key[32], uint64_t counter,
                          const uint8_t n[8], uint8_t out[64])
{
    uint32_t s[16], x[16];

    s[0] = 0x61707865; s[5] = 0x3320646e; s[10] = 0x79622d32; s[15] = 0x6b206574;
    for (int i = 0; i < 4; i++) {
        s[1 + i] = le32(key + 4 * i);
        s[11 + i] = le32(key + 16 + 4 * i);
    }
    s[6] = le32(n);
    s[7] = le32(n + 4);
    s[8] = (uint32_t)counter;
    s[9] = (uint32_t)(counter >> 32);
    memcpy(x, s, sizeof x);

    for (int r = 0; r < 10; r++) {
        SALSA_QR(x[0],  x[4],  x[8],  x[12]);   /* columns */
        SALSA_QR(x[5],  x[9],  x[13], x[1]);
        SALSA_QR(x[10], x[14], x[2],  x[6]);
        SALSA_QR(x[15], x[3],  x[7],  x[11]);
        SALSA_QR(x[0],  x[1],  x[2],  x[3]);    /* rows */
        SALSA_QR(x[5],  x[6],  x[7],  x[4]);
        SALSA_QR(x[10], x[11], x[8],  x[9]);
        SALSA_QR(x[15], x[12], x[13], x[14]);
    }
    for (int i = 0; i < 16; i++)
        put_le32(out + 4 * i, x[i] + s[i]);
}

static void cipher_xor(const uint8_t key[32], const uint8_t iv[IV_LEN],
                       const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t ks[64];
    for (size_t off = 0; off < len; off += 64) {
        salsa20_block(key, (uint64_t)(off / 64), iv, ks);
        for (size_t j = 0; j < 64 && off + j < len; j++)
            out[off + j] = in[off + j] ^ ks[j];
    }
}
