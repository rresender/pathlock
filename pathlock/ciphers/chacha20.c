/* ---- cipher: ChaCha20 (RFC 8439), 32-byte key, 12-byte nonce, counter from 0 ---- */
#define CHACHA_QR(a, b, c, d)                \
    a += b; d ^= a; d = ROTL(d, 16);         \
    c += d; b ^= c; b = ROTL(b, 12);         \
    a += b; d ^= a; d = ROTL(d, 8);          \
    c += d; b ^= c; b = ROTL(b, 7);

static void chacha20_block(const uint8_t key[32], uint32_t counter,
                           const uint8_t n[12], uint8_t out[64])
{
    uint32_t s[16] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };
    uint32_t x[16];

    for (int i = 0; i < 8; i++)
        s[4 + i] = le32(key + 4 * i);
    s[12] = counter;
    s[13] = le32(n);
    s[14] = le32(n + 4);
    s[15] = le32(n + 8);
    memcpy(x, s, sizeof x);

    for (int r = 0; r < 10; r++) {
        CHACHA_QR(x[0], x[4], x[8],  x[12]);
        CHACHA_QR(x[1], x[5], x[9],  x[13]);
        CHACHA_QR(x[2], x[6], x[10], x[14]);
        CHACHA_QR(x[3], x[7], x[11], x[15]);
        CHACHA_QR(x[0], x[5], x[10], x[15]);
        CHACHA_QR(x[1], x[6], x[11], x[12]);
        CHACHA_QR(x[2], x[7], x[8],  x[13]);
        CHACHA_QR(x[3], x[4], x[9],  x[14]);
    }
    for (int i = 0; i < 16; i++)
        put_le32(out + 4 * i, x[i] + s[i]);
}

static void cipher_xor(const uint8_t key[32], const uint8_t iv[IV_LEN],
                       const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t ks[64];
    for (size_t off = 0; off < len; off += 64) {
        chacha20_block(key, (uint32_t)(off / 64), iv, ks);
        for (size_t j = 0; j < 64 && off + j < len; j++)
            out[off + j] = in[off + j] ^ ks[j];
    }
}
