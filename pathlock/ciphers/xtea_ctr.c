/* ---- cipher: XTEA-CTR, key = first 16 bytes ^ last 16 bytes, big-endian words ---- */
static inline uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | (uint32_t)p[3];
}

static void xtea_encrypt(uint32_t v[2], const uint32_t k[4])
{
    uint32_t v0 = v[0], v1 = v[1], sum = 0;
    const uint32_t delta = 0x9e3779b9;

    for (int i = 0; i < 32; i++) {
        v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + k[sum & 3]);
        sum += delta;
        v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + k[(sum >> 11) & 3]);
    }
    v[0] = v0;
    v[1] = v1;
}

static void cipher_xor(const uint8_t key[32], const uint8_t iv[IV_LEN],
                       const uint8_t *in, uint8_t *out, size_t len)
{
    uint32_t k[4];
    for (int i = 0; i < 4; i++)
        k[i] = be32(key + 4 * i) ^ be32(key + 16 + 4 * i);

    uint64_t ctr = (uint64_t)be32(iv) << 32 | be32(iv + 4);
    for (size_t off = 0; off < len; off += 8, ctr++) {
        uint32_t v[2] = { (uint32_t)(ctr >> 32), (uint32_t)ctr };
        uint8_t ks[8];
        xtea_encrypt(v, k);
        for (int w = 0; w < 2; w++) {
            ks[4 * w + 0] = (uint8_t)(v[w] >> 24);
            ks[4 * w + 1] = (uint8_t)(v[w] >> 16);
            ks[4 * w + 2] = (uint8_t)(v[w] >> 8);
            ks[4 * w + 3] = (uint8_t)v[w];
        }
        for (size_t j = 0; j < 8 && off + j < len; j++)
            out[off + j] = in[off + j] ^ ks[j];
    }
}
