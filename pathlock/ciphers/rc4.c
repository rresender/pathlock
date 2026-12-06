/* ---- cipher: RC4 keyed with key || iv ---- */
static void cipher_xor(const uint8_t key[32], const uint8_t iv[IV_LEN],
                       const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t k[32 + IV_LEN], S[256], t;
    unsigned i, j;

    memcpy(k, key, 32);
    memcpy(k + 32, iv, IV_LEN);

    for (i = 0; i < 256; i++)                  /* KSA */
        S[i] = (uint8_t)i;
    for (i = 0, j = 0; i < 256; i++) {
        j = (j + S[i] + k[i % sizeof k]) & 0xff;
        t = S[i]; S[i] = S[j]; S[j] = t;
    }

    i = j = 0;                                 /* PRGA */
    for (size_t n = 0; n < len; n++) {
        i = (i + 1) & 0xff;
        j = (j + S[i]) & 0xff;
        t = S[i]; S[i] = S[j]; S[j] = t;
        out[n] = in[n] ^ S[(S[i] + S[j]) & 0xff];
    }
}
