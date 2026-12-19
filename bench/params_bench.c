/*
 * params_bench.c — primitive timings for the alternative parameter sets of
 * the proposal (no protocol build): ML-KEM-512 / ML-KEM-768 (KeyGen, Encaps,
 * Decaps) and ML-DSA-44 / ML-DSA-65 (KeyGen, Sign, Verify), PQClean clean
 * implementations, plus the X25519 half of X-Wing (libsodium) and the
 * SHA3-256 combiner. X-Wing-n = ML-KEM-n + X25519 + combiner:
 *   KeyGen = ML-KEM KeyGen + X25519 KeyGen
 *   Encaps = ML-KEM Encaps + X25519 KeyGen + X25519 DH + combiner
 *   Decaps = ML-KEM Decaps + X25519 DH + combiner
 * Per party and handshake the proposal runs one X-Wing KeyGen (next key,
 * moved out of the handshake by the pregen pool), one Encaps, one Decaps,
 * one ML-DSA Sign and one Verify (both parties alike).
 *
 *   params_bench [iters] [--csv F]       (default 3000)
 */
#define _POSIX_C_SOURCE 199309L
#include <sodium.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fips202.h"

#define DECL_KEM(P)                                                                                                    \
    int P##_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);                                                              \
    int P##_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);                                               \
    int P##_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
#define DECL_SIG(P)                                                                                                    \
    int P##_crypto_sign_keypair(uint8_t *pk, uint8_t *sk);                                                             \
    int P##_crypto_sign_signature(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);     \
    int P##_crypto_sign_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
DECL_KEM(PQCLEAN_MLKEM512_CLEAN)
DECL_KEM(PQCLEAN_MLKEM768_CLEAN)
DECL_SIG(PQCLEAN_MLDSA44_CLEAN)
DECL_SIG(PQCLEAN_MLDSA65_CLEAN)

static double now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static int cmp_d(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static int N = 3000;
static double *T;

typedef struct {
    double mean, median;
} stat_t;

static stat_t summarize(void) {
    double s = 0;
    for (int i = 0; i < N; i++) s += T[i];
    qsort(T, N, sizeof(double), cmp_d);
    return (stat_t){s / N, T[N / 2]};
}

/* time one statement N times (after N/10 warm-up runs) */
#define TIME(stmt)                                                                                                     \
    ({                                                                                                                 \
        for (int i_ = 0; i_ < N / 10; i_++) { stmt; }                                                                  \
        for (int i_ = 0; i_ < N; i_++) {                                                                               \
            double t0_ = now_us();                                                                                     \
            stmt;                                                                                                      \
            T[i_] = now_us() - t0_;                                                                                    \
        }                                                                                                              \
        summarize();                                                                                                   \
    })

typedef struct {
    const char *name;
    stat_t kg, enc, dec;
} kem_t;
typedef struct {
    const char *name;
    stat_t kg, sign, vrfy;
} sig_t_;

int main(int argc, char **argv) {
    const char *csv = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--csv") && i + 1 < argc)
            csv = argv[++i];
        else
            N = atoi(argv[i]);
    }
    if (N < 10 || sodium_init() < 0) return 1;
    T = malloc(sizeof(double) * N);
    static uint8_t pk[4096], sk[8192], ct[4096], ss[64], sig[8192], msg[32 + 3 + 16];
    size_t siglen;
    randombytes_buf(msg, sizeof(msg));

    /* X25519 half and combiner */
    uint8_t xs[32], xp[32], xd[32], comb_in[32 + 32 + 32 + 32 + 6];
    stat_t x_kg = TIME((randombytes_buf(xs, 32), crypto_scalarmult_base(xp, xs)));
    stat_t x_dh = TIME(if (crypto_scalarmult(xd, xs, xp) != 0) xd[0] ^= 1);
    stat_t comb = TIME(sha3_256(ss, comb_in, sizeof(comb_in)));

    kem_t kem[2] = {{"ML-KEM-512", {0, 0}, {0, 0}, {0, 0}}, {"ML-KEM-768", {0, 0}, {0, 0}, {0, 0}}};
    kem[0].kg = TIME(PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(pk, sk));
    kem[0].enc = TIME(PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc(ct, ss, pk));
    kem[0].dec = TIME(PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss, ct, sk));
    kem[1].kg = TIME(PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk));
    kem[1].enc = TIME(PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss, pk));
    kem[1].dec = TIME(PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, sk));

    sig_t_ sg[2] = {{"ML-DSA-44", {0, 0}, {0, 0}, {0, 0}}, {"ML-DSA-65", {0, 0}, {0, 0}, {0, 0}}};
    sg[0].kg = TIME(PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk));
    sg[0].sign = TIME(PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig, &siglen, msg, sizeof(msg), sk));
    sg[0].vrfy = TIME(PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, siglen, msg, sizeof(msg), pk));
    sg[1].kg = TIME(PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk, sk));
    sg[1].sign = TIME(PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(sig, &siglen, msg, sizeof(msg), sk));
    sg[1].vrfy = TIME(PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(sig, siglen, msg, sizeof(msg), pk));

    FILE *cf = csv ? fopen(csv, "w") : NULL;
    if (cf) fprintf(cf, "primitive,operation,mean_us,median_us,iters\n");
    printf("primitive timings, %d iterations (us, mean / median)\n", N);
#define ROW(p, o, s)                                                                                                   \
    do {                                                                                                               \
        printf("  %-10s %-7s %8.2f %8.2f\n", p, o, (s).mean, (s).median);                                              \
        if (cf) fprintf(cf, "%s,%s,%.3f,%.3f,%d\n", p, o, (s).mean, (s).median, N);                                    \
    } while (0)
    ROW("X25519", "KeyGen", x_kg);
    ROW("X25519", "DH", x_dh);
    ROW("SHA3-256", "combine", comb);
    for (int k = 0; k < 2; k++) {
        ROW(kem[k].name, "KeyGen", kem[k].kg);
        ROW(kem[k].name, "Encaps", kem[k].enc);
        ROW(kem[k].name, "Decaps", kem[k].dec);
    }
    for (int k = 0; k < 2; k++) {
        ROW(sg[k].name, "KeyGen", sg[k].kg);
        ROW(sg[k].name, "Sign", sg[k].sign);
        ROW(sg[k].name, "Verify", sg[k].vrfy);
    }

    /* per-party compute of the proposal (medians), per parameter set */
    printf("\nper-party compute of the proposal (median, us): KeyGen(next) + Encaps + Decaps + Sign + Verify\n");
    printf("  %-26s %9s %9s %9s %9s %9s %9s %12s\n", "set", "KeyGen", "Encaps", "Decaps", "Sign", "Verify", "in-hs",
           "in-hs+KeyGen");
    if (cf)
        fprintf(cf, "\nset,xwing_keygen_us,xwing_encaps_us,xwing_decaps_us,sign_us,verify_us,per_party_pregen_us,"
                    "per_party_inline_us\n");
    static const struct {
        const char *name;
        int kem, sig;
    } sets[] = {
        {"(ML-KEM-768, ML-DSA-44)", 1, 0}, {"(ML-KEM-768, ML-DSA-65)", 1, 1}, {"(ML-KEM-512, ML-DSA-44)", 0, 0}};
    for (int s = 0; s < 3; s++) {
        const kem_t *k = &kem[sets[s].kem];
        const sig_t_ *g = &sg[sets[s].sig];
        double kg = k->kg.median + x_kg.median;
        double en = k->enc.median + x_kg.median + x_dh.median + comb.median;
        double de = k->dec.median + x_dh.median + comb.median;
        double hs = en + de + g->sign.median + g->vrfy.median;
        printf("  %-26s %9.1f %9.1f %9.1f %9.1f %9.1f %9.1f %12.1f\n", sets[s].name, kg, en, de, g->sign.median,
               g->vrfy.median, hs, hs + kg);
        if (cf)
            fprintf(cf, "\"%s\",%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f\n", sets[s].name, kg, en, de, g->sign.median,
                    g->vrfy.median, hs, hs + kg);
    }
    if (cf) fclose(cf);
    free(T);
    return 0;
}
