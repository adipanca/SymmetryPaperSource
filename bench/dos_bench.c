/*
 * dos_bench.c — DN-AAA CPU time per message_1, by class (DoS cost):
 *
 *   unknown   KeyID_B not in the index           (index lookup only)
 *   replay    a message_1 that already started a session, sent again
 *             (SHA-256(ct_B) found in the replay ring)
 *   forged    valid KeyID_B, random ct_B          (1 Decaps, AEAD fails)
 *   valid     fresh message_1 -> message_2        (Decaps, KeyGen from the
 *             pool, Encaps, Sign: the full responder cost of message_1)
 *
 * Each class runs N times through edhoc4_db_handle_msg1 on a real record
 * (page cache warm), timed with the thread CPU clock; the UE's message_1
 * is made outside the clock (making it needs no Decaps and no signature).
 * The X-Wing Decaps and ML-DSA signatures per class are counted.
 *
 *   dos_bench [N] [dir] [--csv F]     (default 10000, ./dos_bench.tmp)
 */
#define _DEFAULT_SOURCE
#include "edhoc4.h"
#include "edhoc4_db.h"

#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static double cpu_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static int cmp_d(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void write_raw(const char *dir, const char *name, const void *b, size_t n) {
    char p[1024];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    FILE *f = fopen(p, "wb");
    if (f) {
        fwrite(b, 1, n, f);
        fclose(f);
    }
}

int main(int argc, char **argv) {
    int n = 10000;
    const char *root = "dos_bench.tmp", *csv = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--csv") && i + 1 < argc)
            csv = argv[++i];
        else if (argv[i][0] >= '0' && argv[i][0] <= '9')
            n = atoi(argv[i]);
        else
            root = argv[i];
    }
    if (sodium_init() < 0) return 1;

    /* one DN-AAA record and its UE */
    char d[1100], db[1024], p[1200];
    edhoc4_creds srv, ue;
    uint8_t id_srv[E4_ID_CRED] = {0, 0, 2}, id_ue[E4_ID_CRED] = {0, 0, 1};
    edhoc4_gen_creds(&srv, id_srv);
    edhoc4_gen_creds(&ue, id_ue);
    snprintf(db, sizeof(db), "%s/edhoc_db", root);
    snprintf(d, sizeof(d), "%s/ue1", db);
    mkdir(root, 0700);
    mkdir(db, 0700);
    mkdir(d, 0700);
    snprintf(p, sizeof(p), "%s/rec.bin", d);
    if (edhoc4_rec_create(p, &srv, ue.kem_pk) != E4_OK) return 1;
    write_raw(d, "ue.vk", ue.sig_vk, E4_MLDSA_PK);
    write_raw(d, "id_cred", ue.id_cred, E4_ID_CRED);
    edhoc4_db_index *idx = edhoc4_db_index_open(db, NULL, NULL);
    if (!idx) return 1;
    edhoc4_pool_config(E4_NEXT_KEYGEN_PREGEN, 64);
    edhoc4_pool_fill(64);

    static uint8_t m1[E4_MAX_MSG], m2[E4_MAX_MSG], fake[E4_MAX_MSG];
    size_t n1, n2;
    edhoc4_ctx I, R;
    edhoc4_db_rec rec;
    double *t = malloc(sizeof(double) * n);
    static const char *cls[] = {"unknown", "replay", "forged", "valid"};
    static const int want[] = {E4_ERR_PEER, E4_ERR_REPLAY, E4_ERR_AEAD, E4_OK};
    FILE *cf = csv ? fopen(csv, "w") : NULL;
    if (cf) fprintf(cf, "class,n,rc,mean_us,median_us,p99_us,decaps_per_msg,signs_per_msg\n");
    printf("DN-AAA CPU per message_1, %d each (thread CPU time)\n", n);

    /* a message_1 that started a session (for the replay class) */
    edhoc4_init_initiator(&I, &ue, srv.kem_pk);
    edhoc4_pin_peer(&I, srv.id_cred, srv.sig_vk);
    edhoc4_i_make_msg1(&I, m1, sizeof(m1), &n1);
    if (edhoc4_db_handle_msg1(idx, &R, &rec, m1, n1, m2, sizeof(m2), &n2) != E4_OK) return 1;
    edhoc4_ctx_wipe(&R);
    edhoc4_db_rec_wipe(&rec);

    for (int c = 0; c < 4; c++) {
        unsigned long d0 = edhoc4_decaps_count(), s0 = edhoc4_sign_count();
        int bad = 0;
        for (int i = 0; i < n; i++) {
            const uint8_t *msg = m1;
            if (c == 0) { /* random KeyID */
                memcpy(fake, m1, n1);
                randombytes_buf(fake, E4_KEYID_LEN);
                msg = fake;
            } else if (c == 2) { /* valid KeyID, random ct_B */
                memcpy(fake, m1, n1);
                randombytes_buf(fake + E4_KEYID_LEN, E4_XWING_CT);
                msg = fake;
            } else if (c == 3) { /* fresh message_1 of the UE */
                edhoc4_init_initiator(&I, &ue, srv.kem_pk);
                edhoc4_pin_peer(&I, srv.id_cred, srv.sig_vk);
                edhoc4_i_make_msg1(&I, fake, sizeof(fake), &n1);
                msg = fake;
                edhoc4_pool_fill(64); /* outside the clock */
            }
            double t0 = cpu_us();
            int rc = edhoc4_db_handle_msg1(idx, &R, &rec, msg, n1, m2, sizeof(m2), &n2);
            t[i] = cpu_us() - t0;
            bad += rc != want[c];
            edhoc4_ctx_wipe(&R);
            edhoc4_db_rec_wipe(&rec);
        }
        double dec = (double)(edhoc4_decaps_count() - d0) / n, sig = (double)(edhoc4_sign_count() - s0) / n;
        qsort(t, n, sizeof(double), cmp_d);
        double sum = 0;
        for (int i = 0; i < n; i++) sum += t[i];
        printf("  %-8s rc %-34s mean %8.2f us  median %8.2f us  p99 %8.2f us  Decaps %.2f  Sign %.2f%s\n", cls[c],
               edhoc4_strerror(want[c]), sum / n, t[n / 2], t[(int)(n * 0.99)], dec, sig,
               bad ? "  (UNEXPECTED rc)" : "");
        if (cf)
            fprintf(cf, "%s,%d,%s,%.3f,%.3f,%.3f,%.3f,%.3f\n", cls[c], n, edhoc4_strerror(want[c]), sum / n, t[n / 2],
                    t[(int)(n * 0.99)], dec, sig);
    }
    if (cf) fclose(cf);
    edhoc4_db_index_free(idx);
    sodium_memzero(&srv, sizeof(srv));
    sodium_memzero(&ue, sizeof(ue));
    snprintf(p, sizeof(p), "rm -rf '%s'", root);
    if (system(p) != 0) return 1;
    free(t);
    return 0;
}
