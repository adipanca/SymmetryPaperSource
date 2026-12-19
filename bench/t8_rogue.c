/*
 * t8_rogue.c — T8 over RADIUS: build the DN-AAA record of a rogue responder
 * that holds the leaked current one-time sk_B of a UE (and the UE's public
 * pk_A, VK_I, ID_CRED_I) but not the DN-AAA's ML-DSA key: it signs sigma_R
 * with a fresh ML-DSA-44 key of its own.
 *
 *   t8_rogue <honest record dir> <rogue record dir> [other]
 *
 * "other": the rogue also uses another ID_CRED_R (0x000066) instead of the
 * DN-AAA's. A radiusd serving <rogue record dir>/.. is the rogue responder.
 */
#include "edhoc4.h"
#include "edhoc4_db.h"

#include <sodium.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static int copy_file(const char *from, const char *to, size_t len) {
    uint8_t buf[4096];
    FILE *f = fopen(from, "rb"), *g = NULL;
    size_t n = f ? fread(buf, 1, sizeof(buf), f) : 0;
    if (f) fclose(f);
    if (n != len || !(g = fopen(to, "wb"))) return -1;
    n = fwrite(buf, 1, len, g);
    fclose(g);
    return n == len ? 0 : -1;
}

int main(int argc, char **argv) {
    char p[1024], q[1024];
    edhoc4_creds srv, rogue;
    uint8_t pk_a[E4_XWING_PK];
    if (argc < 3) {
        fprintf(stderr, "usage: t8_rogue <honest record dir> <rogue record dir> [other]\n");
        return 2;
    }
    if (sodium_init() < 0) return 1;
    snprintf(p, sizeof(p), "%s/rec.bin", argv[1]);
    if (edhoc4_rec_load(p, -1, &srv, pk_a, NULL) != E4_OK) {
        fprintf(stderr, "load %s failed\n", p);
        return 1;
    }
    uint8_t id_other[E4_ID_CRED] = {0x00, 0x00, 0x66};
    if (edhoc4_gen_creds(&rogue, argc > 3 ? id_other : srv.id_cred) != E4_OK) return 1;
    memcpy(rogue.kem_sk, srv.kem_sk, E4_XWING_SK); /* leaked sk_B */
    memcpy(rogue.kem_pk, srv.kem_pk, E4_XWING_PK);
    mkdir(argv[2], 0700);
    snprintf(q, sizeof(q), "%s/rec.bin", argv[2]);
    if (edhoc4_rec_create(q, &rogue, pk_a) != E4_OK) return 1;
    snprintf(p, sizeof(p), "%s/ue.vk", argv[1]);
    snprintf(q, sizeof(q), "%s/ue.vk", argv[2]);
    if (copy_file(p, q, E4_MLDSA_PK)) return 1;
    snprintf(p, sizeof(p), "%s/id_cred", argv[1]);
    snprintf(q, sizeof(q), "%s/id_cred", argv[2]);
    if (copy_file(p, q, E4_ID_CRED)) return 1;
    printf("rogue record: leaked sk_B, own ML-DSA-44 key, ID_CRED_R %02x%02x%02x\n", rogue.id_cred[0], rogue.id_cred[1],
           rogue.id_cred[2]);
    sodium_memzero(&srv, sizeof(srv));
    sodium_memzero(&rogue, sizeof(rogue));
    return 0;
}
