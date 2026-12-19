/*
 * edhoc4_db.c — key records for EAP-EDHOC method 4.
 * See edhoc4_db.h for the layout, the commit order and the UE slot rules.
 */
#define _DEFAULT_SOURCE
#include "edhoc4_db.h"

#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <sodium.h>

static int read_file(const char *dir, const char *name, void *buf, size_t len) {
    char p[1200];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    FILE *f = fopen(p, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, len, f);
    fclose(f);
    return (n == len) ? 0 : -1;
}

static void rec_path(const char *dir, char *p, size_t cap) { snprintf(p, cap, "%s/rec.bin", dir); }

static int lock_rec(const char *dir) {
#ifdef E4_TEST_HOOKS
    extern unsigned long edhoc4_test_rec_locks;
    edhoc4_test_rec_locks++;
#endif
    char p[1400];
    snprintf(p, sizeof(p), "%s/.lock", dir);
    int fd = open(p, O_RDWR | O_CREAT, 0600);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void unlock_rec(int fd) {
    if (fd < 0) return;
    flock(fd, LOCK_UN);
    close(fd);
}

#ifdef E4_TEST_HOOKS
/* dbtest only (built with -DE4_TEST_HOOKS, never in libedhoc4.a) */
unsigned long edhoc4_test_scan_calls; /* index rebuilds */
unsigned long edhoc4_test_rec_locks;  /* record files touched */
int edhoc4_test_crash_point;          /* in commit: 1 before the slot write, 4 torn write,
                                         2 written not flushed, 3 after fdatasync */
int edhoc4_test_in_commit;            /* edhoc4_rec_write also serves the UE */
#define E4_TEST_CRASH(n)                                                                                               \
    do {                                                                                                               \
        if (edhoc4_test_crash_point == (n)) raise(SIGKILL);                                                            \
    } while (0)
#else
#define E4_TEST_CRASH(n)                                                                                               \
    do {                                                                                                               \
    } while (0)
#endif

/* ---- in-memory KeyID index: KeyID_B -> (record id, slot) ---- */

/* replay cache: per KeyID the SHA-256 of the last E4_REPLAY_RING ct_B whose
 * message_1 passed the AEAD. An honest UE encapsulates afresh on every
 * attempt, so the same ct_B under the same KeyID is a replay. The ring lives
 * in the index entry and goes with it (commit/rotation drops the KeyID). */
#define E4_REPLAY_RING 8

typedef struct idx_entry {
    uint8_t kid[E4_KEYID_LEN];
    int slot;
    char id[256];
    uint8_t seen[E4_REPLAY_RING][32];
    unsigned n_seen;
    struct idx_entry *next;
} idx_entry;

/* per-RADIUS-client token bucket for message_1 */
#define E4_RATE_BUCKETS 256
typedef struct rate_ent {
    char client[64];
    double tokens;
    struct timespec last;
    int used;
} rate_ent;

struct edhoc4_db_index {
    char root[1024];
    pthread_mutex_t mu;
    idx_entry **bucket;
    size_t n_bucket, n_entry;
    edhoc4_db_stats stats;        /* under mu */
    double rate, burst;           /* message_1/s per client; 0 = off */
    rate_ent rl[E4_RATE_BUCKETS]; /* under mu */
};

/* KeyIDs are SHA-256 outputs and only the DN-AAA inserts them; any bytes do */
static size_t idx_slot(const edhoc4_db_index *x, const uint8_t kid[E4_KEYID_LEN]) {
    uint64_t h;
    memcpy(&h, kid, sizeof(h));
    return (size_t)h & (x->n_bucket - 1);
}

static void idx_grow(edhoc4_db_index *x) {
    size_t n = x->n_bucket * 2;
    idx_entry **b = calloc(n, sizeof(*b));
    if (!b) return; /* longer chains, still correct */
    idx_entry **old = x->bucket;
    size_t old_n = x->n_bucket;
    x->bucket = b;
    x->n_bucket = n;
    for (size_t i = 0; i < old_n; i++)
        for (idx_entry *e = old[i], *nx; e; e = nx) {
            nx = e->next;
            size_t k = idx_slot(x, e->kid);
            e->next = b[k];
            b[k] = e;
        }
    free(old);
}

/* record ids name a directory under root: no path separators, no dot files */
static int valid_id(const char *id) {
    if (!id || !*id || id[0] == '.' || strlen(id) > 200) return 0;
    for (const char *p = id; *p; p++)
        if (*p == '/' || *p == '\\' || *p == '\n') return 0;
    return 1;
}

int edhoc4_db_index_put(edhoc4_db_index *x, const uint8_t kid[E4_KEYID_LEN], const char *id, int slot) {
    if (!x || !kid || !valid_id(id)) return E4_ERR_ARG;
    idx_entry *n = calloc(1, sizeof(*n));
    if (!n) return E4_ERR_ARG;
    memcpy(n->kid, kid, E4_KEYID_LEN);
    n->slot = slot;
    snprintf(n->id, sizeof(n->id), "%s", id);
    pthread_mutex_lock(&x->mu);
    size_t k = idx_slot(x, kid);
    for (idx_entry *e = x->bucket[k]; e; e = e->next)
        if (sodium_memcmp(e->kid, kid, E4_KEYID_LEN) == 0) {
            e->slot = slot;
            snprintf(e->id, sizeof(e->id), "%s", id);
            pthread_mutex_unlock(&x->mu);
            free(n);
            return E4_OK;
        }
    n->next = x->bucket[k];
    x->bucket[k] = n;
    if (++x->n_entry > 2 * x->n_bucket) idx_grow(x);
    pthread_mutex_unlock(&x->mu);
    return E4_OK;
}

int edhoc4_db_index_get(edhoc4_db_index *x, const uint8_t kid[E4_KEYID_LEN], char *id, size_t cap, int *slot) {
    int rc = E4_ERR_PEER;
    if (!x || !kid) return E4_ERR_ARG;
    pthread_mutex_lock(&x->mu);
    for (idx_entry *e = x->bucket[idx_slot(x, kid)]; e; e = e->next)
        if (sodium_memcmp(e->kid, kid, E4_KEYID_LEN) == 0) {
            if (id && cap) snprintf(id, cap, "%s", e->id);
            if (slot) *slot = e->slot;
            rc = E4_OK;
            break;
        }
    pthread_mutex_unlock(&x->mu);
    return rc;
}

int edhoc4_db_index_del(edhoc4_db_index *x, const uint8_t kid[E4_KEYID_LEN], const char *id) {
    if (!x || !kid) return E4_ERR_ARG;
    pthread_mutex_lock(&x->mu);
    for (idx_entry **pp = &x->bucket[idx_slot(x, kid)]; *pp; pp = &(*pp)->next) {
        idx_entry *e = *pp;
        if (sodium_memcmp(e->kid, kid, E4_KEYID_LEN) != 0) continue;
        if (!id || strcmp(e->id, id) == 0) {
            *pp = e->next;
            x->n_entry--;
            free(e);
        }
        break;
    }
    pthread_mutex_unlock(&x->mu);
    return E4_OK;
}

/* 1 if SHA-256(ct_B) is in the ring of kid (mu held) */
static idx_entry *idx_find(edhoc4_db_index *x, const uint8_t kid[E4_KEYID_LEN]) {
    for (idx_entry *e = x->bucket[idx_slot(x, kid)]; e; e = e->next)
        if (sodium_memcmp(e->kid, kid, E4_KEYID_LEN) == 0) return e;
    return NULL;
}

static int replay_seen(edhoc4_db_index *x, const uint8_t kid[E4_KEYID_LEN], const uint8_t h[32]) {
    int hit = 0;
    pthread_mutex_lock(&x->mu);
    idx_entry *e = idx_find(x, kid);
    if (e) {
        unsigned n = e->n_seen < E4_REPLAY_RING ? e->n_seen : E4_REPLAY_RING;
        for (unsigned i = 0; i < n; i++) hit |= sodium_memcmp(e->seen[i], h, 32) == 0;
    }
    pthread_mutex_unlock(&x->mu);
    return hit;
}

static void replay_add(edhoc4_db_index *x, const uint8_t kid[E4_KEYID_LEN], const uint8_t h[32]) {
    pthread_mutex_lock(&x->mu);
    idx_entry *e = idx_find(x, kid);
    if (e) memcpy(e->seen[e->n_seen++ % E4_REPLAY_RING], h, 32);
    pthread_mutex_unlock(&x->mu);
}

static void stat_inc(edhoc4_db_index *x, unsigned long *ctr) {
    pthread_mutex_lock(&x->mu);
    (*ctr)++;
    pthread_mutex_unlock(&x->mu);
}

void edhoc4_db_stats_get(edhoc4_db_index *x, edhoc4_db_stats *out) {
    if (!x || !out) return;
    pthread_mutex_lock(&x->mu);
    *out = x->stats;
    pthread_mutex_unlock(&x->mu);
}

void edhoc4_db_set_rate(edhoc4_db_index *x, double per_sec, double burst) {
    if (!x) return;
    pthread_mutex_lock(&x->mu);
    x->rate = per_sec > 0 ? per_sec : 0;
    x->burst = burst >= 1 ? burst : 1;
    memset(x->rl, 0, sizeof(x->rl));
    pthread_mutex_unlock(&x->mu);
}

/* token bucket of `client`; 1 = take a token, 0 = over the rate. A full
 * table evicts the bucket the hash names (it restarts full: never stricter
 * than configured). */
static int rate_take(edhoc4_db_index *x, const char *client) {
    if (!client || x->rate <= 0) return 1;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    unsigned long h = 5381;
    for (const char *p = client; *p; p++) h = h * 33 + (unsigned char)*p;
    pthread_mutex_lock(&x->mu);
    rate_ent *r = &x->rl[h % E4_RATE_BUCKETS];
    if (!r->used || strncmp(r->client, client, sizeof(r->client) - 1) != 0) {
        snprintf(r->client, sizeof(r->client), "%s", client);
        r->tokens = x->burst;
        r->last = now;
        r->used = 1;
    }
    double dt = (now.tv_sec - r->last.tv_sec) + (now.tv_nsec - r->last.tv_nsec) / 1e9;
    r->last = now;
    r->tokens += dt * x->rate;
    if (r->tokens > x->burst) r->tokens = x->burst;
    int ok = r->tokens >= 1;
    if (ok)
        r->tokens -= 1;
    else
        x->stats.rej_rate++;
    pthread_mutex_unlock(&x->mu);
    return ok;
}

size_t edhoc4_db_index_count(edhoc4_db_index *x, const char *id) {
    size_t n = 0;
    if (!x) return 0;
    pthread_mutex_lock(&x->mu);
    for (size_t i = 0; i < x->n_bucket; i++)
        for (idx_entry *e = x->bucket[i]; e; e = e->next)
            if (!id || strcmp(e->id, id) == 0) n++;
    pthread_mutex_unlock(&x->mu);
    return n;
}

void edhoc4_db_index_free(edhoc4_db_index *x) {
    if (!x) return;
    for (size_t i = 0; i < x->n_bucket; i++)
        for (idx_entry *e = x->bucket[i], *nx; e; e = nx) {
            nx = e->next;
            free(e);
        }
    free(x->bucket);
    pthread_mutex_destroy(&x->mu);
    free(x);
}

edhoc4_db_index *edhoc4_db_index_open(const char *root, size_t *n_records, size_t *n_keys) {
    DIR *d = root ? opendir(root) : NULL;
    if (!d) return NULL;
    edhoc4_db_index *x = calloc(1, sizeof(*x));
    if (x) x->bucket = calloc(1024, sizeof(*x->bucket));
    if (!x || !x->bucket) {
        free(x);
        closedir(d);
        return NULL;
    }
    x->n_bucket = 1024;
    pthread_mutex_init(&x->mu, NULL);
    snprintf(x->root, sizeof(x->root), "%s", root);
#ifdef E4_TEST_HOOKS
    edhoc4_test_scan_calls++;
#endif
    size_t nr = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        char dir[1300], p[1400];
        edhoc4_rec_info info;
        if (!valid_id(de->d_name)) continue;
        snprintf(dir, sizeof(dir), "%s/%s", root, de->d_name);
        rec_path(dir, p, sizeof(p));
        if (edhoc4_rec_load(p, -1, NULL, NULL, &info) != E4_OK) continue;
        nr++;
        for (int slot = 0; slot < 2; slot++) {
            edhoc4_creds c;
            uint8_t kid[E4_KEYID_LEN];
            if (!info.valid[slot] || edhoc4_rec_load(p, slot, &c, NULL, NULL) != E4_OK) continue;
            edhoc4_keyid(c.kem_pk, kid);
            sodium_memzero(&c, sizeof(c));
            edhoc4_db_index_put(x, kid, de->d_name, slot);
        }
    }
    closedir(d);
    if (n_records) *n_records = nr;
    if (n_keys) *n_keys = x->n_entry;
    return x;
}

/* ---- DN-AAA ---- */

int edhoc4_db_lookup(const uint8_t id_cred[E4_ID_CRED], uint8_t pk_a[E4_XWING_PK], uint8_t vk_i[E4_MLDSA_PK],
                     void *arg) {
    const edhoc4_db_rec *rec = (const edhoc4_db_rec *)arg;
    if (!rec || sodium_memcmp(id_cred, rec->id_cred, E4_ID_CRED) != 0) return -1;
    memcpy(pk_a, rec->ue_pub, E4_XWING_PK);
    memcpy(vk_i, rec->ue_vk, E4_MLDSA_PK);
    return 0;
}

/* zero slot `slot` of a record and drop its KeyID from the table (record
 * lock held) */
static int erase_slot(edhoc4_db_index *idx, const char *id, const char *p, int slot) {
    edhoc4_creds c;
    uint8_t kid[E4_KEYID_LEN];
    if (edhoc4_rec_load(p, slot, &c, NULL, NULL) != E4_OK) return E4_OK;
    edhoc4_keyid(c.kem_pk, kid);
    sodium_memzero(&c, sizeof(c));
    int rc = edhoc4_rec_zero(p, slot, 1);
    if (rc == E4_OK) edhoc4_db_index_del(idx, kid, id);
    return rc;
}

int edhoc4_db_handle_msg1(edhoc4_db_index *idx, edhoc4_ctx *ctx, edhoc4_db_rec *rec, const uint8_t *in, size_t in_len,
                          uint8_t *out, size_t out_cap, size_t *out_len) {
    return edhoc4_db_handle_msg1_from(idx, NULL, ctx, rec, in, in_len, out, out_cap, out_len);
}

int edhoc4_db_handle_msg1_from(edhoc4_db_index *idx, const char *client, edhoc4_ctx *ctx, edhoc4_db_rec *rec,
                               const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    uint8_t h_ct[32];
    char p[1400];
    uint8_t kid[E4_KEYID_LEN];
    struct stat st;
    edhoc4_rec_info info;
    int slot = -1;
    if (!idx || !ctx || !rec) return E4_ERR_ARG;
    memset(rec, 0, sizeof(*rec));

    /* clear KeyID_B -> (record, slot); unknown: rejected from memory, without
     * touching the disk and before any KEM operation */
    if (edhoc4_r_peek_keyid(in, in_len, kid) != E4_OK) return E4_ERR_PARSE;
    if (edhoc4_db_index_get(idx, kid, rec->id, sizeof(rec->id), &slot) != E4_OK) {
        stat_inc(idx, &idx->stats.rej_unknown_keyid);
        return E4_ERR_PEER;
    }
    /* cheap rejections first, from memory (no disk, no KEM): a ct_B already
     * seen under this KeyID, a client over its rate. The replay check is
     * repeated under the record lock below (two copies racing). */
    crypto_hash_sha256(h_ct, in + E4_KEYID_LEN, E4_XWING_CT);
    if (replay_seen(idx, kid, h_ct)) {
        stat_inc(idx, &idx->stats.rej_replay);
        return E4_ERR_REPLAY;
    }
    if (!rate_take(idx, client)) return E4_ERR_RATE;
    rec->idx = idx;
    snprintf(rec->dir, sizeof(rec->dir), "%s/%s", idx->root, rec->id);
    if (stat(rec->dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        edhoc4_db_index_del(idx, kid, rec->id); /* stale entry */
        edhoc4_db_rec_wipe(rec);
        return E4_ERR_PEER;
    }

    rec_path(rec->dir, p, sizeof(p));
    int fd = lock_rec(rec->dir);
    if (fd < 0) {
        edhoc4_db_rec_wipe(rec);
        return E4_ERR_ARG;
    }
    int rc = E4_ERR_PEER;
    /* the record is taken as the index gives it: a KeyID_B that names the
     * wrong record fails the AEAD of message_1 (TH_1 binds KeyID_B), and
     * the core checks the KeyID_B inside PT1 against the clear one */
    int loaded = edhoc4_rec_load(p, slot, &rec->server, rec->ue_pub, &info) == E4_OK;
    if (!loaded) {
        edhoc4_db_index_del(idx, kid, rec->id);
        rc = E4_ERR_KEYID;
    } else if (slot == info.active && read_file(rec->dir, "ue.vk", rec->ue_vk, E4_MLDSA_PK) == 0 &&
               read_file(rec->dir, "id_cred", rec->id_cred, E4_ID_CRED) == 0) {
        /* replay re-check under the record lock: two copies of one
         * message_1 cannot both pass */
        if (replay_seen(idx, kid, h_ct)) {
            stat_inc(idx, &idx->stats.rej_replay);
            rc = E4_ERR_REPLAY;
        } else {
            /* an old sk_B whose erasure did not happen (crash): erase it now */
            if (info.valid[1 - slot]) erase_slot(idx, rec->id, p, 1 - slot);
            rec->slot = slot;
            edhoc4_init_responder(ctx, &rec->server, rec->ue_pub);
            edhoc4_set_lookup(ctx, edhoc4_db_lookup, rec);
            rc = edhoc4_r_handle_msg1(ctx, in, in_len, out, out_cap, out_len);
            if (rc == E4_ERR_AEAD || rc == E4_ERR_KEM) stat_inc(idx, &idx->stats.rej_aead_msg1);
            /* past the AEAD: this ct_B started a session */
            if (rc == E4_OK || rc == E4_ERR_PEER || rc == E4_ERR_KEYID_INNER) replay_add(idx, kid, h_ct);
            if (rc != E4_OK) edhoc4_ctx_wipe(ctx);
        }
    }

    /* else: the KeyID names the older slot while a newer one exists; the UE
     * holds the newer key (NEXT was written before message_3) */
    unlock_rec(fd);
    if (rc != E4_OK) edhoc4_db_rec_wipe(rec);
    return rc;
}

int edhoc4_db_commit(edhoc4_ctx *ctx, edhoc4_db_rec *rec) {
    char p[1400];
    edhoc4_creds disk, next;
    edhoc4_rec_info info;
    uint8_t next_pk[E4_XWING_PK], next_kid[E4_KEYID_LEN];
    int rc;

    if (!ctx || !rec || !ctx->done) return E4_ERR_STATE;
    int fd = lock_rec(rec->dir);
    if (fd < 0) return E4_ERR_ARG;
    rec_path(rec->dir, p, sizeof(p));

    /* refuse if another session rotated this record meanwhile */
    if (edhoc4_rec_load(p, -1, &disk, NULL, &info) != E4_OK || info.active != rec->slot ||
        sodium_memcmp(disk.kem_pk, rec->server.kem_pk, E4_XWING_PK) != 0) {
        sodium_memzero(&disk, sizeof(disk));
        unlock_rec(fd);
        return E4_ERR_STATE;
    }
    sodium_memzero(&disk, sizeof(disk));

    /* write-ahead: (Nsk_B, Npk_B, pk_A := Npk_A) is durable with one
     * fdatasync before message_4; the table entry needs no flush, a restart
     * rebuilds it from this slot. The old slot and its entry go later. */
    edhoc4_next_state(ctx, &next, next_pk);
    edhoc4_keyid(next.kem_pk, next_kid);
    E4_TEST_CRASH(1);
#ifdef E4_TEST_HOOKS
    edhoc4_test_in_commit = 1;
#endif
    rc = edhoc4_rec_write(p, 1 - rec->slot, &next, next_pk);
    E4_TEST_CRASH(3);
#ifdef E4_TEST_HOOKS
    edhoc4_test_in_commit = 0;
#endif
    sodium_memzero(&next, sizeof(next));
    edhoc4_ctx_wipe(ctx);
    if (rc == E4_OK) rc = edhoc4_db_index_put(rec->idx, next_kid, rec->id, 1 - rec->slot);
    unlock_rec(fd);
    return rc;
}

int edhoc4_db_erase_old(const edhoc4_db_rec *rec) {
    char p[1400];
    edhoc4_rec_info info;
    if (!rec || !rec->dir[0]) return E4_ERR_ARG;
    int fd = lock_rec(rec->dir);
    if (fd < 0) return E4_ERR_ARG;
    rec_path(rec->dir, p, sizeof(p));
    int rc = edhoc4_rec_load(p, -1, NULL, NULL, &info);
    if (rc == E4_OK && info.valid[1 - info.active]) rc = erase_slot(rec->idx, rec->id, p, 1 - info.active);
    unlock_rec(fd);
    return rc;
}

/* erase worker: one thread, started on first use, so that the fdatasync of
 * the erasure never sits on the path of a reply */
typedef struct erase_job {
    edhoc4_db_index *idx;
    char id[256];
    char dir[1300];
    struct erase_job *next;
} erase_job;

static pthread_mutex_t er_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t er_cv = PTHREAD_COND_INITIALIZER;
static erase_job *er_head, **er_tail = &er_head;
static int er_thread_on;

static void *erase_main(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&er_mu);
        while (!er_head) pthread_cond_wait(&er_cv, &er_mu);
        erase_job *j = er_head;
        er_head = j->next;
        if (!er_head) er_tail = &er_head;
        pthread_mutex_unlock(&er_mu);
        edhoc4_db_rec r;
        memset(&r, 0, sizeof(r));
        r.idx = j->idx;
        snprintf(r.id, sizeof(r.id), "%s", j->id);
        snprintf(r.dir, sizeof(r.dir), "%s", j->dir);
        edhoc4_db_erase_old(&r);
        free(j);
    }
    return NULL;
}

int edhoc4_db_erase_old_async(const edhoc4_db_rec *rec) {
    if (!rec || !rec->dir[0]) return E4_ERR_ARG;
    erase_job *j = calloc(1, sizeof(*j));
    if (!j) return edhoc4_db_erase_old(rec);
    j->idx = rec->idx;
    snprintf(j->id, sizeof(j->id), "%s", rec->id);
    snprintf(j->dir, sizeof(j->dir), "%s", rec->dir);
    pthread_mutex_lock(&er_mu);
    if (!er_thread_on) {
        pthread_t t;
        if (pthread_create(&t, NULL, erase_main, NULL) != 0) {
            pthread_mutex_unlock(&er_mu);
            free(j);
            return edhoc4_db_erase_old(rec);
        }
        pthread_detach(t);
        er_thread_on = 1;
    }
    *er_tail = j;
    er_tail = &j->next;
    pthread_cond_signal(&er_cv);
    pthread_mutex_unlock(&er_mu);
    return E4_OK;
}

void edhoc4_db_rec_wipe(edhoc4_db_rec *rec) {
    if (rec) sodium_memzero(rec, sizeof(*rec));
}

/* ---- UE ---- */

static void ue_dir(const char *path, char *dir, size_t cap) {
    snprintf(dir, cap, "%s", path);
    char *s = strrchr(dir, '/');
    if (s)
        *s = 0;
    else
        snprintf(dir, cap, ".");
}

/* trust anchor next to ue.rec: VK_R and ID_CRED_R */
static int ue_load_anchor(const char *path, edhoc4_ue_state *st) {
    char d[1300];
    ue_dir(path, d, sizeof(d));
    if (read_file(d, "dn.vk", st->peer_vk, E4_MLDSA_PK) != 0 ||
        read_file(d, "dn.id_cred", st->peer_id_cred, E4_ID_CRED) != 0)
        return E4_ERR_NOPIN;
    return E4_OK;
}

int edhoc4_ue_lock(const char *path) {
    char d[1300];
    if (!path) return E4_ERR_ARG;
    ue_dir(path, d, sizeof(d));
    int fd = lock_rec(d);
    return fd < 0 ? E4_ERR_ARG : fd;
}

void edhoc4_ue_unlock(int fd) { unlock_rec(fd); }

void edhoc4_ue_init_ctx(edhoc4_ctx *ctx, const edhoc4_ue_state *st) {
    edhoc4_init_initiator(ctx, &st->self, st->peer_pk);
    edhoc4_pin_peer(ctx, st->peer_id_cred, st->peer_vk);
}

int edhoc4_ue_load(const char *path, edhoc4_ue_state *st) {
    edhoc4_rec_info info;
    if (!path || !st) return E4_ERR_ARG;
    memset(st, 0, sizeof(*st));
    if (ue_load_anchor(path, st) != E4_OK) return E4_ERR_NOPIN;
    int rc = edhoc4_rec_load(path, -1, &st->self, st->peer_pk, &info);
    if (rc != E4_OK) return rc;
    st->slot = info.active;
    st->has_next = st->using_next = info.valid[1 - info.active];
    return E4_OK;
}

int edhoc4_ue_fallback(const char *path, edhoc4_ue_state *st) {
    if (!path || !st || !st->using_next) return E4_ERR_STATE;
    int cur = 1 - st->slot;
    edhoc4_ue_state_wipe(st);
    if (ue_load_anchor(path, st) != E4_OK) return E4_ERR_NOPIN;
    int rc = edhoc4_rec_load(path, cur, &st->self, st->peer_pk, NULL);
    st->slot = cur;
    st->has_next = 1; /* NEXT is kept */
    return rc;
}

int edhoc4_ue_store_next(const char *path, const edhoc4_ue_state *st, const edhoc4_ctx *ctx) {
    edhoc4_creds next;
    uint8_t peer_pk[E4_XWING_PK];
    if (!path || !st || !ctx) return E4_ERR_ARG;
    edhoc4_next_state(ctx, &next, peer_pk);
    int rc = edhoc4_rec_write(path, 1 - st->slot, &next, peer_pk);
    sodium_memzero(&next, sizeof(next));
    return rc;
}

int edhoc4_ue_promote(const char *path, const edhoc4_ue_state *st) {
    if (!path || !st) return E4_ERR_ARG;
    return edhoc4_rec_zero(path, st->slot, 1);
}

void edhoc4_ue_state_wipe(edhoc4_ue_state *st) {
    if (st) sodium_memzero(st, sizeof(*st));
}
