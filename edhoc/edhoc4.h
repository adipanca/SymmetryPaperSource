/*
 * edhoc4.h — Shared EAP-EDHOC method 4 core (SIGMA XWING).
 *
 * Implements the role-symmetric EAP-EDHOC hybrid PQC handshake (SIGMA-style,
 * no ephemeral key pair; one-time static X-Wing keys rotated in every run):
 *   - key establishment : X-Wing hybrid KEM = ML-KEM-768 (PQClean) + X25519
 *                         (libsodium), SHA3-256 combiner and SHAKE256 key
 *                         expansion as in draft-connolly-cfrg-xwing-kem-09.
 *   - authentication    : ML-DSA-44 signatures on BOTH sides (PQClean) + MAC.
 *   - KDF / AEAD        : HKDF-SHA256 + AES-128-GCM (mbedTLS).
 *
 * The SAME object file is linked by both the FreeRADIUS responder (C) and the
 * UERANSIM initiator (C++, via extern "C"), so the two peers run byte-for-byte
 * identical serialization and crypto — which is what makes them interoperate.
 *
 * This is a self-consistent binary profile (not literal RFC 9528 CBOR): the
 * message contents follow the paper's Algorithms 3-7, encoded with simple
 * fixed-length fields shared by both endpoints.
 */
#ifndef EDHOC4_H
#define EDHOC4_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- primitive sizes ---- */
#define E4_MLKEM_PK 1184
#define E4_MLKEM_SK 2400
#define E4_MLKEM_CT 1088
#define E4_MLKEM_SS 32

#define E4_MLDSA_PK  1312
#define E4_MLDSA_SK  2560
#define E4_MLDSA_SIG 2420

#define E4_X25519_PK 32
#define E4_X25519_SK 32

/* XWING hybrid = ML-KEM-768 || X25519 */
#define E4_XWING_PK (E4_MLKEM_PK + E4_X25519_PK) /* 1216 */
#define E4_XWING_SK (E4_MLKEM_SK + E4_X25519_SK) /* 2432 */
#define E4_XWING_CT (E4_MLKEM_CT + E4_X25519_PK) /* 1120 */
#define E4_XWING_SS 32

#define E4_HASH_LEN   32
#define E4_PRK_LEN    32
#define E4_MAC_LEN    8
#define E4_AEAD_KEY   16 /* AES-128-GCM */
#define E4_AEAD_NONCE 12
#define E4_AEAD_TAG   16

#define E4_CONN_ID 1    /* C_I / C_R length */
#define E4_ID_CRED 3    /* ID_CRED_I / ID_CRED_R identifier length */
#define E4_METHOD  0x04 /* method byte in PT1 */

/* EAD items carrying the rotation keys: EAD_1 = Npk_A, EAD_2 = Npk_B;
 * each item is a one-byte label + value. */
#define E4_EAD_NEXT_PK 0x60 /* next one-time X-Wing public key           */
#define E4_EAD1_LEN    (1 + E4_XWING_PK)
#define E4_EAD2_LEN    (1 + E4_XWING_PK)

/* KeyID_B = SHA-256(pk_B), sent in clear at the start of message_1 and
 * bound by TH_1; it is also carried inside PT1 and the DN-AAA checks that
 * both are equal. The DN-AAA finds the record by KeyID_B, so the outer EAP
 * identity can be anonymous. pk_B rotates every run, so KeyID_B does too. */
#define E4_KEYID_LEN 32

/* size of message_1 (2424 bytes) */
size_t edhoc4_msg1_len(void);
/* X-Wing decapsulations by the calling thread (rejection diagnostics) */
unsigned long edhoc4_decaps_count(void);
/* ML-DSA signatures made by this thread (handshake only) */
unsigned long edhoc4_sign_count(void);

#define E4_MSK_LEN  64
#define E4_EMSK_LEN 64

/* Generous upper bound for any single EDHOC message buffer. */
#define E4_MAX_MSG 8192

/* Internal EAP-EDHOC fragmentation wrapper used by the NAS/RADIUS transport. */
#define E4_EDHOC_FRAG_WIRE_MAX  1000
#define E4_EDHOC_FRAG_FLAG_LEN  0x80
#define E4_EDHOC_FRAG_FLAG_MORE 0x40
#define E4_EDHOC_FRAG_HDR_LEN   1
#define E4_EDHOC_FRAG_LEN_LEN   2

/* ---- long-term credentials (per party) ---- */
typedef struct {
    uint8_t kem_sk[E4_XWING_SK]; /* own static XWING secret key   */
    uint8_t kem_pk[E4_XWING_PK]; /* own static XWING public key   */
    uint8_t sig_sk[E4_MLDSA_SK]; /* own ML-DSA-44 signing key     */
    uint8_t sig_vk[E4_MLDSA_PK]; /* own ML-DSA-44 verify key (VK) */
    uint8_t id_cred[E4_ID_CRED]; /* ID_CRED identifier            */
} edhoc4_creds;

/* responder-side lookup: ID_CRED_I -> (pk_A, VK_I); return 0 on success */
typedef int (*edhoc4_lookup_fn)(const uint8_t id_cred[E4_ID_CRED], uint8_t pk_a[E4_XWING_PK], uint8_t vk_i[E4_MLDSA_PK],
                                void *arg);

/* ---- handshake context ---- */
typedef struct {
    int role; /* 1 = initiator, 0 = responder */

    edhoc4_creds self;                /* own long-term credentials    */
    uint8_t peer_kem_pk[E4_XWING_PK]; /* peer static XWING pk      */
    uint8_t peer_sig_vk[E4_MLDSA_PK]; /* peer ML-DSA VK            */
    uint8_t peer_id_cred[E4_ID_CRED];

    uint8_t c_i[E4_CONN_ID];
    uint8_t c_r[E4_CONN_ID];

    /* shared secrets */
    uint8_t ss_b[E4_XWING_SS]; /* encaps/decaps against pkB (responder static) */
    uint8_t ss_a[E4_XWING_SS]; /* encaps/decaps against pkA (initiator static) */

    /* transcript hashes */
    uint8_t th1[E4_HASH_LEN];
    uint8_t th2[E4_HASH_LEN];
    uint8_t th3[E4_HASH_LEN];
    uint8_t th4[E4_HASH_LEN];
    uint8_t h_msg1[E4_HASH_LEN]; /* H(message_1), kept by initiator */

    /* key schedule */
    uint8_t prk1e[E4_PRK_LEN];
    uint8_t prk2e[E4_PRK_LEN];
    uint8_t prk3e2m[E4_PRK_LEN];
    uint8_t prk4e3m[E4_PRK_LEN];
    uint8_t prk_out[E4_PRK_LEN];

    /* rotation: next one-time X-Wing key pairs (EAD_1 / EAD_2) */
    uint8_t new_sk[E4_XWING_SK];      /* own next static sk   */
    uint8_t new_pk[E4_XWING_PK];      /* own next static pk (sent as EAD)   */
    uint8_t peer_new_pk[E4_XWING_PK]; /* peer next static pk (received)   */

    /* saved ciphertext to initiator static (ctA), needed msg2->msg3 */
    uint8_t ct_a[E4_XWING_CT];

    /* outputs */
    uint8_t msk[E4_MSK_LEN];
    uint8_t emsk[E4_EMSK_LEN];
    int done; /* 1 once MSK/EMSK are derived  */

    /* responder: optional per-UE key lookup (set after edhoc4_init_responder) */
    edhoc4_lookup_fn lookup;
    void *lookup_arg;

    /* pinned peer (trust anchor): UE pins (ID_CRED_R, VK_R) before message_1,
     * a DN-AAA without lookup pins (ID_CRED_I, VK_I); see edhoc4_pin_peer */
    int peer_pinned;
    uint8_t pin_id_cred[E4_ID_CRED];
    uint8_t pin_vk[E4_MLDSA_PK];
} edhoc4_ctx;

/* ---- credential generation (test / provisioning helper) ---- */
int edhoc4_gen_creds(edhoc4_creds *c, const uint8_t id_cred[E4_ID_CRED]);

/* ---- credential persistence (provisioning) ----
 * Full creds (with secret key) are written/read as a fixed-size binary blob.
 * A "public" file carries only the static XWING public key (peer material). */
int edhoc4_creds_save(const char *path, const edhoc4_creds *c);
int edhoc4_creds_load(const char *path, edhoc4_creds *c);
int edhoc4_pub_save(const char *path, const edhoc4_creds *c);
int edhoc4_pub_load(const char *path, uint8_t peer_kem_pk[E4_XWING_PK]);
/* crash-safe variants used after every rotation: write path.tmp, fsync,
 * rename(path.tmp, path). The _raw form stores a bare peer pk (Npk). */
int edhoc4_creds_save_atomic(const char *path, const edhoc4_creds *c);
int edhoc4_pub_save_atomic_raw(const char *path, const uint8_t pk[E4_XWING_PK]);

/* ---- two-slot key record (rotating state of one party) ----
 * One preallocated file per record: a header block and two fixed-size
 * slots, each holding (own creds, peer's current pk) with a sequence number
 * and a SHA-256 tag. A torn write fails its tag and leaves the other slot
 * in force; a write never changes the file size, so one fdatasync makes it
 * durable. Overwriting a slot is how a key is erased.
 *   DN-AAA rec.bin: newest valid slot = the record in force; an older valid
 *     slot exists only between a commit and the erasure of the old sk_B.
 *   UE ue.rec: CUR and, between message_3 and the promotion, NEXT (the
 *     newest valid slot). Writes target a slot index explicitly, so that
 *     a session run on CUR can replace a NEXT the DN-AAA never committed. */
#define E4_REC_PAYLOAD (sizeof(edhoc4_creds) + E4_XWING_PK)

typedef struct {
    int valid[2];
    uint64_t seq[2];
    int active; /* slot index of the newest valid slot, -1 if none */
} edhoc4_rec_info;

/* provisioning: allocate and zero the file, write slot 0 (seq 1), fsync */
int edhoc4_rec_create(const char *path, const edhoc4_creds *self, const uint8_t peer_pk[E4_XWING_PK]);
/* read slot `slot` (0/1), or the newest valid slot if slot < 0; self,
 * peer_pk and info may be NULL */
int edhoc4_rec_load(const char *path, int slot, edhoc4_creds *self, uint8_t peer_pk[E4_XWING_PK],
                    edhoc4_rec_info *info);
/* write (self, peer_pk) into slot `slot` with seq = newest + 1, then
 * fdatasync once */
int edhoc4_rec_write(const char *path, int slot, const edhoc4_creds *self, const uint8_t peer_pk[E4_XWING_PK]);
/* zero slot `slot`; flush = 1 adds an fdatasync. Refuses to zero the only
 * valid slot. */
int edhoc4_rec_zero(const char *path, int slot, int flush);

/* ---- next-key generation: pre-generated pool (default) or inline ----
 * The next one-time X-Wing key pair (Nsk_A/Npk_A in EAD_1, Nsk_B/Npk_B in
 * EAD_2) does not depend on the run: it is fresh randomness used once. With
 * E4_NEXT_KEYGEN_PREGEN (the UE and DN-AAA default, set with
 * edhoc4_pool_config; tools that never call it generate inline) the
 * handshake takes it from a
 * process-wide pool kept in locked memory and refilled by a low-priority
 * background thread; E4_NEXT_KEYGEN_INLINE generates it inside the handshake
 * (the behaviour before the pool). The protocol is the same in both modes.
 * A taken key is never returned: if the run fails it is wiped with the ctx.
 * An empty pool falls back to inline generation and counts a pool miss.
 * Pool keys are never written to disk; a restart builds a new pool.
 *   edhoc4_pool_config(mode, size): set the mode and the pool size (0..
 *     E4_POOL_MAX; 0 = always fall back) and lock the pool memory
 *   edhoc4_pool_fill(n): generate keys now, in the caller, up to n
 *   edhoc4_pool_refill_async(): wake the refill thread (started on first
 *     use, after any daemon fork) to top the pool up to its size; the pool
 *     also wakes it when a take leaves it below half
 *   edhoc4_pool_clear(): wipe all pool keys (also done at exit) */
#define E4_POOL_MAX 1024
enum { E4_NEXT_KEYGEN_PREGEN = 0, E4_NEXT_KEYGEN_INLINE = 1 };
typedef struct {
    int mode;                 /* E4_NEXT_KEYGEN_* */
    int size;                 /* configured pool size */
    int n;                    /* keys in the pool now */
    int locked;               /* pool memory is mlock'ed */
    unsigned long taken;      /* keys taken from the pool */
    unsigned long miss;       /* pregen: pool empty, generated inline */
    unsigned long inline_gen; /* inline mode: generated in the handshake */
    unsigned long refilled;   /* keys made by the refill thread */
    uint64_t refill_cpu_ns;   /* refill thread CPU time, all keys */
} edhoc4_pool_stats_t;
int edhoc4_next_keygen_parse(const char *name); /* "pregen" | "inline", -1 otherwise */
const char *edhoc4_next_keygen_name(int mode);
int edhoc4_pool_config(int mode, int size);
int edhoc4_pool_fill(int n);
void edhoc4_pool_refill_async(void);
void edhoc4_pool_clear(void);
void edhoc4_pool_stats(edhoc4_pool_stats_t *st);
unsigned long edhoc4_pool_misses(void);

/* X-Wing known-answer test hook (draft-connolly-cfrg-xwing-kem-09, App. C):
 * GenerateKeyPairDerand(seed), EncapsulateDerand(pk, eseed), Decapsulate */
int edhoc4_xwing_selftest_kat(const uint8_t seed[32], const uint8_t eseed[64], uint8_t pk[E4_XWING_PK],
                              uint8_t ct[E4_XWING_CT], uint8_t ss_enc[E4_XWING_SS], uint8_t ss_dec[E4_XWING_SS]);

/* ---- initiator (UE) ---- */
void edhoc4_init_initiator(edhoc4_ctx *ctx, const edhoc4_creds *self, const uint8_t peer_kem_pk[E4_XWING_PK]);

/* build message_1 (encapsulates to pk_B only; no ephemeral key pair);
 * generates the next key pair (Nsk_A, Npk_A) and sends Npk_A in EAD_1 */
int edhoc4_i_make_msg1(edhoc4_ctx *ctx, uint8_t *out, size_t out_cap, size_t *out_len);
/* consume message_2 (MAC_2/sigma_R cover EAD_2 = Npk_B), build message_3
 * = AEAD(K_3, MAC_3 || VK_I || sigma_I). The UE must store NEXT before
 * sending message_3. */
int edhoc4_i_handle_msg2(edhoc4_ctx *ctx, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap,
                         size_t *out_len);
/* consume message_4 = AEAD(K_4, empty) -> handshake done */
int edhoc4_i_handle_msg4(edhoc4_ctx *ctx, const uint8_t *in, size_t in_len);

/* ---- responder (DN-AAA) ---- */
void edhoc4_init_responder(edhoc4_ctx *ctx, const edhoc4_creds *self, const uint8_t peer_kem_pk[E4_XWING_PK]);

/* KeyID = SHA-256(pk) of an X-Wing public key */
void edhoc4_keyid(const uint8_t pk[E4_XWING_PK], uint8_t kid[E4_KEYID_LEN]);
/* responder: the clear KeyID_B of message_1, before any record is chosen;
 * no cryptographic operation. E4_ERR_PARSE on a wrong length. */
int edhoc4_r_peek_keyid(const uint8_t *in, size_t in_len, uint8_t kid[E4_KEYID_LEN]);

/* consume message_1 (EAD_1 = Npk_A), generate (Nsk_B, Npk_B), build
 * message_2 (EAD_2 = Npk_B). A tampered KeyID_B, ct_B or ciphertext fails
 * the AEAD (TH_1): E4_ERR_AEAD; a KeyID_B in PT1 that differs from the clear
 * one: E4_ERR_KEYID_INNER. */
int edhoc4_r_handle_msg1(edhoc4_ctx *ctx, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap,
                         size_t *out_len);
/* the first part of edhoc4_r_handle_msg1: Decaps, TH_1, AEAD, parse of PT1
 * and the inner KeyID_B check; no ID_CRED_I lookup and no message_2 */
int edhoc4_r_open_msg1(edhoc4_ctx *ctx, const uint8_t *in, size_t in_len);
/* consume message_3, derive MSK/EMSK, build message_4 = AEAD(K_4, empty) */
int edhoc4_r_handle_msg3(edhoc4_ctx *ctx, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap,
                         size_t *out_len);

/* responder: resolve (pk_A, VK_I) from ID_CRED_I carried in message_1.
 * The caller selects the per-UE record (own one-time sk_B) BEFORE
 * edhoc4_init_responder, from KeyID_B (edhoc4_r_peek_keyid). */
void edhoc4_set_lookup(edhoc4_ctx *ctx, edhoc4_lookup_fn fn, void *arg);

/* Pin the peer's ID_CRED and ML-DSA-44 verification key (provisioned trust
 * anchor). Initiator: mandatory; ID_CRED_R and VK_R of PLAINTEXT_2 must equal
 * the pinned values (E4_ERR_PEER), checked before sigma_R; without a pin the
 * handshake fails closed (E4_ERR_NOPIN). Responder: a lookup or a pin is
 * mandatory (E4_ERR_NOPIN); VK_I of PLAINTEXT_3 is always compared. */
void edhoc4_pin_peer(edhoc4_ctx *ctx, const uint8_t id_cred[E4_ID_CRED], const uint8_t vk[E4_MLDSA_PK]);

/* after success: install next-session keys, erase the old one-time sk and the
 * whole session context. Export MSK/EMSK first, then persist creds/peer_pk. */
int edhoc4_commit(edhoc4_ctx *ctx, edhoc4_creds *creds, uint8_t peer_pk[E4_XWING_PK]);
void edhoc4_ctx_wipe(edhoc4_ctx *ctx);
/* the rotated state of this session without wiping ctx: *next = own creds
 * with (Nsk, Npk), peer_pk = the peer's next pk. Valid once both EADs are
 * known (UE: after message_2; DN-AAA: after message_1). */
void edhoc4_next_state(const edhoc4_ctx *ctx, edhoc4_creds *next, uint8_t peer_pk[E4_XWING_PK]);

/* returns a static human-readable string for an error code (<0) */
const char *edhoc4_strerror(int rc);

/* error codes */
#define E4_OK              0
#define E4_ERR_ARG         -1
#define E4_ERR_BUF         -2
#define E4_ERR_PARSE       -3
#define E4_ERR_KEM         -4
#define E4_ERR_AEAD        -5
#define E4_ERR_MAC         -6
#define E4_ERR_SIG         -7
#define E4_ERR_STATE       -8
#define E4_ERR_PEER        -9
#define E4_ERR_KEYID       -10 /* KeyID_B names no valid record slot */
#define E4_ERR_KEYID_INNER -11
#define E4_ERR_NOPIN       -12 /* no pinned peer VK and no lookup */
#define E4_ERR_REPLAY      -13 /* message_1 ct_B seen before (DN-AAA) */
#define E4_ERR_RATE        -14 /* message_1 rate limit (DN-AAA) */

#ifdef __cplusplus
}
#endif

#endif /* EDHOC4_H */
