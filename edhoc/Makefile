# Makefile for the shared EAP-EDHOC core: the proposed hybrid PQC protocol
# (edhoc4.*, edhoc4_db.*) and the classical EDHOC methods 0-3 (edhoc03.*).
#
#   libsodium : X25519, Ed25519, SHA-256, HKDF(HMAC-SHA256)
#   mbedTLS   : AES-128-GCM AEAD (-lmbedcrypto)
#   PQClean   : ML-KEM-768 + ML-DSA-44 (clean reference, third_party/PQClean)
#
# Targets:
#   libedhoc4.a            static core linked by FreeRADIUS (C) and UERANSIM (C++)
#   edhoc4_keygen          provisioning tool (Algorithm 2)
#   edhoc03_keygen         provisioning tool for methods 0-3
#   make test              all unit tests below
#     edhoc4_xwing_kat     X-Wing test vectors (draft-connolly-cfrg-xwing-kem-09)
#     edhoc4_selftest      in-process initiator <-> responder handshakes
#     edhoc4_dbtest        key records, KeyID index, failure injection, recovery
#     edhoc4_test_key_pool next-key pool (pregen / inline)
#     edhoc4_inline_identity  inline mode: transcripts equal inline_identity.expected
#     edhoc03_selftest     methods 0-3 handshakes

ROOT_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
PQCLEAN  := $(ROOT_DIR)/third_party/PQClean

MLKEM_DIR := $(PQCLEAN)/crypto_kem/ml-kem-768/clean
MLDSA_DIR := $(PQCLEAN)/crypto_sign/ml-dsa-44/clean
PQCOMMON  := $(PQCLEAN)/common

MLKEM_LIB := $(MLKEM_DIR)/libml-kem-768_clean.a
MLDSA_LIB := $(MLDSA_DIR)/libml-dsa-44_clean.a
PQ_COMMON_OBJ := $(PQCOMMON)/fips202.o $(PQCOMMON)/randombytes.o

CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11 -fPIC
LDLIBS  += -lsodium -lmbedcrypto -lm -pthread

PQ_OBJS := $(MLKEM_LIB) $(MLDSA_LIB) $(PQ_COMMON_OBJ)

TESTS := edhoc4_xwing_kat edhoc4_selftest edhoc4_dbtest edhoc4_test_key_pool \
         edhoc4_inline_identity edhoc03_selftest

all: libedhoc4.a edhoc4_keygen edhoc03_keygen $(TESTS)

$(PQCOMMON)/%.o: $(PQCOMMON)/%.c
	$(CC) -O3 -fPIC -I$(PQCOMMON) -c -o $@ $<

$(MLKEM_LIB):
	$(MAKE) -C $(MLKEM_DIR) EXTRAFLAGS=-fPIC

$(MLDSA_LIB):
	$(MAKE) -C $(MLDSA_DIR) EXTRAFLAGS=-fPIC

edhoc4.o: edhoc4.c edhoc4.h
	$(CC) $(CFLAGS) -c -o $@ edhoc4.c

edhoc4_db.o: edhoc4_db.c edhoc4_db.h edhoc4.h
	$(CC) $(CFLAGS) -c -o $@ edhoc4_db.c

edhoc03.o: edhoc03.c edhoc03.h
	$(CC) $(CFLAGS) -c -o $@ edhoc03.c

# Bundle the core together with the PQClean object code so a single archive
# is self-contained for the FreeRADIUS / UERANSIM builds. Each PQClean
# archive is unpacked into its own dir to avoid object-name collisions
# (both schemes ship ntt.o / poly.o / reduce.o etc.).
libedhoc4.a: edhoc4.o edhoc4_db.o edhoc03.o $(PQ_OBJS)
	rm -f $@
	rm -rf .arobj && mkdir -p .arobj/mlkem .arobj/mldsa
	cd .arobj/mlkem && ar x $(MLKEM_LIB)
	cd .arobj/mldsa && ar x $(MLDSA_LIB)
	ar rcs $@ edhoc4.o edhoc4_db.o edhoc03.o $(PQ_COMMON_OBJ) .arobj/mlkem/*.o .arobj/mldsa/*.o
	rm -rf .arobj

edhoc4_selftest: selftest.c libedhoc4.a
	$(CC) $(CFLAGS) -o $@ selftest.c libedhoc4.a $(LDLIBS)

edhoc4_keygen: keygen.c libedhoc4.a
	$(CC) $(CFLAGS) -o $@ keygen.c libedhoc4.a $(LDLIBS)

# dbtest builds the core itself with the test hooks (E4_TEST_HOOKS: alter
# KeyID_B inside PT1, count X-Wing decapsulations, crash points);
# libedhoc4.a has none
edhoc4_dbtest: dbtest.c edhoc4.c edhoc4_db.c edhoc4.h edhoc4_db.h $(PQ_OBJS)
	$(CC) $(CFLAGS) -DE4_TEST_HOOKS -o $@ dbtest.c edhoc4.c edhoc4_db.c $(PQ_OBJS) $(LDLIBS)

# next-key pool (pregen / inline), with the pool test hook
edhoc4_test_key_pool: test_key_pool.c edhoc4.c edhoc4.h $(PQ_OBJS)
	$(CC) $(CFLAGS) -DE4_TEST_HOOKS -o $@ test_key_pool.c edhoc4.c $(PQ_OBJS) $(LDLIBS)

# deterministic RNG (test only): inline mode must reproduce the recorded
# transcripts byte for byte
edhoc4_inline_identity: inline_identity.c libedhoc4.a
	$(CC) $(CFLAGS) -o $@ inline_identity.c libedhoc4.a $(LDLIBS)

edhoc4_xwing_kat: xwing_kat.c xwing_kat_vectors.h libedhoc4.a
	$(CC) $(CFLAGS) -o $@ xwing_kat.c libedhoc4.a $(LDLIBS)

edhoc03_selftest: selftest03.c libedhoc4.a
	$(CC) $(CFLAGS) -o $@ selftest03.c libedhoc4.a $(LDLIBS)

edhoc03_keygen: keygen03.c libedhoc4.a
	$(CC) $(CFLAGS) -o $@ keygen03.c libedhoc4.a $(LDLIBS)

test: $(TESTS)
	./edhoc4_xwing_kat
	./edhoc4_selftest
	./edhoc4_dbtest
	./edhoc4_test_key_pool
	./edhoc4_inline_identity > inline_identity.out
	cmp inline_identity.out inline_identity.expected && echo "inline identity: PASS"
	./edhoc03_selftest

clean:
	rm -f edhoc4.o edhoc4_db.o edhoc03.o libedhoc4.a edhoc4_keygen edhoc03_keygen \
	      $(TESTS) inline_identity.out
	rm -rf .arobj
	$(MAKE) -C $(MLKEM_DIR) clean
	$(MAKE) -C $(MLDSA_DIR) clean
	rm -f $(PQ_COMMON_OBJ)

.PHONY: all test clean
