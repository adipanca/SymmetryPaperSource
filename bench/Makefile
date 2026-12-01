# Makefile of the benchmark harnesses.
#
#   libsodium : X25519, Ed25519, SHA-256, HKDF        (system, -lsodium)
#   mbedTLS   : AES-128-GCM                            (system, -lmbedcrypto)
#   PQClean   : ML-KEM-768, ML-DSA-44 (clean ref)      (third_party/PQClean)
#   libedhoc4 : the EAP-EDHOC core (edhoc/)
#
#   make                 all harnesses except eap_tls_hybrid_bench
#   make eap_tls_hybrid_bench   needs the PQC TLS toolchain (tls/build_pqc_tls.sh)

ROOT_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
PQCLEAN  := $(ROOT_DIR)/third_party/PQClean

MLKEM_DIR := $(PQCLEAN)/crypto_kem/ml-kem-768/clean
MLDSA_DIR := $(PQCLEAN)/crypto_sign/ml-dsa-44/clean
PQCOMMON  := $(PQCLEAN)/common

MLKEM_LIB := $(MLKEM_DIR)/libml-kem-768_clean.a
MLDSA_LIB := $(MLDSA_DIR)/libml-dsa-44_clean.a
PQ_COMMON_OBJ := $(PQCOMMON)/fips202.o $(PQCOMMON)/randombytes.o

CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11
LDLIBS  += -lsodium -lmbedcrypto -lm

EDHOC4_DIR := $(ROOT_DIR)/edhoc
EDHOC4_LIB := $(EDHOC4_DIR)/libedhoc4.a

# EAP-TLS Hybrid PQC needs OpenSSL >= 3.2 (oqs-provider: ML-DSA-44 as a TLS 1.3
# signature algorithm); it links the OpenSSL 3.2.6 of tls/build_pqc_tls.sh
PQC_TLS      ?= $(ROOT_DIR)/third_party/pqc-tls
OSSL32_INC   := $(PQC_TLS)/openssl32-install/include
OSSL32_LIB   := $(PQC_TLS)/openssl32-install/lib64

BIN := crypto_bench interop_vec m4_inproc_bench e2e_radius_bench e2e_radius_tamper eap_tls_bench

all: $(BIN)

$(PQCOMMON)/%.o: $(PQCOMMON)/%.c
	$(CC) -O3 -fPIC -I$(PQCOMMON) -c -o $@ $<

$(MLKEM_LIB):
	$(MAKE) -C $(MLKEM_DIR) EXTRAFLAGS=-fPIC

$(MLDSA_LIB):
	$(MAKE) -C $(MLDSA_DIR) EXTRAFLAGS=-fPIC

$(EDHOC4_LIB):
	$(MAKE) -C $(EDHOC4_DIR) libedhoc4.a

crypto_bench: crypto_bench.c $(MLKEM_LIB) $(MLDSA_LIB) $(PQ_COMMON_OBJ)
	$(CC) $(CFLAGS) -o $@ crypto_bench.c $(MLKEM_LIB) $(MLDSA_LIB) $(PQ_COMMON_OBJ) $(LDLIBS)

interop_vec: interop_vec.c $(MLKEM_LIB) $(PQ_COMMON_OBJ)
	$(CC) $(CFLAGS) -o $@ interop_vec.c $(MLKEM_LIB) $(PQ_COMMON_OBJ) $(LDLIBS)

# real method-4 handshakes in process (computation only, no storage)
m4_inproc_bench: m4_inproc_bench.c $(EDHOC4_LIB)
	$(CC) $(CFLAGS) -I$(EDHOC4_DIR) -o $@ m4_inproc_bench.c $(EDHOC4_LIB) -lsodium -lmbedcrypto -lm -pthread

# live EAP-over-RADIUS harness, EAP-EDHOC methods 0-4
e2e_radius_bench: e2e_radius_bench.c $(EDHOC4_LIB)
	$(CC) $(CFLAGS) -I$(EDHOC4_DIR) -o $@ e2e_radius_bench.c $(EDHOC4_LIB) -lsodium -lmbedcrypto -lcrypto -lm -pthread

# tamper tests T1-T7: the core rebuilt with its test hooks (never libedhoc4.a)
e2e_radius_tamper: e2e_radius_bench.c $(EDHOC4_DIR)/edhoc4.c $(EDHOC4_DIR)/edhoc4_db.c $(EDHOC4_LIB)
	$(CC) $(CFLAGS) -DE4_TAMPER -DE4_TEST_HOOKS -I$(EDHOC4_DIR) -o $@ e2e_radius_bench.c \
	  $(EDHOC4_DIR)/edhoc4.c $(EDHOC4_DIR)/edhoc4_db.c $(EDHOC4_LIB) -lsodium -lmbedcrypto -lcrypto -lm -pthread

# live EAP-TLS Classic harness (system OpenSSL)
eap_tls_bench: eap_tls_bench.c
	$(CC) $(CFLAGS) -o $@ eap_tls_bench.c -lssl -lcrypto -lm

# live EAP-TLS Hybrid PQC harness (OpenSSL 3.2.6 + oqs-provider at run time)
eap_tls_hybrid_bench: eap_tls_hybrid_bench.c
	$(CC) $(CFLAGS) -I$(OSSL32_INC) -o $@ eap_tls_hybrid_bench.c \
		-L$(OSSL32_LIB) -Wl,-rpath,$(OSSL32_LIB) -lssl -lcrypto -lm

clean:
	rm -f $(BIN) eap_tls_hybrid_bench

.PHONY: all clean
