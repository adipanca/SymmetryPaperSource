/*
 * tls_rpk_sizes.c — EAP-TLS 1.3 message sizes with raw public keys (RFC 7250)
 * instead of X.509 certificates, from an in-process TLS engine: an OpenSSL
 * client and server joined by memory BIOs (no FreeRADIUS: FreeRADIUS 3.2.6
 * cannot use raw public keys). Same settings as the live EAP-TLS benches:
 * TLS 1.3, mutual authentication, no session tickets, the server's one-byte
 * commitment message (RFC 9190) as message 4. The flights are counted as the
 * EAP-TLS messages 1-4; EAP-TLS fragments carry at most 1020 bytes; round
 * trips = fragments + 1 (EAP-TLS start), as in the live benches.
 *
 * Modes: chain (certificate + CA, OpenSSL's default chain building), leaf
 * (certificate only), rpk (raw public keys, each peer's key pinned with
 * SSL_add_expected_rpk). The chain and leaf modes check the engine against
 * the live FreeRADIUS measurement.
 *
 *   OPENSSL_CONF=tls/openssl-hybrid.cnf OPENSSL_MODULES=... LD_LIBRARY_PATH=...
 *   tls_rpk_sizes <certdir> [--csv F] [--label L]
 *   certdir: ca.pem, server.pem (cert + key), client.pem (cert + key)
 */
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>

#define FRAG 1020

static EVP_PKEY *load_key(const char *path) {
    FILE *f = fopen(path, "r");
    EVP_PKEY *k = f ? PEM_read_PrivateKey(f, NULL, NULL, (void *)"whatever") : NULL;
    if (f) fclose(f);
    return k;
}

static X509 *load_cert(const char *path) {
    FILE *f = fopen(path, "r");
    X509 *x = f ? PEM_read_X509(f, NULL, NULL, NULL) : NULL;
    if (f) fclose(f);
    return x;
}

/* move everything pending from one memory BIO to the other; return bytes */
static size_t pump(BIO *from, BIO *to) {
    char buf[65536];
    size_t total = 0;
    int n;
    while ((n = BIO_read(from, buf, sizeof(buf))) > 0) {
        BIO_write(to, buf, n);
        total += (size_t)n;
    }
    return total;
}

static SSL_CTX *mk_ctx(int server, const char *dir, const char *mode) {
    char p[1024];
    const unsigned char rpk[] = {TLSEXT_cert_type_rpk};
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_num_tickets(ctx, 0);
    snprintf(p, sizeof(p), "%s/%s.pem", dir, server ? "server" : "client");
    if (SSL_CTX_use_certificate_file(ctx, p, SSL_FILETYPE_PEM) != 1) return NULL;
    EVP_PKEY *k = load_key(p);
    if (!k || SSL_CTX_use_PrivateKey(ctx, k) != 1) return NULL;
    EVP_PKEY_free(k);
    snprintf(p, sizeof(p), "%s/ca.pem", dir);
    SSL_CTX_load_verify_locations(ctx, p, NULL);
    /* as FreeRADIUS: the CertificateRequest names the accepted CAs */
    if (server) SSL_CTX_set_client_CA_list(ctx, SSL_load_client_CA_file(p));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | (server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), NULL);
    if (!strcmp(mode, "leaf")) SSL_CTX_set_mode(ctx, SSL_MODE_NO_AUTO_CHAIN);
    if (!strcmp(mode, "rpk")) {
        SSL_CTX_set1_server_cert_type(ctx, rpk, sizeof(rpk));
        SSL_CTX_set1_client_cert_type(ctx, rpk, sizeof(rpk));
        SSL_CTX_dane_enable(ctx); /* expected raw public keys are DANE records */
    }
    return ctx;
}

static int frags(size_t n) { return n ? (int)((n + FRAG - 1) / FRAG) : 0; }

static int run(const char *dir, const char *mode, FILE *cf, const char *label) {
    char p[1024];
    SSL_CTX *cc = mk_ctx(0, dir, mode), *sc = mk_ctx(1, dir, mode);
    if (!cc || !sc) {
        fprintf(stderr, "%s: context setup failed\n", mode);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    BIO *c_in = BIO_new(BIO_s_mem()), *c_out = BIO_new(BIO_s_mem());
    BIO *s_in = BIO_new(BIO_s_mem()), *s_out = BIO_new(BIO_s_mem());
    SSL_set_bio(c, c_in, c_out);
    SSL_set_bio(s, s_in, s_out);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    if (!strcmp(mode, "rpk")) { /* each side pins the other's raw public key */
        SSL_dane_enable(c, NULL);
        SSL_dane_enable(s, NULL);
        snprintf(p, sizeof(p), "%s/server.pem", dir);
        X509 *xs = load_cert(p);
        snprintf(p, sizeof(p), "%s/client.pem", dir);
        X509 *xc = load_cert(p);
        if (!xs || !xc || !SSL_add_expected_rpk(c, X509_get0_pubkey(xs)) ||
            !SSL_add_expected_rpk(s, X509_get0_pubkey(xc))) {
            fprintf(stderr, "rpk: pinning failed\n");
            return 1;
        }
        X509_free(xs);
        X509_free(xc);
    }
    size_t msg[5] = {0};
    int flight = 0;
    /* message 1: ClientHello */
    SSL_do_handshake(c);
    msg[1] = pump(c_out, s_in);
    /* message 2: server flight */
    SSL_do_handshake(s);
    msg[2] = pump(s_out, c_in);
    /* message 3: client Certificate, CertificateVerify, Finished */
    if (SSL_do_handshake(c) != 1) {
        fprintf(stderr, "%s: client handshake failed\n", mode);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    msg[3] = pump(c_out, s_in);
    if (SSL_do_handshake(s) != 1) {
        fprintf(stderr, "%s: server handshake failed\n", mode);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    /* message 4: commitment message (one byte of application data) */
    unsigned char z = 0;
    SSL_write(s, &z, 1);
    msg[4] = pump(s_out, c_in);
    unsigned char rb;
    flight = SSL_read(c, &rb, 1) == 1 && rb == 0;
    int ok = flight && SSL_is_init_finished(c) && SSL_is_init_finished(s);
    const char *ct = "x509";
    if (SSL_get_negotiated_server_cert_type(c) == TLSEXT_cert_type_rpk) ct = "rpk";
    char grp[64] = "?";
    const char *gn = SSL_group_to_name(c, SSL_get_negotiated_group(c));
    if (gn) snprintf(grp, sizeof(grp), "%s", gn);
    size_t tot = msg[1] + msg[2] + msg[3] + msg[4];
    int f = frags(msg[1]) + frags(msg[2]) + frags(msg[3]) + frags(msg[4]);
    printf("  %-6s %s  bytes(1..4)=%zu/%zu/%zu/%zu total=%zu  frags=%d/%d/%d/%d  RT=%d  cert_type=%s group=%s\n", mode,
           ok ? "OK  " : "FAIL", msg[1], msg[2], msg[3], msg[4], tot, frags(msg[1]), frags(msg[2]), frags(msg[3]),
           frags(msg[4]), f + 1, ct, grp);
    if (cf)
        fprintf(cf, "%s,%s,%d,%zu,%zu,%zu,%zu,%zu,%d,%d,%d,%d,%d,%s,%s\n", label, mode, ok, msg[1], msg[2], msg[3],
                msg[4], tot, frags(msg[1]), frags(msg[2]), frags(msg[3]), frags(msg[4]), f + 1, ct, grp);
    SSL_free(c);
    SSL_free(s);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    const char *csv = NULL, *label = "tls";
    if (argc < 2) {
        fprintf(stderr, "usage: %s <certdir> [--csv F] [--label L]\n", argv[0]);
        return 2;
    }
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--csv") && i + 1 < argc)
            csv = argv[++i];
        else if (!strcmp(argv[i], "--label") && i + 1 < argc)
            label = argv[++i];
    }
    FILE *cf = NULL;
    if (csv) {
        FILE *t = fopen(csv, "r");
        int existed = t != NULL;
        if (t) fclose(t);
        cf = fopen(csv, "a");
        if (cf && !existed)
            fprintf(cf, "label,mode,ok,msg1_bytes,msg2_bytes,msg3_bytes,msg4_bytes,total_bytes,"
                        "msg1_frags,msg2_frags,msg3_frags,msg4_frags,round_trips,cert_type,group\n");
    }
    printf("EAP-TLS 1.3 in process, %s (%s)\n", argv[1], OpenSSL_version(OPENSSL_VERSION));
    int rc = 0;
    rc |= run(argv[1], "chain", cf, label);
    rc |= run(argv[1], "leaf", cf, label);
    rc |= run(argv[1], "rpk", cf, label);
    if (cf) fclose(cf);
    return rc;
}
