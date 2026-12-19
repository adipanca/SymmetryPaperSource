/*
 * rlm_eap_edhoc.c    EAP-EDHOC responder (DN-AAA): the proposed hybrid PQC
 *                    protocol (method 4) and EDHOC methods 0-3.
 *
 * FreeRADIUS EAP sub-module implementing the DN-AAA (responder) side of the
 * role-symmetric EAP-EDHOC hybrid PQC handshake (Algorithms 4 and 6 of the
 * paper; the cryptographic steps are in edhoc/edhoc4.c).
 *
 * The cryptographic core (libedhoc4) is shared byte-for-byte with the UERANSIM
 * UE initiator, guaranteeing interoperability.
 *
 * EAP message flow (server = EDHOC responder, peer = EDHOC initiator):
 *   server -> peer : EAP-Request/EDHOC  (start, 1 byte 0x01)
 *   peer   -> server: EAP-Response/EDHOC (message_1)
 *   server -> peer : EAP-Request/EDHOC  (message_2)
 *   peer   -> server: EAP-Response/EDHOC (message_3)
 *   server -> peer : EAP-Request/EDHOC  (message_4 = AEAD(K_4, empty))
 *   peer   -> server: EAP-Response/EDHOC (empty ACK)
 *   server -> peer : EAP-Success  (+ MS-MPPE keys derived from MSK)
 *
 * Method 4 keys are per UE and rotated every session (no ephemeral X-Wing):
 * message_1 carries KeyID_B = SHA-256(pk_B) in clear, which
 * selects the record <db>/<record_id>/ through an in-memory index, rebuilt
 * from the record slots at start-up; an unknown KeyID is rejected from memory,
 * without disk access or KEM operation. The outer EAP identity
 * only has to be an anonymous NAI (RFC 7542 2.4: "@<realm>" or
 * "anonymous@<realm>", realm = anon_realm); it does not select anything.
 * The next
 * keys travel in EAD_1 / EAD_2; the rotated record is committed after
 * message_3 (one fdatasync, before message_4) and the slot with the old
 * sk_B is erased by a worker thread after message_4 is queued. There is no
 * grace key: a message_1 under a key the record no longer holds fails and
 * gets an EAP-Failure (see edhoc4_db.h).
 */
RCSID("$Id$")

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>

#include "eap.h"

#include <freeradius-devel/rad_assert.h>

#include "edhoc4.h"
#include "edhoc4_db.h"
#include "edhoc03.h"

#include <sodium.h>
#include <time.h>

/*
 * E4_TIMING=1: "[E4T] <tag> t_us=<CLOCK_MONOTONIC us> sess=0 len=<bytes>"
 * for bench/fullstack_bench.sh: aaa_commit (duration of the record
 * commit before message_4) and msk_tag (first 8 bytes of SHA-256(MSK); no
 * key material is printed). Written to E4_TIMING_FILE if set (radiusd -f
 * without -X points stderr at /dev/null), else to stderr.
 */
static int e4t_on(void)
{
	static int on = -1;
	if (on < 0) {
		char const *v = getenv("E4_TIMING");
		on = (v && atoi(v) > 0);
	}
	return on;
}

static uint64_t e4t_now_us(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000);
}

static void e4t_line(char const *line)
{
	char const *path = getenv("E4_TIMING_FILE");
	FILE *f = (path && path[0]) ? fopen(path, "a") : NULL;
	fputs(line, f ? f : stderr);
	if (f) fclose(f);
}

static void e4t_commit(uint64_t t0)
{
	char line[200];
	uint64_t t1;
	edhoc4_pool_stats_t st;
	if (!e4t_on()) return;
	t1 = e4t_now_us();
	edhoc4_pool_stats(&st);
	snprintf(line, sizeof(line), "[E4T] aaa_commit t_us=%llu sess=0 len=0 dur_us=%llu"
		 " pool_n=%d pool_taken=%lu pool_miss=%lu pool_refilled=%lu\n",
		 (unsigned long long)t1, (unsigned long long)(t1 - t0),
		 st.n, st.taken, st.miss, st.refilled);
	e4t_line(line);
}

/* message_1 at the DN-AAA: result, time, X-Wing decapsulations run */
static void e4t_msg1(uint64_t t0, unsigned long d0, int rc)
{
	char line[160];
	uint64_t t1;
	if (!e4t_on()) return;
	t1 = e4t_now_us();
	snprintf(line, sizeof(line), "[E4T] aaa_msg1 t_us=%llu sess=0 len=0 dur_us=%llu rc=%d decaps=%lu\n",
		 (unsigned long long)t1, (unsigned long long)(t1 - t0), rc, edhoc4_decaps_count() - d0);
	e4t_line(line);
}

static void e4t_msk_tag(uint8_t const *msk, size_t len)
{
	char line[128];
	uint8_t h[crypto_hash_sha256_BYTES];
	if (!e4t_on()) return;
	crypto_hash_sha256(h, msk, len);
	snprintf(line, sizeof(line), "[E4T] msk_tag t_us=%llu sess=0 len=%zu tag=%02x%02x%02x%02x%02x%02x%02x%02x\n",
		 (unsigned long long)e4t_now_us(), len, h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
	e4t_line(line);
}

typedef struct rlm_eap_edhoc_t {
	char const	*creds_path;	//!< legacy server.creds, only used to locate the db
	char const	*db_path;	//!< per-UE records <db>/<record_id>/ (method 4)
	edhoc4_db_index	*db_index;	//!< KeyID_B -> (record, slot), in memory
	char const	*emsk_dir;	//!< optional: <emsk_dir>/<record_id>.emsk.hex for aaa_keyexport
	char const	*anon_realm;	//!< realm of the anonymous outer identity (method 4)
	char const	*next_keygen;	//!< next X-Wing key pair: pregen (default, pool) or inline
	uint32_t	pool_size;	//!< pregen: keys kept ready (default 64)
	uint32_t	msg1_rate;	//!< message_1 per second per RADIUS client (0 = off)
	uint32_t	msg1_burst;	//!< token bucket depth
	char		db_buf[1024];
	char const	*creds03_path;	//!< server03.creds (responder creds, methods 0-3)
	char const	*peer_pub03_path; //!< ue03.pub (UE static keys, methods 0-3)
	edhoc03_creds	server03;
	edhoc03_peer	ue03_pub;
	int		have03;		//!< classical creds loaded
} rlm_eap_edhoc_t;

typedef struct edhoc_session_t {
	edhoc4_ctx	ctx;		//!< method 4 state
	edhoc4_db_rec	rec;		//!< method 4 per-UE record in use
	uint8_t		msk[E4_MSK_LEN];	//!< method 4 MSK, exported before commit
	uint8_t		emsk[E4_EMSK_LEN];
	edhoc03_ctx	ctx03;		//!< methods 0-3 state
	int		mode;		//!< 0 = undetermined, 3 = classical, 4 = pqc
	int		round;		//!< 0 = start sent, 1 = msg2 sent, 2 = msg4 sent
	uint8_t		in[E4_MAX_MSG];
	size_t		in_len;
	size_t		in_pos;
	uint8_t		out[E4_MAX_MSG];
	size_t		out_len;
	size_t		out_pos;
} edhoc_session_t;

static CONF_PARSER module_config[] = {
	{ "creds", FR_CONF_OFFSET(PW_TYPE_STRING | PW_TYPE_FILE_INPUT, rlm_eap_edhoc_t, creds_path), NULL },
	{ "creds03", FR_CONF_OFFSET(PW_TYPE_STRING | PW_TYPE_FILE_INPUT, rlm_eap_edhoc_t, creds03_path), NULL },
	{ "db", FR_CONF_OFFSET(PW_TYPE_STRING, rlm_eap_edhoc_t, db_path), NULL },
	{ "emsk_dir", FR_CONF_OFFSET(PW_TYPE_STRING, rlm_eap_edhoc_t, emsk_dir), NULL },
	{ "anon_realm", FR_CONF_OFFSET(PW_TYPE_STRING, rlm_eap_edhoc_t, anon_realm), "edhoc.internet" },
	{ "xwing_next_keygen", FR_CONF_OFFSET(PW_TYPE_STRING, rlm_eap_edhoc_t, next_keygen), "pregen" },
	{ "xwing_pool_size", FR_CONF_OFFSET(PW_TYPE_INTEGER, rlm_eap_edhoc_t, pool_size), "64" },
	{ "edhoc_msg1_rate", FR_CONF_OFFSET(PW_TYPE_INTEGER, rlm_eap_edhoc_t, msg1_rate), "50" },
	{ "edhoc_msg1_burst", FR_CONF_OFFSET(PW_TYPE_INTEGER, rlm_eap_edhoc_t, msg1_burst), "100" },
	{ "peer_pub03", FR_CONF_OFFSET(PW_TYPE_STRING | PW_TYPE_FILE_INPUT, rlm_eap_edhoc_t, peer_pub03_path), NULL },
	CONF_PARSER_TERMINATOR
};

static int mod_instantiate(CONF_SECTION *cs, void **instance)
{
	rlm_eap_edhoc_t *inst;

	*instance = inst = talloc_zero(cs, rlm_eap_edhoc_t);
	if (!inst) return -1;

	if (cf_section_parse(cs, inst, module_config) < 0) return -1;

	/* Default db: edhoc_db/ next to the legacy 'creds' file. */
	if (!inst->db_path) {
		char const *slash;

		if (!inst->creds_path || !(slash = strrchr(inst->creds_path, '/'))) {
			ERROR("rlm_eap_edhoc: 'db' (or 'creds' to locate it) must be configured");
			return -1;
		}
		snprintf(inst->db_buf, sizeof(inst->db_buf), "%.*s/edhoc_db",
			 (int)(slash - inst->creds_path), inst->creds_path);
		inst->db_path = inst->db_buf;
	}
	if (access(inst->db_path, R_OK | W_OK | X_OK) != 0) {
		ERROR("rlm_eap_edhoc: per-UE record db %s is not accessible", inst->db_path);
		return -1;
	}

	{
		struct timespec t0, t1;
		size_t n_rec = 0, n_key = 0;

		clock_gettime(CLOCK_MONOTONIC, &t0);
		inst->db_index = edhoc4_db_index_open(inst->db_path, &n_rec, &n_key);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		if (!inst->db_index) {
			ERROR("rlm_eap_edhoc: cannot scan the per-UE record db %s", inst->db_path);
			return -1;
		}
		INFO("rlm_eap_edhoc: method-4 per-UE records in %s: %zu record(s), %zu KeyID(s), "
		     "index rebuilt in %.1f ms", inst->db_path, n_rec, n_key,
		     (t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6);
		/* message_1 DoS defences (before any KEM operation): replay cache
		 * per KeyID (always on) and a token bucket per RADIUS client */
		edhoc4_db_set_rate(inst->db_index, inst->msg1_rate, inst->msg1_burst);
		INFO("rlm_eap_edhoc: message_1 replay cache on, rate limit %u/s burst %u per RADIUS client%s",
		     inst->msg1_rate, inst->msg1_burst, inst->msg1_rate ? "" : " (off)");
	}

	/* Next one-time key pair (Nsk_B, Npk_B in EAD_2): taken from a pool kept
	 * in locked memory and refilled by a low-priority thread after each
	 * commit (pregen, default), or generated while message_1 is processed
	 * (inline). The pool is never stored; it is rebuilt at every start.
	 * EDHOC4_ROTATION_POOL=<n> (older scripts) overrides: 0 = inline. */
	{
		int mode = edhoc4_next_keygen_parse(inst->next_keygen);
		int size = (int)inst->pool_size;
		char const *ps = getenv("EDHOC4_ROTATION_POOL");
		struct timespec t0, t1;
		edhoc4_pool_stats_t st;

		if (mode < 0) {
			ERROR("rlm_eap_edhoc: unknown xwing_next_keygen %s (pregen | inline)", inst->next_keygen);
			return -1;
		}
		if (ps) {
			size = atoi(ps);
			mode = size > 0 ? E4_NEXT_KEYGEN_PREGEN : E4_NEXT_KEYGEN_INLINE;
		}
		if (size < 0 || size > E4_POOL_MAX ||
		    edhoc4_pool_config(mode, size) != E4_OK) {
			ERROR("rlm_eap_edhoc: xwing_pool_size %d out of range (0..%d)", size, E4_POOL_MAX);
			return -1;
		}
		clock_gettime(CLOCK_MONOTONIC, &t0);
		if (edhoc4_pool_fill(size) != E4_OK) {
			ERROR("rlm_eap_edhoc: cannot fill the next-key pool");
			return -1;
		}
		clock_gettime(CLOCK_MONOTONIC, &t1);
		edhoc4_pool_stats(&st);
		INFO("rlm_eap_edhoc: next X-Wing key pair %s, pool %d key(s) ready in %.1f ms%s",
		     edhoc4_next_keygen_name(mode), st.n,
		     (t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6,
		     st.size ? (st.locked ? ", locked memory" : ", NOT locked (mlock failed)") : "");
	}

	/* Classical methods 0-3 credentials are optional. */
	if (inst->creds03_path && inst->peer_pub03_path) {
		if (edhoc03_creds_load(inst->creds03_path, &inst->server03) != E3_OK) {
			ERROR("rlm_eap_edhoc: failed to load classical creds from %s", inst->creds03_path);
			return -1;
		}
		if (edhoc03_pub_load(inst->peer_pub03_path, &inst->ue03_pub) != E3_OK) {
			ERROR("rlm_eap_edhoc: failed to load classical peer key from %s", inst->peer_pub03_path);
			return -1;
		}
		inst->have03 = 1;
		INFO("rlm_eap_edhoc: loaded classical methods 0-3 credentials");
	}
	return 0;
}

/*
 *	Send EAP-Request/EDHOC start; the peer replies with message_1.
 */
static int mod_session_init(void *instance, eap_handler_t *handler)
{
	EAP_DS		*eap_ds = handler->eap_ds;
	edhoc_session_t	*sess;

	(void) instance;

	sess = talloc_zero(handler, edhoc_session_t);
	if (!sess) return 0;

	/* Responder core is chosen once message_1 reveals the method. */
	sess->mode = 0;
	sess->round = 0;
	sess->in_len = 0;
	sess->in_pos = 0;
	sess->out_len = 0;
	sess->out_pos = 0;

	handler->opaque = sess;
	handler->free_opaque = NULL;	/* talloc'd under handler */

	eap_ds->request->code = PW_EAP_REQUEST;
	eap_ds->request->type.num = PW_EAP_EDHOC;
	eap_ds->request->type.data = talloc_array(eap_ds->request, uint8_t, 1);
	if (!eap_ds->request->type.data) return 0;
	eap_ds->request->type.data[0] = 0x01;	/* EDHOC-Start */
	eap_ds->request->type.length = 1;

	handler->stage = PROCESS;
	return 1;
}

static int edhoc_emit_eap(EAP_DS *eap_ds, uint8_t code, const uint8_t *buf, size_t len)
{
	eap_ds->request->code = code;
	eap_ds->request->type.num = PW_EAP_EDHOC;
	eap_ds->request->type.data = talloc_array(eap_ds->request, uint8_t, len);
	if (!eap_ds->request->type.data) return 0;
	memcpy(eap_ds->request->type.data, buf, len);
	eap_ds->request->type.length = len;
	return 1;
}

static int edhoc_send_ack(EAP_DS *eap_ds, uint8_t code)
{
	uint8_t ack = 0x00;

	return edhoc_emit_eap(eap_ds, code, &ack, sizeof(ack));
}

static int edhoc_send_fragment(EAP_DS *eap_ds, edhoc_session_t *sess, uint8_t code)
{
	const size_t first_cap = E4_EDHOC_FRAG_WIRE_MAX - E4_EDHOC_FRAG_HDR_LEN - E4_EDHOC_FRAG_LEN_LEN;
	const size_t next_cap = E4_EDHOC_FRAG_WIRE_MAX - E4_EDHOC_FRAG_HDR_LEN;
	size_t remaining = sess->out_len - sess->out_pos;
	size_t frag_cap = (sess->out_pos == 0) ? first_cap : next_cap;
	size_t frag_len = remaining < frag_cap ? remaining : frag_cap;
	size_t wire_len = E4_EDHOC_FRAG_HDR_LEN + ((sess->out_pos == 0 && remaining > frag_len) ? E4_EDHOC_FRAG_LEN_LEN : 0) + frag_len;
	uint8_t *wire;
	size_t pos = 0;

	if (remaining == 0)
		return 0;

	wire = talloc_array(eap_ds->request, uint8_t, wire_len);
	if (!wire)
		return 0;

	wire[pos++] = (remaining > frag_len ? E4_EDHOC_FRAG_FLAG_MORE : 0) |
		      ((sess->out_pos == 0 && remaining > frag_len) ? E4_EDHOC_FRAG_FLAG_LEN : 0);
	if (sess->out_pos == 0 && remaining > frag_len) {
		uint16_t total = htons((uint16_t)sess->out_len);
		memcpy(wire + pos, &total, sizeof(total));
		pos += sizeof(total);
	}

	memcpy(wire + pos, sess->out + sess->out_pos, frag_len);
	sess->out_pos += frag_len;
	if (sess->out_pos >= sess->out_len) {
		sess->out_len = 0;
		sess->out_pos = 0;
	}

	return edhoc_emit_eap(eap_ds, code, wire, wire_len);
}

static int edhoc_queue_outgoing(EAP_DS *eap_ds, edhoc_session_t *sess, uint8_t code,
				    const uint8_t *buf, size_t len)
{
	const size_t first_cap = E4_EDHOC_FRAG_WIRE_MAX - E4_EDHOC_FRAG_HDR_LEN - E4_EDHOC_FRAG_LEN_LEN;

	if (len == 0)
		return edhoc_send_ack(eap_ds, code);

	if (len <= first_cap) {
		uint8_t wire[E4_MAX_MSG + E4_EDHOC_FRAG_HDR_LEN] = {0};

		wire[0] = 0x00;
		memcpy(wire + 1, buf, len);
		return edhoc_emit_eap(eap_ds, code, wire, len + 1);
	}

	if (len > sizeof(sess->out)) {
		ERROR("rlm_eap_edhoc: outgoing payload too large (%zu)", len);
		return 0;
	}

	memcpy(sess->out, buf, len);
	sess->out_len = len;
	sess->out_pos = 0;
	return edhoc_send_fragment(eap_ds, sess, code);
}

static int edhoc_consume_incoming(edhoc_session_t *sess, const uint8_t *in, size_t in_len,
				  const uint8_t **msg, size_t *msg_len, int *need_ack)
{
	uint8_t flags;
	size_t pos = 0;

	*need_ack = 0;
	*msg = NULL;
	*msg_len = 0;

	if (!in || in_len == 0)
		return E4_ERR_PARSE;

	flags = in[pos++];
	if (flags & E4_EDHOC_FRAG_FLAG_LEN) {
		uint16_t total = 0;

		if (in_len < E4_EDHOC_FRAG_HDR_LEN + E4_EDHOC_FRAG_LEN_LEN)
			return E4_ERR_PARSE;
		memcpy(&total, in + pos, sizeof(total));
		total = ntohs(total);
		pos += sizeof(total);
		if (total == 0 || total > E4_MAX_MSG)
			return E4_ERR_BUF;
		if (!sess->in_len) {
			sess->in_len = total;
			sess->in_pos = 0;
		} else if (sess->in_len != total) {
			return E4_ERR_PARSE;
		}
	}

	if (in_len < pos)
		return E4_ERR_PARSE;

	if (sess->in_len) {
		size_t payload_len = in_len - pos;

		if (sess->in_pos + payload_len > sess->in_len)
			return E4_ERR_BUF;
		memcpy(sess->in + sess->in_pos, in + pos, payload_len);
		sess->in_pos += payload_len;
		if (flags & E4_EDHOC_FRAG_FLAG_MORE) {
			*need_ack = 1;
			return E4_OK;
		}
		if (sess->in_pos != sess->in_len)
			return E4_ERR_PARSE;
		*msg = sess->in;
		*msg_len = sess->in_len;
		sess->in_len = 0;
		sess->in_pos = 0;
		return E4_OK;
	}

	if (flags & E4_EDHOC_FRAG_FLAG_MORE)
		return E4_ERR_PARSE;

	*msg = in + pos;
	*msg_len = in_len - pos;
	return E4_OK;
}

static void memset_s_wipe(void *p, size_t n)
{
	volatile uint8_t *v = p;

	while (n--) *v++ = 0;
}

/* method 4: the outer EAP identity must be an anonymous NAI of our realm,
 * "@<realm>" or "anonymous@<realm>" (RFC 7542 2.4); it selects no record */
static int edhoc_anonymous_nai(rlm_eap_edhoc_t const *inst, char const *identity)
{
	char const *realm = inst->anon_realm ? inst->anon_realm : "edhoc.internet";
	char const *at;

	if (!identity) return 0;
	at = strchr(identity, '@');
	if (!at || strcmp(at + 1, realm) != 0) return 0;
	return at == identity || ((size_t)(at - identity) == 9 && strncmp(identity, "anonymous", 9) == 0);
}

/* EMSK for the key-bootstrapping step (bootstrap/aaa_keyexport.py --emsk-file),
 * named by the internal record id */
static void edhoc_export_emsk(rlm_eap_edhoc_t *inst, char const *record_id, uint8_t const *emsk)
{
	char path[1200];
	FILE *f;
	int fd;

	if (!inst->emsk_dir || !record_id || !*record_id || strchr(record_id, '/')) return;
	snprintf(path, sizeof(path), "%s/%s.emsk.hex", inst->emsk_dir, record_id);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) return;
	f = fdopen(fd, "w");
	if (!f) { close(fd); return; }
	for (int i = 0; i < E4_EMSK_LEN; i++) fprintf(f, "%02x", emsk[i]);
	fclose(f);
}

static int CC_HINT(nonnull) mod_process(void *instance, eap_handler_t *handler)
{
	EAP_DS		*eap_ds = handler->eap_ds;
	edhoc_session_t	*sess = handler->opaque;
	REQUEST		*request = handler->request;
	uint8_t		out[E4_MAX_MSG];
	size_t		out_len = 0;
	const uint8_t	*in = eap_ds->response->type.data;
	size_t		in_len = eap_ds->response->type.length;
	const uint8_t	*msg = NULL;
	size_t		msg_len = 0;
	int		need_ack = 0;
	int		rc;

	(void) instance;
	rad_assert(handler->stage == PROCESS);

	if (!sess) {
		REDEBUG("rlm_eap_edhoc: missing session state");
		eap_ds->request->code = PW_EAP_FAILURE;
		return 0;
	}

	if (sess->out_pos < sess->out_len) {
		if (!edhoc_send_fragment(eap_ds, sess, PW_EAP_REQUEST)) {
			REDEBUG("rlm_eap_edhoc: failed to continue fragmented send");
			eap_ds->request->code = PW_EAP_FAILURE;
			return 0;
		}
		RDEBUG2("rlm_eap_edhoc: continued outgoing fragment (%zu bytes remaining)",
			sess->out_len - sess->out_pos);
		return 1;
	}

	rc = edhoc_consume_incoming(sess, in, in_len, &msg, &msg_len, &need_ack);
	if (rc != E4_OK) {
		REDEBUG("rlm_eap_edhoc: fragment parse failed: %s", edhoc4_strerror(rc));
		eap_ds->request->code = PW_EAP_FAILURE;
		return 0;
	}

	if (need_ack) {
		if (!edhoc_send_ack(eap_ds, PW_EAP_REQUEST)) {
			REDEBUG("rlm_eap_edhoc: failed to ACK incoming fragment");
			eap_ds->request->code = PW_EAP_FAILURE;
			return 0;
		}
		RDEBUG2("rlm_eap_edhoc: ACKed incoming fragment (%zu bytes buffered)", sess->in_pos);
		return 1;
	}

	switch (sess->round) {
	case 0:	/* expect message_1 -> build message_2 */
		if (sess->mode == 0) {
			if (msg_len == (size_t)(1 + E3_X_PK + E3_CONN_ID) && msg[0] <= 3) {
				sess->mode = 3;
			} else {
				sess->mode = 4;
			}
		}
		if (sess->mode == 3) {
			rlm_eap_edhoc_t *inst3 = (rlm_eap_edhoc_t *) instance;
			if (!inst3->have03) {
				REDEBUG("rlm_eap_edhoc: classical method requested but creds03 not configured");
				eap_ds->request->code = PW_EAP_FAILURE;
				return 0;
			}
			edhoc03_init_responder(&sess->ctx03, &inst3->server03, &inst3->ue03_pub);
			rc = edhoc03_r_handle_msg1(&sess->ctx03, msg, msg_len, out, sizeof(out), &out_len);
			if (rc != E3_OK) {
				REDEBUG("rlm_eap_edhoc: message_1 (classical) failed: %s", edhoc03_strerror(rc));
				eap_ds->request->code = PW_EAP_FAILURE;
				return 0;
			}
		} else {
			rlm_eap_edhoc_t *inst4 = (rlm_eap_edhoc_t *) instance;
			char const *identity = handler->identity;

			/* only the form of the outer identity is checked; KeyID_B in
			 * message_1 selects the per-UE record */
			if (!identity && request->username) identity = request->username->vp_strvalue;
			if (!edhoc_anonymous_nai(inst4, identity)) {
				REDEBUG("rlm_eap_edhoc: method 4 needs an anonymous outer identity "
					"(@%s or anonymous@%s)", inst4->anon_realm, inst4->anon_realm);
				eap_ds->request->code = PW_EAP_FAILURE;
				return 0;
			}
			{
				uint64_t t0 = e4t_on() ? e4t_now_us() : 0;
				unsigned long d0 = edhoc4_decaps_count();

				/* Algorithm 4: record by KeyID_B, Message1 -> Message2 */
				char client[64] = "";
				fr_ipaddr_t const *src = &request->packet->src_ipaddr;

				inet_ntop(src->af, &src->ipaddr, client, sizeof(client));
				rc = edhoc4_db_handle_msg1_from(inst4->db_index, client, &sess->ctx, &sess->rec,
								msg, msg_len, out, sizeof(out), &out_len);
				e4t_msg1(t0, d0, rc);
			}
			if (rc != E4_OK) {
				edhoc4_db_stats ds;

				edhoc4_db_stats_get(inst4->db_index, &ds);
				REDEBUG("rlm_eap_edhoc: message_1 processing failed: %s (rejected so far: "
					"unknown KeyID %lu, replay %lu, AEAD %lu, rate %lu)", edhoc4_strerror(rc),
					ds.rej_unknown_keyid, ds.rej_replay, ds.rej_aead_msg1, ds.rej_rate);
				eap_ds->request->code = PW_EAP_FAILURE;
				return 0;
			}
			RDEBUG2("rlm_eap_edhoc: record %s (by KeyID)", sess->rec.id);
		}
		if (!edhoc_queue_outgoing(eap_ds, sess, PW_EAP_REQUEST, out, out_len)) return 0;
		sess->round = 1;
		RDEBUG2("rlm_eap_edhoc: sent message_2 (%zu bytes, mode %d)", out_len, sess->mode);
		return 1;

	case 1:	/* expect message_3 -> derive MSK/EMSK */
		if (sess->mode == 3) {
			rc = edhoc03_r_handle_msg3(&sess->ctx03, msg, msg_len, out, sizeof(out), &out_len);
			if (rc != E3_OK) {
				REDEBUG("rlm_eap_edhoc: message_3 (classical) failed: %s", edhoc03_strerror(rc));
				eap_ds->request->code = PW_EAP_FAILURE;
				return 0;
			}
			if (!sess->ctx03.done) {
				REDEBUG("rlm_eap_edhoc: classical handshake not complete");
				eap_ds->request->code = PW_EAP_FAILURE;
				return 0;
			}
			/* Classical EDHOC has no message_4: succeed right after message_3. */
			eap_ds->request->code = PW_EAP_SUCCESS;
			eap_add_reply(request, "MS-MPPE-Recv-Key", sess->ctx03.msk, 32);
			eap_add_reply(request, "MS-MPPE-Send-Key", sess->ctx03.msk + 32, 32);
			RDEBUG2("rlm_eap_edhoc: classical authentication success, MSK exported");
			return 1;
		}
		/* Algorithm 6: Message3 -> Message4, then the record commit */
		rc = edhoc4_r_handle_msg3(&sess->ctx, msg, msg_len, out, sizeof(out), &out_len);
		if (rc != E4_OK) {
			REDEBUG("rlm_eap_edhoc: message_3 processing failed: %s", edhoc4_strerror(rc));
			edhoc4_ctx_wipe(&sess->ctx);
			edhoc4_db_rec_wipe(&sess->rec);
			eap_ds->request->code = PW_EAP_FAILURE;
			return 0;
		}
		/* export MSK/EMSK, then commit: (Nsk_B, Npk_B, Npk_A) to the
		 * other slot with one fdatasync, before message_4 */
		memcpy(sess->msk, sess->ctx.msk, E4_MSK_LEN);
		memcpy(sess->emsk, sess->ctx.emsk, E4_EMSK_LEN);
		edhoc_export_emsk((rlm_eap_edhoc_t *) instance, sess->rec.id, sess->emsk);
		e4t_msk_tag(sess->msk, E4_MSK_LEN);
		{
			uint64_t t0 = e4t_now_us();
			rc = edhoc4_db_commit(&sess->ctx, &sess->rec);
			e4t_commit(t0);
		}
		if (rc != E4_OK) {
			edhoc4_db_rec_wipe(&sess->rec);
			REDEBUG("rlm_eap_edhoc: key rotation commit failed: %s", edhoc4_strerror(rc));
			eap_ds->request->code = PW_EAP_FAILURE;
			return 0;
		}
		sess->ctx.done = 1;	/* ctx was wiped by the commit; keys live in sess */
		if (!edhoc_queue_outgoing(eap_ds, sess, PW_EAP_REQUEST, out, out_len)) {
			edhoc4_db_erase_old_async(&sess->rec);
			edhoc4_db_rec_wipe(&sess->rec);
			return 0;
		}
		/* the slot with the old sk_B is erased off the critical path */
		edhoc4_db_erase_old_async(&sess->rec);
		edhoc4_db_rec_wipe(&sess->rec);
		edhoc4_pool_refill_async();	/* replace the key this run took */
		sess->round = 2;
		RDEBUG2("rlm_eap_edhoc: sent message_4 (%zu bytes), handshake keys derived"
			" (next-key pool misses: %lu)", out_len, edhoc4_pool_misses());
		return 1;

	case 2:	/* expect empty ACK -> EAP-Success + MPPE keys */
		if (msg_len != 0) {
			REDEBUG("rlm_eap_edhoc: expected empty ACK after message_4");
			eap_ds->request->code = PW_EAP_FAILURE;
			return 0;
		}
		if (!sess->ctx.done) {
			REDEBUG("rlm_eap_edhoc: handshake not complete");
			eap_ds->request->code = PW_EAP_FAILURE;
			return 0;
		}
		eap_ds->request->code = PW_EAP_SUCCESS;
		/* MSK: first 32 bytes -> Recv-Key, next 32 -> Send-Key (RFC 2548/3748) */
		eap_add_reply(request, "MS-MPPE-Recv-Key", sess->msk, 32);
		eap_add_reply(request, "MS-MPPE-Send-Key", sess->msk + 32, 32);
		memset_s_wipe(sess->msk, sizeof(sess->msk));
		memset_s_wipe(sess->emsk, sizeof(sess->emsk));
		RDEBUG2("rlm_eap_edhoc: authentication success, MSK exported");
		return 1;

	default:
		eap_ds->request->code = PW_EAP_FAILURE;
		return 0;
	}
}

/*
 *	The module name should be the only globally exported symbol.
 */
/* pool statistics at shutdown; the pool keys are wiped at exit */
static int mod_detach(void *instance)
{
	edhoc4_pool_stats_t st;
	rlm_eap_edhoc_t *inst = instance;

	if (inst && inst->db_index) {
		edhoc4_db_stats ds;

		edhoc4_db_stats_get(inst->db_index, &ds);
		INFO("rlm_eap_edhoc: message_1 rejected: unknown KeyID %lu, replay %lu, AEAD %lu, rate %lu",
		     ds.rej_unknown_keyid, ds.rej_replay, ds.rej_aead_msg1, ds.rej_rate);
	}
	edhoc4_pool_stats(&st);

	INFO("rlm_eap_edhoc: next-key pool (%s, size %d): taken %lu, pool_miss %lu, inline %lu,"
	     " refilled %lu, refill CPU %.1f us/key", edhoc4_next_keygen_name(st.mode), st.size,
	     st.taken, st.miss, st.inline_gen, st.refilled,
	     st.refilled ? st.refill_cpu_ns / 1e3 / st.refilled : 0.0);
	edhoc4_pool_clear();
	return 0;
}

extern rlm_eap_module_t rlm_eap_edhoc;
rlm_eap_module_t rlm_eap_edhoc = {
	.name		= "eap_edhoc",
	.instantiate	= mod_instantiate,
	.detach		= mod_detach,
	.session_init	= mod_session_init,
	.process	= mod_process,
};
