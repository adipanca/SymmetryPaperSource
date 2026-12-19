# Role-Symmetric EAP-EDHOC with Hybrid Post-Quantum Cryptography

Source code, formal models, measurement data and figure scripts of the paper

> **Role-Symmetric EAP-EDHOC with Hybrid Post-Quantum Cryptography for 5G
> Secondary Authentication and Application-Server Access**
> Adi Panca Saputra Iskandar, SeongHan Shin, Yongho Ko, I Wayan Adi Juliawan
> Pawana, Hoseok Kwon, and Ilsun You. Submitted to *Symmetry* (MDPI), 2026.

```bibtex
@unpublished{iskandar2026rolesymmetric,
  title  = {Role-Symmetric {EAP-EDHOC} with Hybrid Post-Quantum Cryptography
            for {5G} Secondary Authentication and Application-Server Access},
  author = {Iskandar, Adi Panca Saputra and Shin, SeongHan and Ko, Yongho and
            Pawana, I Wayan Adi Juliawan and Kwon, Hoseok and You, Ilsun},
  note   = {Submitted to Symmetry},
  year   = {2026}
}
```

## Summary

The proposal is a role-symmetric hybrid post-quantum EAP-EDHOC method for 5G
secondary authentication between the UE and the data-network AAA server
(DN-AAA). Each party receives exactly one **X-Wing** (X25519 + ML-KEM-768)
encapsulation to a *one-time static* key, authenticates with a detached
**ML-DSA-44** signature that is independent of the KEM keys, and **rotates**
its X-Wing key in every run (the next public keys travel in EAD_1 / EAD_2;
the old secret keys are erased), which gives forward secrecy and
post-compromise security without an ephemeral key pair and KCI resistance in
both directions. Message1 carries **KeyID_B = H(pk_B)** in the clear, so the
DN-AAA finds the UE's record by it and the outer EAP identity is an
**anonymous NAI** (`@edhoc.internet`). The exported EMSK bootstraps
application keys (OSCORE) for login-free access to an application server.

Messages: Message1 2,424 B, Message2 6,097 B, Message3 3,756 B, Message4 16 B,
15 RADIUS round trips.

## Testbed

![Testbed architecture](figures/testbed_architecture.png)

| Component | Code | Status |
|---|---|---|
| EAP-EDHOC core (proposal, X-Wing, key records, next-key pool; EDHOC methods 0-3) | [`edhoc/`](edhoc) | new |
| DN-AAA: FreeRADIUS 3.2.6 + `rlm_eap_edhoc` | [`freeradius/`](freeradius) | new module + 3-file patch |
| UE and gNB: UERANSIM v3.2.7 | [`ueransim/`](ueransim) | patch (EAP-EDHOC peer in 5GSM) |
| 5G core: Open5GS v2.7.2-173-g70310979c | [`open5gs/`](open5gs) | patch (SMF authenticator, UPF EAP relay, AMF delivery) |
| Other Open5GS NFs (NRF, SCP, UDR, UDM, AUSF, NSSF, BSF, PCF), primary 5G-AKA | upstream | unchanged |
| EAP-TLS Classic / Hybrid PQC baselines (FreeRADIUS `rlm_eap_tls`, OpenSSL 3.2.6 + oqs-provider) | [`bench/tls/`](bench/tls) | configuration only |
| EMSK key bootstrapping (USRK/DSRK, OSCORE) | [`bootstrap/`](bootstrap) | new |
| Benchmarks, analysis | [`bench/`](bench) | new |
| ProVerif models | [`proverif/`](proverif) | new |
| Raw results, figures | [`results/`](results), [`notebook/`](notebook), [`figures/`](figures) | data |

UERANSIM and Open5GS are shipped as **patches against the upstream tags**
(`*/apply.sh` clones the tag and applies the patch), so the changes can be
read directly. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Paper → code

| Paper | File | Function |
|---|---|---|
| Algorithm 1, X-Wing KeyGen / Encaps / Decaps | `edhoc/edhoc4.c` | `xwing_keypair_derand`, `xwing_encaps_derand`, `xwing_decaps` |
| Algorithm 2, long-term key generation | `edhoc/edhoc4.c`, `edhoc/keygen.c` | `edhoc4_gen_creds`, `edhoc4_keygen` tool |
| Algorithm 3, Message1 (UE) | `edhoc/edhoc4.c` | `edhoc4_i_make_msg1` |
| Algorithm 4, Message2 (DN-AAA) | `edhoc/edhoc4_db.c`, `edhoc/edhoc4.c` | `edhoc4_db_handle_msg1` (record by KeyID_B) → `edhoc4_r_handle_msg1` (`edhoc4_r_open_msg1`) |
| Algorithm 5, Message3 (UE) | `edhoc/edhoc4.c`; UE write of NEXT: `edhoc/edhoc4_db.c` | `edhoc4_i_handle_msg2`; `edhoc4_ue_store_next` |
| Algorithm 6, Message4 (DN-AAA) | `edhoc/edhoc4.c`; record commit: `edhoc/edhoc4_db.c` | `edhoc4_r_handle_msg3`; `edhoc4_db_commit` |
| Algorithm 7, Message4 processing and export (UE) | `edhoc/edhoc4.c`; promotion: `edhoc/edhoc4_db.c` | `edhoc4_i_handle_msg4`, `derive_prk_out_and_msk`; `edhoc4_ue_promote` |
| Key synchronization and recovery (CUR/NEXT, fallback) | `edhoc/edhoc4_db.c`, `edhoc/edhoc4_db.h` | two-slot records, `edhoc4_rec_*` |
| EAP-EDHOC in FreeRADIUS | `freeradius/rlm_eap_edhoc/rlm_eap_edhoc.c` | `mod_process` |
| EAP-EDHOC in the UE | `ueransim/ueransim-v3.2.7-eap-edhoc.patch` | `src/ue/nas/sm/transport.cpp` |
| Secondary authentication in the SMF, UPF relay | `open5gs/open5gs-70310979c-secondary-auth.patch` | `src/smf/gsm-sm.c`, `src/smf/radius-client.c`, `src/upf/eap-relay.c` |
| EMSK key bootstrapping | `bootstrap/` | `keyschedule.py`, `bootstrap.c` |
| ProVerif models (proposal, T0-T3, EAP-TLS) | `proverif/` | `gen_m4v5.py`, `*.pv` |

## Prerequisites

Tested on Ubuntu 24.04 LTS (kernel 7.0.0-38-generic), x86-64.

| Tool / library | Version used |
|---|---|
| GCC | 13.3.0 |
| CMake / Meson / Ninja | 3.28.3 / 1.3.2 / 1.11.1 |
| libsodium (X25519, Ed25519, SHA-256, HKDF) | 1.0.18 |
| mbedTLS `libmbedcrypto` (AES-128-GCM) | 2.28.8 |
| PQClean (ML-KEM-768, ML-DSA-44, clean) | commit 0586a82, vendored in `third_party/PQClean` |
| OpenSSL (system; EAP-TLS Classic) | 3.0.13 |
| OpenSSL / liboqs / oqs-provider (EAP-TLS Hybrid PQC) | 3.2.6 / 14b9e6a / 7e70df2 (`bench/tls/build_pqc_tls.sh`) |
| FreeRADIUS / UERANSIM / Open5GS | release_3_2_6 / v3.2.7 / 70310979c |
| MongoDB (Open5GS subscriber DB) | 4.4.29 |
| ProVerif | 2.05 |
| Python 3, matplotlib, numpy, pandas, scipy, cryptography | 3.12.3, 3.6.3, 1.26.4, 2.1.4, 1.11.4, 41.0.7 |

```bash
sudo apt install -y build-essential git cmake meson ninja-build pkg-config \
  libsodium-dev libmbedtls-dev libssl-dev libtalloc-dev \
  libsctp-dev lksctp-tools libyaml-dev libmicrohttpd-dev libmongoc-dev libbson-dev \
  libidn11-dev libnghttp2-dev libgnutls28-dev libgcrypt20-dev libtins-dev libcurl4-openssl-dev \
  python3-matplotlib python3-numpy python3-pandas python3-scipy python3-cryptography
```

## Build

```bash
# 1. EAP-EDHOC core and its unit tests (no root needed)
make -C edhoc && make -C edhoc test

# 2. DN-AAA: FreeRADIUS + rlm_eap_edhoc (PREFIX may be a user-owned directory)
freeradius/apply.sh
PREFIX=/usr/local freeradius/build.sh
PREFIX=/usr/local freeradius/configure_dn_aaa.sh

# 3. Benchmarks and test certificates
make -C bench
bench/tls/build_pqc_tls.sh          # only for EAP-TLS Hybrid PQC
bench/tls/make_certs.sh
make -C bench eap_tls_hybrid_bench  # only for EAP-TLS Hybrid PQC

# 4. 5G testbed (full 5G core path only)
ueransim/apply.sh && ueransim/build.sh
open5gs/apply.sh  && open5gs/build.sh
```

## Run

```bash
# provision key records and start radiusd (EAP-EDHOC + EAP-TLS Classic)
PREFIX=/usr/local bench/setup_dn_aaa.sh

# 20 handshakes of the proposal over EAP/RADIUS, next key pre-generated
bench/e2e_radius_bench --method 4 --ue-dir /usr/local/etc/edhoc/ue/edhoc-ue \
  --iters 20 --next-keygen pregen --csv /tmp/hs.csv --label check
```

The harness prints, per run, the message sizes (2424/6097/3756/16 B) and the
RADIUS round trips (15). For the 5G core, `bench/fullstack_bench.sh` starts
the NFs (`bench/run_5gc.sh`), gNB and UE and drives PDU sessions through
`nr-cli` (needs root for the TUN devices).

## Reproducing the paper

Every table and figure, with its command and expected run time:
[docs/REPRODUCE.md](docs/REPRODUCE.md). Every number, with its source file
and column: [docs/RESULTS.md](docs/RESULTS.md) (generated by
`bench/paper_numbers.py`).

```bash
make -C edhoc test                          # unit tests, ~1 min
proverif/run_all.sh                         # all ProVerif queries, ~15 min (3 jobs)
python3 bench/paper_numbers.py              # numbers from results/
python3 bench/render_figures.py             # figures from notebook/figures.ipynb
```

## Implementation notes

- **Next-key pre-generation.** The next one-time X-Wing key pair (Nsk_A/Npk_A
  at the UE, Nsk_B/Npk_B at the DN-AAA) does not depend on the run: it is
  fresh randomness used once. With `xwing_next_keygen = pregen` (default) it
  is taken from a process-wide pool in locked memory (`mlock`) that a
  low-priority thread refills in the background (DN-AAA pool: 64 keys,
  `xwing_pool_size`; UE: 1 key). A taken key is never returned; a failed run
  wipes it with the context; the pool is zeroized when cleared and at exit,
  never written to disk or logs, and rebuilt after a restart. An empty pool
  falls back to inline generation and counts a `pool_miss`. The protocol,
  the messages and the ProVerif models are the same in both modes.
- **`inline` mode.** `xwing_next_keygen = inline` (FreeRADIUS) /
  `secondaryAuth.xwingNextKeygen: inline` (UE) / `--next-keygen inline`
  (harness) generates the next key inside the handshake, as written in
  Algorithms 3 and 4; the end-to-end numbers in the paper's handshake figure
  include KeyGen in the handshake. `make -C edhoc test` checks that inline
  mode reproduces the recorded transcripts byte for byte.
- **Durable state.** The UE writes NEXT with one `fdatasync` before
  Message3; the DN-AAA commits its record with one `fdatasync` before
  Message4 and erases the old sk_B off the critical path. The KeyID_B index
  of the DN-AAA lives in memory and is rebuilt from the records at start-up.
- **Peer verification keys are pinned (fail closed).** Provisioning
  (`edhoc4_keygen`) writes the DN-AAA's VK_R and ID_CRED_R next to the UE
  record (`dn.vk`, `dn.id_cred`); `edhoc4_ue_load` refuses to run without
  them (`E4_ERR_NOPIN`, -12) and `edhoc4_ue_init_ctx` pins them. The UE
  checks ID_CRED_R and VK_R of Plaintext2 against the pin before sigma_R
  (`E4_ERR_PEER`), so a holder of a leaked one-time sk_B cannot sign
  message_2 with its own ML-DSA key (test T8). The DN-AAA needs a lookup or
  a pin and always compares VK_I of Plaintext3 with the provisioned key.
- **Message1 replay cache and DoS limits.** Per KeyID_B the DN-AAA keeps the
  SHA-256 of the last 8 ct_B whose message_1 passed the AEAD; the same ct_B
  again is refused before any KEM operation (`E4_ERR_REPLAY`, -13). A
  per-RADIUS-client token bucket (`edhoc_msg1_rate`, default 50/s,
  `edhoc_msg1_burst` 100; `E4_ERR_RATE`, -14) applies before the Decaps.
  Rejections are counted per class (unknown KeyID, replay, AEAD, rate) and
  logged; the CPU cost per class is measured by `bench/dos_bench`.
- **One handshake per UE record.** `edhoc4_ue_lock` takes `flock` on the UE
  record directory from `edhoc4_ue_load` to the promotion; UERANSIM queues an
  EAP-EDHOC start of a second PDU session until the running handshake ends.
  On the DN-AAA, `edhoc4_db_commit` refuses a second commit under the same
  KeyID (`E4_ERR_STATE`). Tests T9 (replay, forged ct_B, unknown KeyID, rate)
  and T10 (two UE threads on one record, the DN-only race) are in
  `edhoc/dbtest.c`.
- **Test material.** `testing123` is the FreeRADIUS example RADIUS secret,
  the UE key/OP in `ueransim/` are the UERANSIM examples, and all
  certificates and key records are generated locally by the scripts; none is
  meant for production.

## License

- Code of this repository (`edhoc/`, `freeradius/rlm_eap_edhoc/`, `bench/`,
  `bootstrap/`, `proverif/`, `notebook/`): **GPL-3.0** ([LICENSE](LICENSE)).
- `freeradius/*.patch` and the `rlm_eap_edhoc` module as part of FreeRADIUS:
  GPL-2.0 (FreeRADIUS server license).
- `ueransim/*.patch`: GPL-3.0 (UERANSIM license).
- `open5gs/*.patch`: AGPL-3.0 (Open5GS license).
- `third_party/PQClean`: public domain / CC0 (see the files there).
- Results and figures (`results/`, `figures/`): CC BY 4.0.

Third-party libraries used (not redistributed except PQClean): libsodium
1.0.18, mbedTLS 2.28.8, PQClean (commit 0586a82), OpenSSL 3.0.13 and 3.2.6,
liboqs (commit 14b9e6a), oqs-provider (commit 7e70df2), FreeRADIUS 3.2.6,
UERANSIM 3.2.7, Open5GS 2.7.2 (commit 70310979c).
