# PQClean (subset)

Unmodified copy of the directories of [PQClean](https://github.com/PQClean/PQClean)
that the EAP-EDHOC core links:

- `crypto_kem/ml-kem-768/clean` (ML-KEM-768, FIPS 203)
- `crypto_sign/ml-dsa-44/clean` (ML-DSA-44, FIPS 204)
- `crypto_kem/ml-kem-512/clean`, `crypto_sign/ml-dsa-65/clean`: only for the
  primitive timings of the alternative parameter sets (`bench/params_bench`)
- `common/` (`fips202`, `randombytes` and their headers)

Source: PQClean commit `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`. The files are byte-identical to that commit.
License: see `LICENSE` in each scheme directory (public domain / CC0).
