# homouniversalis-verification-cores

**Pure-Python Standard-Library Cryptographic (`NIST FIPS 204 ML-DSA-44`, `NIST FIPS 205 SLH-DSA-SHAKE-128f`, `ES256`, `Ed25519`), MCP Supply-Chain (`MTL/1`), Exact-Rational Escrow & Delegated-Authority Verification Modules (`Apache-2.0`)**

- **External PyPI Dependencies:** `0` (`100%` Python 3.10+ standard library)
- **IEEE-754 Floating-Point Arithmetic in Signed/Accounting Paths:** `0` (`fractions.Fraction` & exact integers)
- **Byte-for-Byte OpenSSL 3.5+ / 3.6 Interoperability:**
  - **Post-Quantum Lattice (`NIST FIPS 204 ML-DSA-44`):** Exact Table 1 parameter set (`k=4, l=4, eta=2, d=13, omega=80`, `1,312`-byte raw public key, `2,420`-byte raw signature — cross-verified in both directions against OpenSSL `MLDSA44`).
  - **Post-Quantum Stateless Hash (`NIST FIPS 205 SLH-DSA-SHAKE-128f`):** Exact Table 2 parameter set (`n=16, h=66, d=22, h'=3, a=6, k=33, w=16, len=35`, $2^{66}$-leaf stateless hypertree, `32`-byte raw public key, `17,088`-byte raw signature — cross-verified in both directions against OpenSSL 3.6 `id-slh-dsa-shake-128f`).
  - **Classical JWS & Curves (`IETF RFC 7515 ES256`, `RFC 8037 EdDSA`, `RFC 8032 Ed25519`, `RFC 6979 P-256`):** Includes both drop-in unprefixed Compact JWS (`sign_jws_compact_pure` / `verify_jws_compact_pure`) and domain-separated hybrid-envelope transcript signers.
- **Repository Separation:** This repository isolates **exclusively** formal software verification, cryptographic, MCP supply-chain, and regulatory engineering modules (*Division A* of `homouniversalis.ai`), containing **zero** astronomical (`pyswisseph`), tarot, or cultural humanities files (*Division B*, hosted in [`David-Porto-Baraldes/Viveka_Web`](https://github.com/David-Porto-Baraldes/Viveka_Web)).

---

## 1-Command Offline Reproduction (`14 / 14` Official IETF & NIST Module KATs + `32 / 32` Mutations Caught in `< 5s`)

No `pip install`, API keys, or network access required:

```bash
git clone https://github.com/Cheliot/homouniversalis-verification-cores.git
cd homouniversalis-verification-cores
python3 -I -B run_all_verifications.py
shasum -a 256 -c SHA256SUMS
```

---

## Provenance Lineage, Pinned Commits & Byte-Exact `SHA-256` Manifest

Every core module in `SHA256SUMS` maps transparently to its public upstream history:

| File in This Repository | Active v2.0 `SHA-256` Digest | Upstream Lineage & Historical Audit Provenance |
| :--- | :--- | :--- |
| `logic/crypto/pqc_primitives.py` | `b3b69b501925089c651e6cee70332ecb8c4bf216c2dd444727e1a8fa338d9e5b` | **v2.0 OpenSSL-Interoperable Upgrade (`2026-12-23`):** Upgraded from v1.0 reduced demo parameters (`k=l=2` / `512`-leaf tree at `Viveka_Web` commit [`7794e95e`](https://github.com/David-Porto-Baraldes/Viveka_Web/commit/7794e95e2bf7eae11d3e29ee336f66bb92e15e9e), `SHA-256: 62464b27...`) to exact **NIST FIPS 204 `ML-DSA-44`** (`1,312 B` PK / `2,420 B` Sig) and exact **NIST FIPS 205 `SLH-DSA-SHAKE-128f`** ($2^{66}$-leaf hypertree / `17,088 B` Sig), verified byte-for-byte against OpenSSL 3.6. |
| `logic/crypto/universal_pqc_armor_core.py` | `208b1a5c11bad857913f6be45d855e7ea8423112387d374625887ac7241f3834` | **v2.0 Envelope Core (`2026-12-23`):** Adapts `8/8` mutation checks to exact `2,420 B` `ML-DSA-44` & `17,088 B` `SLH-DSA-SHAKE-128f` wire signatures. *(Historical v1.0 snapshot inspected by Holistis on `2026-12-22`: `Viveka_Web` commit [`7794e95e2bf7eae11d3e29ee336f66bb92e15e9e`](https://github.com/David-Porto-Baraldes/Viveka_Web/commit/7794e95e2bf7eae11d3e29ee336f66bb92e15e9e), `SHA-256: 1ed6a0451f831fc23713112cd7fff579e25401a75119b577d60a1d00487265b6`, preserved in git commit `8fd8300` of this repo; note that Holistis's [raw report](https://raw.githubusercontent.com/holistis/verified-by/main/reports/homouniversalis-pqc-armor-core.md) does not itself embed a commit hash and does not cover v2.0 parameter upgrades).* |
| `logic/crypto/pqc_classical_curves.py` | `c886096201ae956a1657f25183995069d308c6888a74e49a16872058f6d944fa` | **v2.0 Classical & Drop-In JWS Core (`2026-12-23`):** Adds unprefixed `RFC 7515` (`ES256`) & `RFC 8037` (`EdDSA`) Compact JWS sign/verify alongside domain-prefixed hybrid transcript helpers (v1.0 snapshot at `7794e95e`: `31a44cc7...`). |
| `logic/crypto/pqc_mtc_jws.py` | `dd914abe519b77e74263a95cda0fb6f30391ae387e5e144239fc7ca34e5d13cf` | **Sub-400-Byte Merkle Tree Certificate (`mtc1.`) Proof Packer & Verifier** (`283 B` for `N=16`, `8/8` mutants killed). |
| `logic/crypto/official_standard_kats.py` | `8b9f48bc60275aa5c316661fae1c93af68f1a76baf9be005023c1f2bd1d3a25b` | **14 / 14 Direct Module-Execution KATs (`v2.0`):** Every KAT directly executes project cryptographic functions (`RFC 8785`, `RFC 8032`, `RFC 8037`, `FIPS 186-4`, `RFC 6979`, `RFC 7515`, `RFC 6962 + MTC`, `FIPS 204 ML-DSA-44`, `FIPS 205 SLH-DSA-SHAKE-128f`). |
| `logic/crypto/aegis_mcp_supply_chain_sentinel_core.py` | `a547c75ad55b9ef5ebc2c55e52e53cfb19187c2caa27d4dd9ae32d02ad9dd053` | **`Viveka_Web` `PR #23`** (`2026-12-22`) — submitted & reproduced (`3/3` §4.2 fixtures) on [OpenSSF `ossf/ai-ml-security` Issue `#64`](https://github.com/ossf/ai-ml-security/issues/64). |
| `logic/crypto/crystal_pact_escrow_notary_core.py` | `6a09be6e949859df1d82128ba23b3e9b3c5a81ca64fbfb3e136a9ef545a8f42b` | **`Viveka_Web` `PR #23`** (`2026-12-22`) — exact rational `50% / 25% / 25%` escrow kernel. |

---

## Included Verification Modules & External Cross-Checks

| Module | Engineering Function | Standards & Exact Scope of External Verification |
| :--- | :--- | :--- |
| `logic/crypto/official_standard_kats.py` | **14 / 14 Direct Module-Execution Known-Answer Tests (`v2.0`)** exercising project code directly against published IETF & NIST standards and OpenSSL 3.6 vectors (zero `hashlib`-only or tautological checks). | **IETF RFC 8785 §3.2.2–§3.2.3**, **RFC 8032 §7.1 Ed25519 (Tests 1–3)**, **RFC 8037 Appendix A.4/A.5 EdDSA JWS**, **FIPS 186-4 P-256**, **RFC 6979 §A.2.5 ECDSA P-256 (`'sample'` & `'test'`)**, **RFC 7515 Appendix A.3.1 ES256 JWS**, **RFC 6962 §2.1.1 + MTC**, **NIST FIPS 204 `ML-DSA-44` (`1,312B` PK / `2,420B` Sig)**, & **NIST FIPS 205 `SLH-DSA-SHAKE-128f` ($2^{66}$ leaves / `17,088B` Sig)**. Live endpoint: `https://homouniversalis.ai/api/sfumato/kat-benchmarks`. |
| `logic/crypto/jcs.py` | Strict **IETF RFC 8785 JSON Canonicalization Scheme (JCS)** (`UTF-16` code-unit sorting, lone-surrogate & duplicate-key rejection, `assert_signable` zero-float guard). | RFC 8785 §3.2.2–§3.2.3 test vectors (`KAT-01` & `KAT-02`). |
| `logic/crypto/aegis_mcp_supply_chain_sentinel_core.py` | **MCP Tool-Set Merkle Pinning (`MTL/1`) & Same-Version Rug-Pull Gate** (`SHA-384` JCS digests + bidirectional Unicode Trojan scanner; `8/8` author-suite mutants killed). | Submitted & reproduced (`3/3` §4.2 fixtures) on **OpenSSF `ossf/ai-ml-security` Issue `#64`**: https://github.com/ossf/ai-ml-security/issues/64 *(working-group discussion contribution, not an institutional endorsement)*. |
| `logic/crypto/universal_pqc_armor_core.py` (`+ pqc_primitives.py`, `pqc_classical_curves.py`, `pqc_mtc_jws.py`) | **Three-Wing Hybrid Post-Quantum Reference Verifier (`v2.0`)** (`NIST P-256 ES256 / Ed25519` + exact **`FIPS 204 ML-DSA-44`** + exact **`FIPS 205 SLH-DSA-SHAKE-128f`** + `RFC 6962 SHA-384` + `< 400 B` `mtc1.` batch proofs; `8/8` author-suite mutants killed). | Cross-verified byte-for-byte in both directions against **OpenSSL 3.6** (`MLDSA44` & `SLH-DSA-SHAKE-128f`). *(Earlier v1.0 snapshot reviewed by independent third party Holistis on `2026-12-22`, verdict `verified-with-caveats`: https://raw.githubusercontent.com/holistis/verified-by/main/reports/homouniversalis-pqc-armor-core.md — single-module v1.0 scope only, does not cover v2.0 parameter upgrades or constitute an AAIF endorsement).* |
| `logic/crypto/crystal_pact_escrow_notary_core.py` | **Exact-Rational Verified-Outcome Escrow Settlement Kernel** (`50% / 25% / 25%` double-entry conservation in `fractions.Fraction` + `RFC 6962` audit tree; `8/8` author-suite mutants killed). | Live specification at `https://homouniversalis.ai/api/sfumato/diamond-pact`. |
| `logic/human_delegation_passport/mid_execution_revocation_and_ordering_hold_vector.py` | **Mid-Execution Delegated-Authority Revocation & Causal Ordering Hold Verifier** (separates gate decision, scoped receiver readback, authority assessment, and organizational disposition; `8/8` author-suite mutants killed). | Referenced in **AAIF `wg-identity-and-trust` Issue `#22`** (`Row 3b` & `Case 2`): https://github.com/aaif/wg-identity-and-trust/issues/22 *(working-group contribution, not an institutional endorsement)*. |

---

## Claims vs. Evidence Matrix & Security Considerations

| Technical Claim | Evidence Class & Verification Method | Explicit Non-Claims / Boundaries |
| :--- | :--- | :--- |
| **`0` External PyPI Dependencies** | Reproducible offline execution (`python3 -I -B run_all_verifications.py`) + GitHub Actions CI (`.github/workflows/verify.yml`). | Relies on host OS and CPython 3.10+ runtime integrity. |
| **`0` IEEE-754 Floats in Signed/Accounting Paths** | Verifiable AST & runtime property (`fractions.Fraction`, exact integers, `jcs.assert_signable`). | Eliminates binary floating-point rounding drift; **not** mechanized theorem-proving (`Lean`/`Coq`) of global protocol security. |
| **Exact `FIPS 204 ML-DSA-44` & `FIPS 205 SLH-DSA-SHAKE-128f` Wire Interoperability** | Differential cross-verification against OpenSSL 3.6 (`1,312 B` PK / `2,420 B` `ML-DSA-44` Sig; `32 B` PK / `17,088 B` `SLH-DSA-SHAKE-128f` Sig over full $2^{66}$-leaf hypertree). | Variable-time Python `int` reference code for transparent auditability & offline verification; **not** constant-time HSM/C/Rust secret-key hardening and **not** `NIST CAVP` / `FIPS 140-3` certified. |
| **`32 / 32` Planted Mutations Caught** | Author-designed deterministic mutation-adequacy test suite (`8` targeted faults × `4` cores). | Measures test sensitivity against `32` modeled fault classes; **not** a guarantee against arbitrary unmodeled attacks. |
| **Holistis `verified-with-caveats` (`2026-12-22`)** | Unaffiliated third-party code reading & live endpoint check of v1.0 `universal_pqc_armor_core.py`. | Single-module v1.0 scope only; report text does not embed a commit hash; **does not** cover v2.0 parameter upgrades or constitute an AAIF endorsement. |
| **OpenSSF Best Practices Gold (`#16118`)** | Voluntary self-certification questionnaire on upstream `David-Porto-Baraldes/Viveka_Web`. | Governance & hygiene self-assessment (co-maintainers are brothers without a shared corporate employer); **not** an external pentest. |

### Security Considerations & Threat Model
1. **Side-Channel & Hardware Boundary:** Pure-Python stdlib implementations of `P-256`, `Ed25519`, `ML-DSA-44` (`FIPS 204`), and `SLH-DSA-SHAKE-128f` (`FIPS 205`) execute in variable-time Python `int` arithmetic for transparent offline auditability and differential OpenSSL cross-checking. Production secret-key signing against local timing/power adversaries must use constant-time native libraries (such as OpenSSL 3.5+ / `cryptography`) or hardware-isolated `FIPS 140-3` HSM / KMS modules; these Python modules are **not** `NIST CAVP`-certified.
2. **EU Cyber Resilience Act (Regulation (EU) 2024/2847) Exact Article 14 Timelines:** Under **Article 14** & **Article 71(2)** (in force since **11 September 2026**), mandatory reporting distinguishes `<= 24h` early warning, `<= 72h` notification, **`<= 14 calendar days` after a corrective measure is available for actively exploited vulnerabilities (`Art. 14(2)(c)`)**, and **`within 1 month` after the 72h notification for severe incidents (`Art. 14(4)(c)`)**. Full conformity obligations apply from **11 December 2027**. Companion tooling at `https://homouniversalis.ai/bazaar` (operated by European individual sole proprietor `David Porto Baraldés`, NIF disclosed at `/legal`, backed by an unconditional 14-day EU consumer right of withdrawal & 14-day no-questions-asked B2B refund guarantee at `https://homouniversalis.ai/legal#devoluciones`, with automatic Stripe B2B Tax ID / EU VAT & PDF invoice issuance) provides technical readiness templates, **not** legal counsel or statutory Notified Body `CE` certification.
3. **Governance & Archival Disclosures:**
   - **OpenSSF Best Practices Gold (`#16118`):** Voluntary self-certification (`2026-11-01`) registered for [`David-Porto-Baraldes/Viveka_Web`](https://www.bestpractices.dev/projects/16118.json). Co-maintainers `David Porto Baraldés` and `Moisès Porto Baraldés` are brothers with separate non-shared employment (unincorporated independent open-source project); reviewers requiring arms-length corporate independence should note their family co-maintainer relationship.
   - **UN Digital Public Goods Alliance (`GID0094926`):** https://app.digitalpublicgoods.net/a/11919 *(DPG Standard registry record, not a cryptographic code audit)*.
   - **CERN / Zenodo Permanent Archival Deposit (`DOI: 10.5281/zenodo.23973687`):** Permanent archival snapshot of source releases *(archival deposit, not peer-reviewed certification)*.
