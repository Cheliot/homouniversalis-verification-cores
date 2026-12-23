# homouniversalis-verification-cores

**Pure-Python Standard-Library Cryptographic, MCP Supply-Chain (`MTL/1`), Exact-Rational Escrow & Delegated-Authority Verification Modules (`Apache-2.0`)**

- **External PyPI Dependencies:** `0` (`100%` Python 3.10+ standard library)
- **IEEE-754 Floating-Point Arithmetic in Signed/Accounting Paths:** `0` (`fractions.Fraction` & exact integers)
- **Repository Separation:** This repository isolates **exclusively** formal software verification, cryptographic, MCP supply-chain, and regulatory engineering modules (*Division A* of `homouniversalis.ai`), containing **zero** astronomical (`pyswisseph`), tarot, or cultural humanities files (*Division B*, hosted in [`David-Porto-Baraldes/Viveka_Web`](https://github.com/David-Porto-Baraldes/Viveka_Web)).

---

## 1-Command Offline Reproduction (`32 / 32` Planted Mutations Caught in `< 3s`)

No `pip install`, API keys, or network access required:

```bash
git clone https://github.com/Cheliot/homouniversalis-verification-cores.git
cd homouniversalis-verification-cores
python3 -B run_all_verifications.py
```

---

## Provenance Lineage, Pinned Commits & Byte-Identical `SHA-256` Manifest

Because this standalone repository was extracted from [`David-Porto-Baraldes/Viveka_Web`](https://github.com/David-Porto-Baraldes/Viveka_Web) on `2026-12-23` so auditors can run and review Division A verification modules without pulling Division B astronomy/humanities files, every core module preserves **exact byte-for-byte `SHA-256` parity** with the upstream `Viveka_Web` commits reviewed publicly on GitHub and Linux Foundation working-group threads:

| File in This Repository | Byte-Exact `SHA-256` Digest | Upstream `Viveka_Web` Provenance Commit & Public Thread |
| :--- | :--- | :--- |
| `logic/crypto/universal_pqc_armor_core.py` | `1ed6a0451f831fc23713112cd7fff579e25401a75119b577d60a1d00487265b6` | **`Viveka_Web` commit [`7794e95e2bf7eae11d3e29ee336f66bb92e15e9e`](https://github.com/David-Porto-Baraldes/Viveka_Web/commit/7794e95e2bf7eae11d3e29ee336f66bb92e15e9e)** (`PR #25`, `2026-12-22`) — **exact file inspected by Holistis** on [AAIF `wg-attestation-and-evidence` `PR #2`](https://github.com/aaif/wg-attestation-and-evidence/pull/2) ([raw report](https://raw.githubusercontent.com/holistis/verified-by/main/reports/homouniversalis-pqc-armor-core.md)). |
| `logic/crypto/pqc_primitives.py` | `62464b27a97e4eaf3aa3f1c8b5b1776786db8b7d8c0aee25971cf49608e91a06` | **`Viveka_Web` commit [`7794e95e`](https://github.com/David-Porto-Baraldes/Viveka_Web/commit/7794e95e2bf7eae11d3e29ee336f66bb92e15e9e)** (`PR #25`, `2026-12-22`). |
| `logic/crypto/pqc_classical_curves.py` | `31a44cc76ac9bdb582665d6d1db6e0a475c744a9a8c3305612612bb4eab23a47` | **`Viveka_Web` commit [`7794e95e`](https://github.com/David-Porto-Baraldes/Viveka_Web/commit/7794e95e2bf7eae11d3e29ee336f66bb92e15e9e)** (`PR #25`, `2026-12-22`). |
| `logic/crypto/aegis_mcp_supply_chain_sentinel_core.py` | `a547c75ad55b9ef5ebc2c55e52e53cfb19187c2caa27d4dd9ae32d02ad9dd053` | **`Viveka_Web` `PR #23`** (`2026-12-22`) — submitted & reproduced (`3/3` §4.2 fixtures) on [OpenSSF `ossf/ai-ml-security` Issue `#64`](https://github.com/ossf/ai-ml-security/issues/64). |
| `logic/crypto/crystal_pact_escrow_notary_core.py` | `6a09be6e949859df1d82128ba23b3e9b3c5a81ca64fbfb3e136a9ef545a8f42b` | **`Viveka_Web` `PR #23`** (`2026-12-22`) — exact rational `50% / 25% / 25%` escrow kernel. |

Verify digests locally in one command:
```bash
shasum -a 256 -c SHA256SUMS
```

---

## Included Verification Modules & External Cross-Checks

| Module | Engineering Function | Standards & Exact Scope of External Verification |
| :--- | :--- | :--- |
| `logic/crypto/jcs.py` | Strict **IETF RFC 8785 JSON Canonicalization Scheme (JCS)** (`UTF-16` code-unit sorting, lone-surrogate & duplicate-key rejection, `assert_signable` zero-float guard). | RFC 8785 §3.2.2–§3.2.3 test vectors. |
| `logic/crypto/aegis_mcp_supply_chain_sentinel_core.py` | **MCP Tool-Set Merkle Pinning (`MTL/1`) & Same-Version Rug-Pull Gate** (`SHA-384` JCS digests + bidirectional Unicode Trojan scanner; `8/8` mutants killed). | Submitted & reproduced (`3/3` §4.2 fixtures) on **OpenSSF `ossf/ai-ml-security` Issue `#64`**: https://github.com/ossf/ai-ml-security/issues/64 *(working-group discussion contribution, not an institutional endorsement)*. |
| `logic/crypto/universal_pqc_armor_core.py` (`+ pqc_primitives.py`, `pqc_classical_curves.py`) | **Three-Wing Hybrid Post-Quantum Reference Verifier** (`NIST P-256 ES256 / Ed25519` + `FIPS 204 ML-DSA Ring-NTT` + `FIPS 205 SLH-DSA FORS/WOTS+` + `RFC 6962 SHA-384`; `8/8` mutants killed). | **Reviewed by independent third party Holistis (`2026-12-22`, verdict: `verified-with-caveats`)**: https://raw.githubusercontent.com/holistis/verified-by/main/reports/homouniversalis-pqc-armor-core.md *(Scope: covers ONLY `universal_pqc_armor_core.py` at `SHA-256: 1ed6a045...` and live `/api/sfumato/pqc-armor`; caveats critique earlier poetic naming; posted on AAIF `PR #2`, not an official AAIF/Linux Foundation endorsement).* |
| `logic/crypto/crystal_pact_escrow_notary_core.py` | **Exact-Rational Verified-Outcome Escrow Settlement Kernel** (`50% / 25% / 25%` double-entry conservation in `fractions.Fraction` + `RFC 6962` audit tree; `8/8` mutants killed). | Live specification at `https://homouniversalis.ai/api/sfumato/diamond-pact`. |
| `logic/human_delegation_passport/mid_execution_revocation_and_ordering_hold_vector.py` | **Mid-Execution Delegated-Authority Revocation & Causal Ordering Hold Verifier** (separates gate decision, scoped receiver readback, authority assessment, and organizational disposition; `8/8` mutants killed). | Referenced in **AAIF `wg-identity-and-trust` Issue `#22`** (`Row 3b` & `Case 2`): https://github.com/aaif/wg-identity-and-trust/issues/22 *(working-group contribution, not an institutional endorsement)*. |

---

## Honest Scope, EU CRA Statutory Dates & Governance Disclosures

1. **Software-Layer Reference & Verification Tooling:** These pure-stdlib Python modules provide deterministic algorithmic, schema, and protocol verification. Pure-Python reference implementations of `P-256`, `Ed25519`, `ML-DSA`, and `SLH-DSA` are designed for transparent offline auditability and deterministic cross-checking—they are **not** constant-time hardware-isolated `FIPS 140-3` HSM modules or `NIST CAVP`-certified cryptographic libraries.
2. **EU Cyber Resilience Act (Regulation (EU) 2024/2847) Statutory Timeline:** Under **Article 14**, mandatory reporting of actively exploited vulnerabilities and severe incidents (`24h` early warning / `72h` notification / `14d` final report) **has been in force since 11 September 2026**; full conformity assessment obligations apply from **11 December 2027**. Companion Web/API tooling at `https://homouniversalis.ai/bazaar` (backed by a 14-day refund policy at `https://homouniversalis.ai/legal#devoluciones`) provides technical readiness templates and checks, **not** legal counsel or statutory Notified Body `CE` certification.
3. **Governance & Badge Scope Disclosures:**
   - **OpenSSF Best Practices Gold (`#16118`):** Voluntary self-certification (achieved `2026-11-01`) registered for [`David-Porto-Baraldes/Viveka_Web`](https://www.bestpractices.dev/projects/16118.json) (not a separate badge on this newly extracted repository, and not a third-party penetration audit). **Transparency on `contributors_unassociated`:** Co-maintainers `David Porto Baraldés` and `Moisès Porto Baraldés` are brothers with separate non-shared employment (unincorporated independent open-source project); reviewers requiring arms-length corporate independence should note their family co-maintainer relationship.
   - **UN Digital Public Goods Alliance (`GID0094926`):** https://app.digitalpublicgoods.net/a/11919
   - **CERN / Zenodo Permanent Archival Deposit (`DOI: 10.5281/zenodo.23973687`):** Permanent archival snapshot of source releases (archival deposit, not peer-reviewed certification).
