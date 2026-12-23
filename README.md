# homouniversalis-verification-cores

**Pure-Python Standard-Library Cryptographic, MCP Supply-Chain (`MTL/1`), Exact-Rational Escrow & Delegated-Authority Verification Modules (`Apache-2.0`)**

- **External PyPI Dependencies:** `0` (`100%` Python 3.10+ standard library)
- **IEEE-754 Floating-Point Arithmetic in Signed/Accounting Paths:** `0` (`fractions.Fraction` & exact integers)
- **Repository Separation:** This repository contains **exclusively** formal software verification, cryptographic, MCP supply-chain, and regulatory engineering modules (*Division A* of `homouniversalis.ai`), cleanly separated from `Viveka_Web`'s astronomical (`pyswisseph`) and cultural humanities code (*Division B*).

---

## 1-Command Offline Reproduction (32 / 32 Planted Mutations Caught in `< 3s`)

No `pip install`, API keys, or network access required:

```bash
git clone https://github.com/Cheliot/homouniversalis-verification-cores.git
cd homouniversalis-verification-cores
python3 -B run_all_verifications.py
```

---

## Included Verification Modules & External Cross-Checks

| Module | Engineering Function | Standards & External Verification |
| :--- | :--- | :--- |
| `logic/crypto/jcs.py` | Strict **IETF RFC 8785 JSON Canonicalization Scheme (JCS)** (`UTF-16` code-unit sorting, lone-surrogate & duplicate-key rejection, `assert_signable` zero-float guard). | RFC 8785 §3.2.2–§3.2.3 vectors. |
| `logic/crypto/aegis_mcp_supply_chain_sentinel_core.py` | **MCP Tool-Set Merkle Pinning (`MTL/1`) & Same-Version Rug-Pull Gate** (`SHA-384` JCS digests + bidirectional Unicode Trojan scanner; `8/8` mutants killed). | Submitted & reproduced (`3/3` §4.2 fixtures) on **Linux Foundation / OpenSSF `ossf/ai-ml-security` Issue `#64`**: https://github.com/ossf/ai-ml-security/issues/64 |
| `logic/crypto/universal_pqc_armor_core.py` (`+ pqc_primitives.py`, `pqc_classical_curves.py`) | **Three-Wing Hybrid Post-Quantum Reference Verifier** (`NIST P-256 ES256 / Ed25519` + `FIPS 204 ML-DSA Ring-NTT` + `FIPS 205 SLH-DSA FORS/WOTS+` + `RFC 6962 SHA-384`; `8/8` mutants killed). | **Independently verified by Holistis** on **Linux Foundation AAIF `wg-attestation-and-evidence` `PR #2`**: https://raw.githubusercontent.com/holistis/verified-by/main/reports/homouniversalis-pqc-armor-core.md |
| `logic/crypto/crystal_pact_escrow_notary_core.py` | **Exact-Rational Verified-Outcome Escrow Settlement Kernel** (`50% / 25% / 25%` double-entry conservation in `fractions.Fraction` + `RFC 6962` audit tree; `8/8` mutants killed). | Live specification at `https://homouniversalis.ai/api/sfumato/diamond-pact`. |
| `logic/human_delegation_passport/mid_execution_revocation_and_ordering_hold_vector.py` | **Mid-Execution Delegated-Authority Revocation & Causal Ordering Hold Verifier** (separates gate decision, scoped receiver readback, authority assessment, and organizational disposition; `8/8` mutants killed). | Referenced in **Linux Foundation AAIF `wg-identity-and-trust` Issue `#22`** (`Row 3b` & `Case 2`): https://github.com/aaif/wg-identity-and-trust/issues/22 |

---

## Scope & Limitations Notice

1. **Software-Layer Reference & Verification Tooling:** These pure-stdlib Python modules provide deterministic algorithmic, schema, and protocol verification. Pure-Python reference implementations of `P-256`, `Ed25519`, `ML-DSA`, and `SLH-DSA` are designed for transparent offline auditability and deterministic cross-checking—they are **not** constant-time hardware-isolated `FIPS 140-3` HSM modules or `NIST CAVP`-certified cryptographic libraries.
2. **EU Cyber Resilience Act (Regulation (EU) 2024/2847) Readiness:** Companion Web/API tooling at `https://homouniversalis.ai/bazaar` automates passive `IETF RFC 9116` (`/.well-known/security.txt`), `OASIS CSAF 2.0`, `CycloneDX 1.6`, and signed `A2A v1.0` technical checks and templates. Technical readiness packages do **not** constitute legal advice or a statutory Notified Body `CE` conformity assessment.
3. **Governance Disclosures:**
   - **OpenSSF Best Practices Gold (`#16118`):** Voluntary Linux Foundation OpenSSF Gold self-certification with two-person review (`David Porto Baraldés` & `Moisès Porto Baraldés`). Machine-readable record (`"badge_level": "gold"`, `"tiered_percentage": 300`): https://www.bestpractices.dev/projects/16118.json (Gold criteria view: https://www.bestpractices.dev/en/projects/16118/gold).
   - **UN Digital Public Goods Alliance (`GID0094926`):** https://app.digitalpublicgoods.net/a/11919
   - **CERN / Zenodo Permanent Archival Deposit (`DOI: 10.5281/zenodo.23973687`):** Permanent archival snapshot of source releases (archival deposit, not peer-reviewed certification).
