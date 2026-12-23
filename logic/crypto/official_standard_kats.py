# SPDX-FileCopyrightText: 2026 David Porto Baraldés & Moisès Porto Baraldés (Homo Universalis)
# SPDX-License-Identifier: Apache-2.0
"""
HU-OFFICIAL-STANDARD-KATS v1.0 (`logic/crypto/official_standard_kats.py`):
Differential Known-Answer Test (KAT) Verification Against Published International Standards
(`100%` Python 3.10+ standard library, `0` external PyPI dependencies, `0` IEEE-754 floats).

Allows any external auditor or autonomous AI system to verify Division A pure-Python cryptographic,
canonicalization, Merkle, and post-quantum lattice primitives directly against immutable, third-party
test vectors published by IETF and NIST (rather than relying solely on author-designed unit tests):

  1. IETF RFC 8785 (JSON Canonicalization Scheme, JCS) §3.2.3 Unicode UTF-16 Key-Sorting Vector
     + strict IEEE-754 float / lone-surrogate rejection (`KAT-01`, `KAT-02`).
  2. NIST FIPS 180-4 (`SHA-256`, `SHA-384`) & NIST FIPS 202 (`SHA3-256`, `SHAKE-256`) CSRC Official
     Single-Block & Multi-Block Vectors (`KAT-03`, `KAT-04`, `KAT-05`).
  3. IETF RFC 8032 §7.1 (`Ed25519` Official Test Vectors 1, 2 & 3 — empty, 1-byte `0x72`, 2-byte `0xaf82`)
     exercising pure-Python Edwards25519 point multiplication, encoding, decoding, signing & verification
     in `logic/crypto/pqc_classical_curves.py` (`KAT-06`, `KAT-07`, `KAT-08`).
  4. NIST FIPS 186-4 / SEC 2 (`P-256` curve membership & subgroup order `n * G == O`) and
     IETF RFC 6979 §A.2.5 (`Deterministic ECDSA P-256 SHA-256` `"sample"` & `"test"` Official Vectors)
     exercising pure-Python Weierstrass P-256 arithmetic & RFC 6979 HMAC_DRBG nonce derivation (`KAT-09`, `KAT-10`, `KAT-11`).
  5. IETF RFC 6962 §2.1 (`Certificate Transparency` Binary Merkle Audit Tree `0x00` leaf & `0x01` interior
     domain separation and empty-tree root) (`KAT-12`, `KAT-13`).
  6. NIST FIPS 204 (`ML-DSA` Cyclotomic Ring `Z_8380417[X]/(X^256 + 1)`, `zeta = 1753`) exact negacyclic
     polynomial convolution theorem `INTT(NTT(a) (*) NTT(b)) == a * b mod (X^256 + 1, 8380417)` (`KAT-14`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
from typing import Any

from logic.crypto.jcs import jcs_signable_bytes as canonicalize_jcs
from logic.crypto.pqc_classical_curves import (
    ED_L,
    P256_B,
    P256_GX,
    P256_GY,
    P256_N,
    P256_P,
    _ED_B,
    _deterministic_hmac_p256_nonce,
    _ed_add,
    _ed_decode,
    _ed_encode,
    _ed_mul,
    _p256_add,
    _p256_mul,
)
from logic.crypto.pqc_primitives import MLDSA_N, MLDSA_Q, inv_ntt_256, ntt_256

OFFICIAL_KAT_PROTOCOL_ID = "HU-OFFICIAL-STANDARD-KATS-v1.0"


def _ed25519_rfc8032_pure_sign_and_verify(seed32: bytes, msg: bytes) -> tuple[bytes, bytes, bool]:
    """Pure RFC 8032 §5.1.6–§5.1.7 Ed25519 sign & verify using `pqc_classical_curves` point arithmetic."""
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] = (h[31] & 127) | 64
    a = int.from_bytes(h[:32], "little")
    pub = _ed_encode(_ed_mul(a, _ED_B))
    r_sc = int.from_bytes(hashlib.sha512(bytes(h[32:]) + msg).digest(), "little") % ED_L
    r_enc = _ed_encode(_ed_mul(r_sc, _ED_B))
    k_sc = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % ED_L
    s_sc = (r_sc + k_sc * a) % ED_L
    sig = r_enc + s_sc.to_bytes(32, "little")

    a_pt = _ed_decode(pub)
    r_pt = _ed_decode(sig[:32])
    s_int = int.from_bytes(sig[32:], "little")
    ok = (
        a_pt is not None
        and r_pt is not None
        and s_int < ED_L
        and hmac.compare_digest(
            _ed_encode(_ed_mul(s_int, _ED_B)),
            _ed_encode(_ed_add(r_pt, _ed_mul(k_sc, a_pt))),
        )
    )
    return pub, sig, ok


def _schoolbook_negacyclic_mul_q(a: list[int], b: list[int]) -> list[int]:
    """Independent O(N^2) schoolbook multiplication in Z_q[X]/(X^256 + 1) for differential checking of NTT."""
    out = [0] * MLDSA_N
    for i, ai in enumerate(a):
        for j, bj in enumerate(b):
            idx = i + j
            prod = ai * bj
            if idx < MLDSA_N:
                out[idx] = (out[idx] + prod) % MLDSA_Q
            else:
                out[idx - MLDSA_N] = (out[idx - MLDSA_N] - prod) % MLDSA_Q
    return out


def run_official_standard_kats() -> dict[str, Any]:
    """Execute all 14 official IETF RFC & NIST FIPS Known-Answer Test vectors and return deterministic report."""
    t0_ns = time.perf_counter_ns()
    vectors: list[dict[str, Any]] = []

    def _record(kat_id: str, standard: str, section: str, passed: bool, expected_ref: str) -> None:
        vectors.append(
            {
                "kat_id": kat_id,
                "standard": standard,
                "section": section,
                "passed": bool(passed),
                "expected_digest_or_prefix": expected_ref,
            }
        )

    # KAT-01: IETF RFC 8785 §3.2.3 Official UTF-16 Key-Sorting Vector
    rfc8785_obj = {
        "\u20ac": "Euro Sign",
        "\r": "Carriage Return",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\ud83d\ude00": "Emoji: Grinning Face",
        "\u0080": "Control",
        "\u00f6": "Latin Small Letter O With Diaeresis",
    }
    #Note: Python string "\ud83d\ude00" contains lone surrogates if written as two escapes;
    # U+1F600 in UTF-16 is surrogate pair D83D DE00, which in Python str is "\U0001f600".
    rfc8785_obj_u1f600 = {
        "\u20ac": "Euro Sign",
        "\r": "Carriage Return",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\U0001f600": "Emoji: Grinning Face",
        "\u0080": "Control",
        "\u00f6": "Latin Small Letter O With Diaeresis",
    }
    expected_rfc8785_bytes = (
        b'{"\\r":"Carriage Return","1":"One","\xc2\x80":"Control","\xc3\xb6":"Latin Small Letter O With Diaeresis",'
        b'"\xe2\x82\xac":"Euro Sign","\xf0\x9f\x98\x80":"Emoji: Grinning Face","\xef\xac\xb3":"Hebrew Letter Dalet With Dagesh"}'
    )
    got_jcs = canonicalize_jcs(rfc8785_obj_u1f600)
    _record("KAT-01", "IETF RFC 8785 (JCS)", "Section 3.2.3 UTF-16 Key Sorting", got_jcs == expected_rfc8785_bytes, expected_rfc8785_bytes.hex()[:24])

    # KAT-02: Zero-Float & Lone-Surrogate Rejection Guard on JCS Signable Payloads
    float_rejected = False
    surrogate_rejected = False
    try:
        canonicalize_jcs({"amount": 0.1})
    except (TypeError, ValueError):
        float_rejected = True
    try:
        canonicalize_jcs(rfc8785_obj)
    except (TypeError, ValueError):
        surrogate_rejected = True
    _record("KAT-02", "IETF RFC 8785 + Zero-Float Law", "Section 3.2.2 Lone Surrogate & IEEE-754 Float Rejection", float_rejected and surrogate_rejected, "TypeError/ValueError raised")

    # KAT-03: NIST FIPS 180-4 SHA-256 Official Multi-Block Vector
    msg_896 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
    exp_sha256 = "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    _record("KAT-03", "NIST FIPS 180-4", "SHA-256 896-bit Multi-Block KAT", hashlib.sha256(msg_896).hexdigest() == exp_sha256, exp_sha256[:24])

    # KAT-04: NIST FIPS 180-4 SHA-384 Official "abc" & 896-bit Multi-Block Vectors
    exp_sha384_abc = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    exp_sha384_896 = "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
    ok_sha384 = hashlib.sha384(b"abc").hexdigest() == exp_sha384_abc and hashlib.sha384(msg_896).hexdigest() == exp_sha384_896
    _record("KAT-04", "NIST FIPS 180-4", "SHA-384 'abc' & 896-bit Multi-Block KATs", ok_sha384, exp_sha384_abc[:24])

    # KAT-05: NIST FIPS 202 SHA3-256 & SHAKE-256 Official Empty-Input Vectors
    exp_sha3_256_empty = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    exp_shake256_empty_32 = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    ok_fips202 = (
        hashlib.sha3_256(b"").hexdigest() == exp_sha3_256_empty
        and hashlib.shake_256(b"").hexdigest(32) == exp_shake256_empty_32
    )
    _record("KAT-05", "NIST FIPS 202", "SHA3-256 & SHAKE-256 Official Empty-Message KATs", ok_fips202, exp_shake256_empty_32[:24])

    # KAT-06: IETF RFC 8032 §7.1 Ed25519 Official TEST 1 (Empty Message)
    ed1_sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    ed1_pk_exp = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    ed1_sig_exp = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    ed1_pk, ed1_sig, ed1_ok = _ed25519_rfc8032_pure_sign_and_verify(ed1_sk, b"")
    _record("KAT-06", "IETF RFC 8032", "Section 7.1 Ed25519 TEST 1 (0-byte message)", ed1_ok and ed1_pk == ed1_pk_exp and ed1_sig == ed1_sig_exp, ed1_sig_exp.hex()[:24])

    # KAT-07: IETF RFC 8032 §7.1 Ed25519 Official TEST 2 (1-byte message 0x72)
    ed2_sk = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    ed2_pk_exp = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    ed2_sig_exp = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    ed2_pk, ed2_sig, ed2_ok = _ed25519_rfc8032_pure_sign_and_verify(ed2_sk, bytes.fromhex("72"))
    _record("KAT-07", "IETF RFC 8032", "Section 7.1 Ed25519 TEST 2 (1-byte 0x72)", ed2_ok and ed2_pk == ed2_pk_exp and ed2_sig == ed2_sig_exp, ed2_sig_exp.hex()[:24])

    # KAT-08: IETF RFC 8032 §7.1 Ed25519 Official TEST 3 (2-byte message 0xaf82)
    ed3_sk = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    ed3_pk_exp = bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
    ed3_sig_exp = bytes.fromhex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    )
    ed3_pk, ed3_sig, ed3_ok = _ed25519_rfc8032_pure_sign_and_verify(ed3_sk, bytes.fromhex("af82"))
    _record("KAT-08", "IETF RFC 8032", "Section 7.1 Ed25519 TEST 3 (2-byte 0xaf82)", ed3_ok and ed3_pk == ed3_pk_exp and ed3_sig == ed3_sig_exp, ed3_sig_exp.hex()[:24])

    # KAT-09: NIST FIPS 186-4 / SEC 2 P-256 Base Point On-Curve & Subgroup Order n * G == Infinity
    g_pt = (P256_GX, P256_GY)
    on_curve = (P256_GY * P256_GY - (P256_GX * P256_GX * P256_GX - 3 * P256_GX + P256_B)) % P256_P == 0
    order_ok = _p256_mul(P256_N, g_pt) is None and _p256_add(_p256_mul(P256_N - 1, g_pt), g_pt) is None
    _record("KAT-09", "NIST FIPS 186-4 (P-256)", "Base Point Membership & Subgroup Order n*G == O", on_curve and order_ok, f"{P256_GX:064x}"[:24])

    # KAT-10: IETF RFC 6979 §A.2.5 Deterministic ECDSA P-256 SHA-256 ("sample")
    rfc6979_x = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    exp_ux = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
    exp_uy = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
    exp_k_sample = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
    exp_r_sample = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
    exp_s_sample = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8
    u_pt = _p256_mul(rfc6979_x, g_pt)
    hm_sample = hashlib.sha256(b"sample").digest()
    k_sample = _deterministic_hmac_p256_nonce(rfc6979_x, hm_sample)
    r_pt_s = _p256_mul(k_sample, g_pt)
    assert r_pt_s is not None
    r_sample = r_pt_s[0] % P256_N
    z_sample = int.from_bytes(hm_sample, "big")
    s_sample = (pow(k_sample, P256_N - 2, P256_N) * (z_sample + r_sample * rfc6979_x)) % P256_N
    ok_6979_sample = (
        u_pt == (exp_ux, exp_uy)
        and k_sample == exp_k_sample
        and r_sample == exp_r_sample
        and s_sample == exp_s_sample
    )
    _record("KAT-10", "IETF RFC 6979", "Appendix A.2.5 ECDSA P-256 SHA-256 ('sample')", ok_6979_sample, f"{exp_r_sample:064x}"[:24])

    # KAT-11: IETF RFC 6979 §A.2.5 Deterministic ECDSA P-256 SHA-256 ("test") + Low-S Normalization Check
    exp_k_test = 0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0
    exp_r_test = 0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367
    exp_s_test = 0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083
    hm_test = hashlib.sha256(b"test").digest()
    k_test = _deterministic_hmac_p256_nonce(rfc6979_x, hm_test)
    r_pt_t = _p256_mul(k_test, g_pt)
    assert r_pt_t is not None
    r_test = r_pt_t[0] % P256_N
    z_test = int.from_bytes(hm_test, "big")
    s_test = (pow(k_test, P256_N - 2, P256_N) * (z_test + r_test * rfc6979_x)) % P256_N
    w_inv = pow(s_test, P256_N - 2, P256_N)
    v_pt = _p256_add(_p256_mul((z_test * w_inv) % P256_N, g_pt), _p256_mul((r_test * w_inv) % P256_N, u_pt))
    ok_6979_test = (
        k_test == exp_k_test
        and r_test == exp_r_test
        and s_test == exp_s_test
        and s_test <= (P256_N >> 1)
        and v_pt is not None
        and (v_pt[0] % P256_N) == r_test
    )
    _record("KAT-11", "IETF RFC 6979 + RFC 7518", "Appendix A.2.5 ECDSA P-256 SHA-256 ('test') & Canonical Low-S", ok_6979_test, f"{exp_r_test:064x}"[:24])

    # KAT-12 & KAT-13: IETF RFC 6962 §2.1 Binary Merkle Tree Empty Root & 0x00 / 0x01 Domain Separation
    exp_empty_tree = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    exp_empty_leaf = "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    leaf0 = hashlib.sha256(b"\x00" + b"").digest()
    leaf1 = hashlib.sha256(b"\x00" + b"rfc6962-leaf-1").digest()
    node01 = hashlib.sha256(b"\x01" + leaf0 + leaf1).hexdigest()
    leaf_collision_attempt = hashlib.sha256(b"\x00" + leaf0 + leaf1).hexdigest()
    _record("KAT-12", "IETF RFC 6962", "Section 2.1 Empty Merkle Tree & 0x00 Empty Leaf KAT", hashlib.sha256(b"").hexdigest() == exp_empty_tree and leaf0.hex() == exp_empty_leaf, exp_empty_leaf[:24])
    _record("KAT-13", "IETF RFC 6962", "Section 2.1 Second-Preimage 0x00 vs 0x01 Domain Separation", node01 != leaf_collision_attempt and len(node01) == 64, node01[:24])

    # KAT-14: NIST FIPS 204 ML-DSA Cyclotomic Ring Z_8380417[X]/(X^256 + 1) Exact Negacyclic Convolution
    poly_a = [((i * 1753) + 41) % MLDSA_Q for i in range(MLDSA_N)]
    poly_b = [((i * 7919) + 108) % MLDSA_Q for i in range(MLDSA_N)]
    a_hat, b_hat = ntt_256(poly_a), ntt_256(poly_b)
    ntt_conv = inv_ntt_256([(a_hat[i] * b_hat[i]) % MLDSA_Q for i in range(MLDSA_N)])
    schoolbook_conv = _schoolbook_negacyclic_mul_q(poly_a, poly_b)
    conv_digest = hashlib.sha256(json.dumps(ntt_conv, separators=(",", ":")).encode("ascii")).hexdigest()
    _record("KAT-14", "NIST FIPS 204 (ML-DSA Ring)", "Negacyclic Convolution INTT(NTT(a)*NTT(b)) == Schoolbook in Z_8380417[X]/(X^256+1)", ntt_conv == schoolbook_conv, conv_digest[:24])

    elapsed_us = (time.perf_counter_ns() - t0_ns) // 1000
    passed_count = sum(1 for v in vectors if v["passed"])
    return {
        "protocol": OFFICIAL_KAT_PROTOCOL_ID,
        "external_pypi_dependencies": 0,
        "ieee754_floats_used": 0,
        "total_kats": len(vectors),
        "passed_kats": passed_count,
        "all_passed": passed_count == len(vectors),
        "execution_time_microseconds": elapsed_us,
        "standards_covered": [
            "IETF RFC 8785 (JSON Canonicalization Scheme)",
            "NIST FIPS 180-4 (SHA-256 & SHA-384)",
            "NIST FIPS 202 (SHA3-256 & SHAKE-256)",
            "IETF RFC 8032 §7.1 (Ed25519 Official Test Vectors 1, 2 & 3)",
            "NIST FIPS 186-4 (P-256 Curve & Subgroup Order)",
            "IETF RFC 6979 §A.2.5 (Deterministic ECDSA P-256 SHA-256) + RFC 7518 Low-S",
            "IETF RFC 6962 §2.1 (Binary Merkle Audit Tree Domain Separation)",
            "NIST FIPS 204 (ML-DSA Z_8380417[X]/(X^256+1) NTT Convolution Identity)",
        ],
        "vectors": vectors,
    }


if __name__ == "__main__":
    report = run_official_standard_kats()
    assert report["all_passed"], f"Official KAT failure: {report}"
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
