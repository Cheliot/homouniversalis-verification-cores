# SPDX-FileCopyrightText: 2026 David Porto Baraldés & Moisès Porto Baraldés (Homo Universalis)
# SPDX-License-Identifier: Apache-2.0
"""
Pure-Python Standard-Library `x402 v2` EVM `EIP-3009` (`TransferWithAuthorization`) SDK & Verifier.

Provides a zero-dependency (`0` external PyPI packages, `0` vendor service calls, `0` IEEE-754 floats)
client, server, and pre-flight verification toolkit for the open `x402` HTTP payment protocol (`v2`),
interoperable with Coinbase `x402` SDKs and standard facilitators (`/supported`, `/verify`, `/settle`):

  1. Standard `x402 v2` HTTP Header Encoding & Parsing:
     - `PAYMENT-REQUIRED` (`402` challenge with `accepts` for EVM `eip155:8453` Base USDC & Solana SPL USDC),
     - `PAYMENT-SIGNATURE` (client `TransferWithAuthorization` payload + optional `extensions.bazaar`),
     - `PAYMENT-RESPONSE` (settlement receipt header).
  2. Pure-Stdlib Original-Keccak-256 (`0x01` padding, distinct from NIST FIPS 202 `SHA3-256` `0x06`),
     `EIP-55` Checksum Address Validation, and `EIP-712` (`"USD Coin"` v2) `TransferWithAuthorization` Digesting.
  3. Pure-Stdlib `secp256k1` (`y^2 = x^3 + 7 mod p`) `RFC 6979` Signing & `ecrecover` Public-Key Recovery:
     - Enforces `EIP-2` canonical low-S (`1 <= s <= N // 2`), strict `v in {27, 28}` (or `{0, 1}`),
       cryptographic recovery of `authorization.from`, `payTo` equality, exact integer atomic `value >= amount`,
       `validAfter` / `validBefore` time window bounds, and replay-nonce fencing — 100% offline with zero RPC!
  4. Optional Standard Facilitator HTTP Client (`verify_and_settle_via_facilitator`) for any `x402 v2`
     facilitator exposing `/verify` and `/settle` (user-supplied `facilitator_url`, zero vendor lock-in).
  5. Built-in 8/8 Deterministic Adversarial Mutation-Adequacy Suite (`python3 -I -B logic/crypto/x402_eip3009_v2_verifier_sdk.py`),
     cross-checked byte-for-byte against official Ethereum `eth-account` EIP-712 / EIP-3009 Base USDC vectors.
"""

from __future__ import annotations

import base64
from copy import deepcopy
import hashlib
import hmac
import json
import re
from typing import Any
import urllib.request

# ---------------------------------------------------------------------------
# 1. Canonical EVM / Base Mainnet USDC & Solana SPL USDC Constants
# ---------------------------------------------------------------------------

X402_PROTOCOL_VERSION: int = 2
BASE_MAINNET_CAIP2: str = "eip155:8453"
BASE_SEPOLIA_CAIP2: str = "eip155:84532"
BASE_MAINNET_USDC_ADDRESS: str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BASE_SEPOLIA_USDC_ADDRESS: str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"

SOLANA_MAINNET_CAIP2: str = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
SOLANA_MAINNET_USDC_MINT: str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"

_HEX_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX_BYTES32_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_HEX_SIG65_RE = re.compile(r"^0x[0-9a-fA-F]{130}$")
_UINT_DEC_RE = re.compile(r"^[0-9]+$")

# ---------------------------------------------------------------------------
# 2. Pure-Python Original Ethereum Keccak-256 (0x01 Pad, NOT SHA3-256 0x06)
# ---------------------------------------------------------------------------

_MASK64: int = (1 << 64) - 1

_KECCAK_RC: tuple[int, ...] = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

_KECCAK_ROT: tuple[tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rotl64(val: int, shift: int) -> int:
    return val if shift == 0 else (((val << shift) | (val >> (64 - shift))) & _MASK64)


def _keccak_f1600(lanes: list[list[int]]) -> None:
    for rc in _KECCAK_RC:
        c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(5):
                lanes[x][y] ^= dx

        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl64(lanes[x][y], _KECCAK_ROT[x][y])

        for x in range(5):
            for y in range(5):
                lanes[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y] & _MASK64) & b[(x + 2) % 5][y])

        lanes[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum pre-FIPS-202 Keccak-256 (rate = 136 bytes, domain pad = 0x01)."""
    rate = 136
    lanes = [[0] * 5 for _ in range(5)]
    buf = bytearray(data)
    buf.append(0x01)
    while len(buf) % rate != 0:
        buf.append(0x00)
    buf[-1] ^= 0x80

    for offset in range(0, len(buf), rate):
        block = buf[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[8 * i : 8 * (i + 1)], "little")
            lanes[i % 5][i // 5] ^= lane
        _keccak_f1600(lanes)

    out = bytearray()
    for y in range(5):
        for x in range(5):
            out.extend(lanes[x][y].to_bytes(8, "little"))
            if len(out) >= 32:
                return bytes(out[:32])
    return bytes(out[:32])


def to_eip55_checksum_address(address: str) -> str:
    """Convert a 20-byte `0x...` hex EVM address into its canonical EIP-55 mixed-case checksum form."""
    if not isinstance(address, str) or not _HEX_ADDR_RE.fullmatch(address):
        raise ValueError("Invalid 20-byte EVM hex address")
    lower_hex = address[2:].lower()
    digest_hex = keccak256(lower_hex.encode("ascii")).hex()
    chars = [ch.upper() if int(digest_hex[i], 16) >= 8 else ch for i, ch in enumerate(lower_hex)]
    return "0x" + "".join(chars)


# ---------------------------------------------------------------------------
# 3. Pure-Python secp256k1 ECDSA Signing (RFC 6979 Low-S) & ecrecover
# ---------------------------------------------------------------------------

_SECP256K1_P: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_HALF_N: int = _SECP256K1_N // 2
_SECP256K1_GX: int = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY: int = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G: tuple[int, int] = (_SECP256K1_GX, _SECP256K1_GY)


def _secp_point_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _SECP256K1_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, _SECP256K1_P)) % _SECP256K1_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _SECP256K1_P, -1, _SECP256K1_P)) % _SECP256K1_P
    x3 = (lam * lam - x1 - x2) % _SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % _SECP256K1_P
    return (x3, y3)


def _secp_scalar_mul(k: int, point: tuple[int, int] | None) -> tuple[int, int] | None:
    k_mod = k % _SECP256K1_N
    if k_mod == 0 or point is None:
        return None
    acc: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k_mod > 0:
        if k_mod & 1:
            acc = _secp_point_add(acc, addend)
        addend = _secp_point_add(addend, addend)
        k_mod >>= 1
    return acc


def _rfc6979_secp256k1_k(priv_int: int, msg_hash32: bytes) -> int:
    x_bytes = priv_int.to_bytes(32, "big")
    h1_int = int.from_bytes(msg_hash32, "big") % _SECP256K1_N
    h1_bytes = h1_int.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x_bytes + h1_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x_bytes + h1_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _SECP256K1_N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def derive_evm_address_from_private_key(private_key_hex: str) -> str:
    """Derive the EIP-55 checksum EVM address from a 32-byte `secp256k1` private key hex string."""
    raw = private_key_hex[2:] if private_key_hex.startswith("0x") else private_key_hex
    if len(raw) != 64:
        raise ValueError("Expected 32-byte private key hex")
    priv_int = int(raw, 16)
    if not (1 <= priv_int < _SECP256K1_N):
        raise ValueError("Private key out of secp256k1 scalar range")
    pub_pt = _secp_scalar_mul(priv_int, _SECP256K1_G)
    if pub_pt is None:
        raise ValueError("Invalid public point")
    pub64 = pub_pt[0].to_bytes(32, "big") + pub_pt[1].to_bytes(32, "big")
    return to_eip55_checksum_address("0x" + keccak256(pub64)[-20:].hex())


def sign_digest_secp256k1_eip2(digest32: bytes, private_key_hex: str) -> str:
    """Sign a 32-byte digest with deterministic RFC 6979 + EIP-2 low-S (`v in {27, 28}`), returning `0x` + 65 bytes."""
    if len(digest32) != 32:
        raise ValueError("Digest must be exactly 32 bytes")
    raw = private_key_hex[2:] if private_key_hex.startswith("0x") else private_key_hex
    priv_int = int(raw, 16)
    if not (1 <= priv_int < _SECP256K1_N):
        raise ValueError("Private key out of secp256k1 scalar range")
    z = int.from_bytes(digest32, "big")
    k = _rfc6979_secp256k1_k(priv_int, digest32)
    pt = _secp_scalar_mul(k, _SECP256K1_G)
    if pt is None:
        raise ValueError("Nonce point at infinity")
    rx, ry = pt
    r = rx % _SECP256K1_N
    if r == 0 or rx >= _SECP256K1_N:
        raise ValueError("Unsupported overflow r in RFC 6979 nonce")
    rec_id = ry & 1
    s = (pow(k, -1, _SECP256K1_N) * (z + r * priv_int)) % _SECP256K1_N
    if s == 0:
        raise ValueError("Invalid zero s")
    if s > _SECP256K1_HALF_N:
        s = _SECP256K1_N - s
        rec_id ^= 1
    v = 27 + rec_id
    return "0x" + r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + bytes([v]).hex()


def ecrecover_evm_address(digest32: bytes, signature_hex: str) -> str:
    """
    Recover the EIP-55 checksum EVM signer address from a 32-byte digest and 65-byte `0x...` signature.
    Enforces EIP-2 canonical low-S (`1 <= s <= N // 2`) to prevent signature malleability.
    """
    if len(digest32) != 32:
        raise ValueError("Digest must be 32 bytes")
    if not isinstance(signature_hex, str) or not _HEX_SIG65_RE.fullmatch(signature_hex):
        raise ValueError("Signature must be a 65-byte 0x-prefixed hex string")
    sig_bytes = bytes.fromhex(signature_hex[2:])
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:64], "big")
    v_raw = sig_bytes[64]
    if v_raw in (27, 28):
        rec_id = v_raw - 27
    elif v_raw in (0, 1):
        rec_id = v_raw
    else:
        raise ValueError("Invalid recovery id v (expected 27, 28, 0, or 1)")
    if not (1 <= r < _SECP256K1_N):
        raise ValueError("Signature r out of range")
    if not (1 <= s <= _SECP256K1_HALF_N):
        raise ValueError("Non-canonical high-S or zero-S signature rejected (EIP-2)")

    x = r
    if x >= _SECP256K1_P:
        raise ValueError("x coordinate out of field")
    y_sq = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y_sq, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if (y * y) % _SECP256K1_P != y_sq:
        raise ValueError("Point R is not on secp256k1 curve")
    if (y & 1) != rec_id:
        y = _SECP256K1_P - y

    r_pt = (x, y)
    z = int.from_bytes(digest32, "big") % _SECP256K1_N
    r_inv = pow(r, -1, _SECP256K1_N)
    u1 = (-z * r_inv) % _SECP256K1_N
    u2 = (s * r_inv) % _SECP256K1_N
    q_pt = _secp_point_add(_secp_scalar_mul(u1, _SECP256K1_G), _secp_scalar_mul(u2, r_pt))
    if q_pt is None:
        raise ValueError("Recovered public key at infinity")
    pub64 = q_pt[0].to_bytes(32, "big") + q_pt[1].to_bytes(32, "big")
    return to_eip55_checksum_address("0x" + keccak256(pub64)[-20:].hex())


# ---------------------------------------------------------------------------
# 4. EIP-712 & EIP-3009 (`TransferWithAuthorization`) Digest Construction
# ---------------------------------------------------------------------------

_EIP712_DOMAIN_TYPEHASH: bytes = keccak256(
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
_TRANSFER_WITH_AUTH_TYPEHASH: bytes = keccak256(
    b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
)


def _abi_address_word(address: str) -> bytes:
    if not isinstance(address, str) or not _HEX_ADDR_RE.fullmatch(address):
        raise ValueError(f"Invalid EVM address: {address!r}")
    return b"\x00" * 12 + bytes.fromhex(address[2:])


def _abi_uint256_word(val: int | str) -> bytes:
    if isinstance(val, bool):
        raise ValueError("Boolean is not a valid uint256")
    if isinstance(val, int):
        n = val
    elif isinstance(val, str) and _UINT_DEC_RE.fullmatch(val):
        n = int(val, 10)
    else:
        raise ValueError(f"Invalid decimal uint256: {val!r}")
    if not (0 <= n < (1 << 256)):
        raise ValueError("uint256 out of bounds")
    return n.to_bytes(32, "big")


def parse_caip2_evm_chain_id(network: str) -> int:
    """Extract integer EVM chainId from a CAIP-2 identifier such as `'eip155:8453'`."""
    if not isinstance(network, str) or not network.startswith("eip155:"):
        raise ValueError(f"Expected CAIP-2 EVM network 'eip155:<chainId>', got {network!r}")
    suffix = network.split(":", 1)[1]
    if not _UINT_DEC_RE.fullmatch(suffix) or int(suffix, 10) <= 0:
        raise ValueError(f"Invalid EVM chainId in {network!r}")
    return int(suffix, 10)


def compute_eip3009_transfer_with_authorization_digest(
    *,
    chain_id: int,
    verifying_contract: str,
    token_name: str,
    token_version: str,
    authorization: dict[str, Any],
) -> bytes:
    """Compute the exact 32-byte EIP-712 `\x19\x01 || domainSeparator || structHash` digest for EIP-3009."""
    domain_separator = keccak256(
        _EIP712_DOMAIN_TYPEHASH
        + keccak256(token_name.encode("utf-8"))
        + keccak256(token_version.encode("utf-8"))
        + _abi_uint256_word(chain_id)
        + _abi_address_word(verifying_contract)
    )
    nonce_hex = authorization.get("nonce")
    if not isinstance(nonce_hex, str) or not _HEX_BYTES32_RE.fullmatch(nonce_hex):
        raise ValueError("EIP-3009 nonce must be a 32-byte 0x-prefixed hex string")
    struct_hash = keccak256(
        _TRANSFER_WITH_AUTH_TYPEHASH
        + _abi_address_word(str(authorization.get("from", "")))
        + _abi_address_word(str(authorization.get("to", "")))
        + _abi_uint256_word(authorization.get("value", ""))
        + _abi_uint256_word(authorization.get("validAfter", ""))
        + _abi_uint256_word(authorization.get("validBefore", ""))
        + bytes.fromhex(nonce_hex[2:])
    )
    return keccak256(b"\x19\x01" + domain_separator + struct_hash)


# ---------------------------------------------------------------------------
# 5. Standard `x402 v2` Header Builders, Client Signer & Offline Verifier
# ---------------------------------------------------------------------------


def _assert_no_floats(obj: Any) -> None:
    if isinstance(obj, float):
        raise ValueError("IEEE-754 float forbidden in x402 payment structures; use exact atomic integer strings")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_floats(k)
            _assert_no_floats(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _assert_no_floats(item)


def encode_x402_header(doc: dict[str, Any]) -> str:
    """Encode an `x402 v2` JSON object into standard Base64 for `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE`."""
    _assert_no_floats(doc)
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def decode_x402_header(header_value: str) -> dict[str, Any]:
    """Decode a Base64 (or Base64URL) `x402 v2` HTTP header rejecting any IEEE-754 float tokens."""
    if not isinstance(header_value, str) or not header_value.strip():
        raise ValueError("Empty x402 header")
    cleaned = header_value.strip().replace("-", "+").replace("_", "/")
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    raw_json = base64.b64decode(padded).decode("utf-8")
    doc = json.loads(
        raw_json,
        parse_float=lambda tok: (_ for _ in ()).throw(ValueError(f"IEEE-754 float rejected: {tok}")),
    )
    if not isinstance(doc, dict):
        raise ValueError("x402 header must decode to a JSON object")
    return doc


def build_x402_v2_payment_required(
    *,
    resource_url: str,
    description: str,
    pay_to_evm: str,
    amount_atomic: str | int,
    network: str = BASE_MAINNET_CAIP2,
    asset: str = BASE_MAINNET_USDC_ADDRESS,
    token_name: str = "USD Coin",
    token_version: str = "2",
    max_timeout_seconds: int = 300,
    pay_to_solana: str = "",
    solana_fee_payer: str = "",
    extensions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a standard `x402 v2` `PaymentRequired` (`402`) challenge document."""
    _ = _abi_uint256_word(amount_atomic)
    amount_str = str(amount_atomic)
    accepts: list[dict[str, Any]] = [
        {
            "scheme": "exact",
            "network": network,
            "amount": amount_str,
            "asset": to_eip55_checksum_address(asset),
            "payTo": to_eip55_checksum_address(pay_to_evm),
            "maxTimeoutSeconds": int(max_timeout_seconds),
            "extra": {"name": token_name, "version": token_version},
        }
    ]
    if pay_to_solana:
        sol_extra: dict[str, Any] = {"name": "USD Coin", "decimals": 6}
        if solana_fee_payer:
            sol_extra["feePayer"] = solana_fee_payer
        accepts.append(
            {
                "scheme": "exact",
                "network": SOLANA_MAINNET_CAIP2,
                "amount": amount_str,
                "asset": SOLANA_MAINNET_USDC_MINT,
                "payTo": pay_to_solana,
                "maxTimeoutSeconds": int(max_timeout_seconds),
                "extra": sol_extra,
            }
        )
    doc: dict[str, Any] = {
        "x402Version": X402_PROTOCOL_VERSION,
        "error": "PAYMENT-SIGNATURE header is required",
        "resource": {
            "url": resource_url,
            "description": description,
            "mimeType": "application/json",
        },
        "accepts": accepts,
    }
    if extensions:
        _assert_no_floats(extensions)
        doc["extensions"] = deepcopy(extensions)
    return doc


def create_x402_v2_eip3009_payment_payload(
    *,
    payment_requirements: dict[str, Any],
    private_key_hex: str,
    nonce_hex: str,
    valid_after: int = 0,
    valid_before: int = 1800000000,
    resource: dict[str, Any] | None = None,
    extensions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Create a standard `x402 v2` client `PaymentPayload` signed with `EIP-3009` `TransferWithAuthorization`
    (compatible with Coinbase `@x402/evm`, `x402` Python SDK, and standard `/verify` + `/settle` facilitators).
    """
    if payment_requirements.get("scheme") != "exact":
        raise ValueError("Unsupported x402 scheme (expected 'exact')")
    chain_id = parse_caip2_evm_chain_id(str(payment_requirements.get("network", "")))
    asset = to_eip55_checksum_address(str(payment_requirements.get("asset", "")))
    pay_to = to_eip55_checksum_address(str(payment_requirements.get("payTo", "")))
    amount_str = str(payment_requirements.get("amount", ""))
    _ = _abi_uint256_word(amount_str)
    extra = payment_requirements.get("extra") if isinstance(payment_requirements.get("extra"), dict) else {}
    token_name = str(extra.get("name") or "USD Coin")
    token_version = str(extra.get("version") or "2")

    payer = derive_evm_address_from_private_key(private_key_hex)
    authorization = {
        "from": payer,
        "to": pay_to,
        "value": amount_str,
        "validAfter": str(valid_after),
        "validBefore": str(valid_before),
        "nonce": nonce_hex,
    }
    digest32 = compute_eip3009_transfer_with_authorization_digest(
        chain_id=chain_id,
        verifying_contract=asset,
        token_name=token_name,
        token_version=token_version,
        authorization=authorization,
    )
    signature_hex = sign_digest_secp256k1_eip2(digest32, private_key_hex)
    out: dict[str, Any] = {
        "x402Version": X402_PROTOCOL_VERSION,
        "accepted": deepcopy(payment_requirements),
        "payload": {
            "signature": signature_hex,
            "authorization": authorization,
        },
    }
    if resource:
        out["resource"] = deepcopy(resource)
    if extensions:
        _assert_no_floats(extensions)
        out["extensions"] = deepcopy(extensions)
    return out


def verify_x402_v2_eip3009_payment_offline(
    *,
    payment_payload: dict[str, Any],
    payment_requirements: dict[str, Any],
    now_unix: int,
    spent_nonces: set[str] | None = None,
    max_client_budget_atomic: int | None = None,
) -> dict[str, Any]:
    """
    Perform complete offline cryptographic & policy verification of an `x402 v2` EVM `EIP-3009` payment:
      - Verifies `x402Version == 2`, `scheme == "exact"`, exact `network`, `asset`, and `payTo` match,
      - Verifies `value >= required amount` (and `<= max_client_budget_atomic` if set),
      - Verifies `validAfter <= now_unix < validBefore`,
      - Verifies `(payer, nonce)` replay absence against `spent_nonces`,
      - Recomputes the exact EIP-712 `TransferWithAuthorization` digest and verifies via `secp256k1`
        `ecrecover` (with EIP-2 low-S enforcement) that `recovered == authorization.from`.
    """
    try:
        _assert_no_floats(payment_payload)
        _assert_no_floats(payment_requirements)
        if payment_payload.get("x402Version") != X402_PROTOCOL_VERSION:
            return {"isValid": False, "invalidReason": "UNSUPPORTED_X402_VERSION"}
        if payment_requirements.get("scheme") != "exact":
            return {"isValid": False, "invalidReason": "UNSUPPORTED_SCHEME"}

        req_network = str(payment_requirements.get("network", ""))
        chain_id = parse_caip2_evm_chain_id(req_network)
        req_asset = to_eip55_checksum_address(str(payment_requirements.get("asset", "")))
        req_pay_to = to_eip55_checksum_address(str(payment_requirements.get("payTo", "")))
        req_amount_str = str(payment_requirements.get("amount", ""))
        if not _UINT_DEC_RE.fullmatch(req_amount_str):
            return {"isValid": False, "invalidReason": "INVALID_REQUIRED_AMOUNT"}
        req_amount = int(req_amount_str, 10)

        accepted = payment_payload.get("accepted")
        if isinstance(accepted, dict):
            if str(accepted.get("network", "")) != req_network:
                return {"isValid": False, "invalidReason": "ACCEPTED_NETWORK_MISMATCH"}
            if str(accepted.get("asset", "")).lower() != req_asset.lower():
                return {"isValid": False, "invalidReason": "ACCEPTED_ASSET_MISMATCH"}
            if str(accepted.get("payTo", "")).lower() != req_pay_to.lower():
                return {"isValid": False, "invalidReason": "ACCEPTED_PAYTO_MISMATCH"}

        inner = payment_payload.get("payload")
        if not isinstance(inner, dict):
            return {"isValid": False, "invalidReason": "MISSING_INNER_PAYLOAD"}
        auth = inner.get("authorization")
        sig_hex = inner.get("signature")
        if not isinstance(auth, dict) or not isinstance(sig_hex, str):
            return {"isValid": False, "invalidReason": "MISSING_AUTHORIZATION_OR_SIGNATURE"}

        payer_addr = to_eip55_checksum_address(str(auth.get("from", "")))
        to_addr = to_eip55_checksum_address(str(auth.get("to", "")))
        if to_addr.lower() != req_pay_to.lower():
            return {"isValid": False, "invalidReason": "EIP3009_PAYTO_MISMATCH"}

        val_str = str(auth.get("value", ""))
        va_str = str(auth.get("validAfter", ""))
        vb_str = str(auth.get("validBefore", ""))
        if not (_UINT_DEC_RE.fullmatch(val_str) and _UINT_DEC_RE.fullmatch(va_str) and _UINT_DEC_RE.fullmatch(vb_str)):
            return {"isValid": False, "invalidReason": "INVALID_UINT256_FIELD"}

        val_int = int(val_str, 10)
        va_int = int(va_str, 10)
        vb_int = int(vb_str, 10)
        if val_int < req_amount:
            return {"isValid": False, "invalidReason": "EIP3009_UNDERPAID"}
        if max_client_budget_atomic is not None and val_int > max_client_budget_atomic:
            return {"isValid": False, "invalidReason": "CLIENT_BUDGET_EXCEEDED"}
        if not (va_int <= now_unix < vb_int):
            return {"isValid": False, "invalidReason": "EIP3009_TIME_WINDOW_INVALID"}

        nonce_hex = str(auth.get("nonce", ""))
        if not _HEX_BYTES32_RE.fullmatch(nonce_hex):
            return {"isValid": False, "invalidReason": "INVALID_NONCE_BYTES32"}
        replay_key = f"{req_network}:{req_asset.lower()}:{payer_addr.lower()}:{nonce_hex.lower()}"
        if spent_nonces is not None and replay_key in spent_nonces:
            return {"isValid": False, "invalidReason": "EIP3009_NONCE_REPLAY"}

        extra = payment_requirements.get("extra") if isinstance(payment_requirements.get("extra"), dict) else {}
        token_name = str(extra.get("name") or "USD Coin")
        token_version = str(extra.get("version") or "2")
        if not token_name.strip():
            return {"isValid": False, "invalidReason": "EMPTY_EIP712_DOMAIN_NAME"}

        digest32 = compute_eip3009_transfer_with_authorization_digest(
            chain_id=chain_id,
            verifying_contract=req_asset,
            token_name=token_name,
            token_version=token_version,
            authorization=auth,
        )
        recovered_addr = ecrecover_evm_address(digest32, sig_hex)
        if recovered_addr.lower() != payer_addr.lower():
            return {"isValid": False, "invalidReason": "EIP3009_SIGNATURE_MISMATCH"}

        if spent_nonces is not None:
            spent_nonces.add(replay_key)

        return {
            "isValid": True,
            "payer": recovered_addr,
            "payTo": req_pay_to,
            "network": req_network,
            "asset": req_asset,
            "amountAtomic": val_str,
            "digestHex": "0x" + digest32.hex(),
            "replayKey": replay_key,
        }
    except ValueError as exc:
        return {"isValid": False, "invalidReason": f"VALIDATION_ERROR:{exc}"}


def verify_and_settle_via_facilitator(
    *,
    facilitator_url: str,
    payment_payload: dict[str, Any],
    payment_requirements: dict[str, Any],
    now_unix: int,
    bearer_token: str = "",
    timeout_seconds: int = 15,
) -> dict[str, Any]:
    """
    Run offline cryptographic verification first, then submit `/verify` and `/settle` to any standard
    `x402 v2` facilitator supplied by the caller (e.g., `https://x402.org/facilitator`).
    """
    local_check = verify_x402_v2_eip3009_payment_offline(
        payment_payload=payment_payload,
        payment_requirements=payment_requirements,
        now_unix=now_unix,
    )
    if not local_check.get("isValid"):
        return {"success": False, "stage": "offline_preflight", "errorReason": local_check.get("invalidReason")}

    base = facilitator_url.rstrip("/")
    req_body = json.dumps(
        {
            "x402Version": X402_PROTOCOL_VERSION,
            "paymentPayload": payment_payload,
            "paymentRequirements": payment_requirements,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "x402-eip3009-stdlib-verifier/1.0",
    }
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"

    v_req = urllib.request.Request(f"{base}/verify", data=req_body, headers=headers, method="POST")
    with urllib.request.urlopen(v_req, timeout=timeout_seconds) as v_resp:
        v_doc = json.loads(v_resp.read().decode("utf-8"))
    if not isinstance(v_doc, dict) or not bool(v_doc.get("isValid")):
        return {"success": False, "stage": "facilitator_verify", "errorReason": v_doc.get("invalidReason", "REJECTED")}

    s_req = urllib.request.Request(f"{base}/settle", data=req_body, headers=headers, method="POST")
    with urllib.request.urlopen(s_req, timeout=timeout_seconds) as s_resp:
        s_doc = json.loads(s_resp.read().decode("utf-8"))
    return s_doc if isinstance(s_doc, dict) else {"success": False, "stage": "facilitator_settle"}


# ---------------------------------------------------------------------------
# 6. Offline Known-Answer Test (`eth-account` KAT) & 8/8 Mutation Gate
# ---------------------------------------------------------------------------


def run_x402_eip3009_verification_suite() -> dict[str, Any]:
    """Execute official EIP-712 / EIP-3009 Base USDC KAT + 8/8 adversarial fault-injection tests."""
    test_priv = "0x" + ("11" * 32)
    expected_signer = "0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A"
    expected_pay_to = "0x6E2382A2Eb36FFac1E7D830A02e8e6Fd1E6C3a6F"
    expected_digest_hex = "0x763b28712f3f92c65fc007ee78eeab382608fce5ced8c860f3369d90a8ca9d40"
    expected_sig_hex = (
        "0x50ee681781d4def28b862d09002f684965368ec61c946ade943be6fdc526584c"
        "52f0c82ef0420695b731f4777cacb0595e1641fb12b651bf511dbbabff7638121b"
    )

    ch_doc = build_x402_v2_payment_required(
        resource_url="https://api.example.org/x402/verify",
        description="Deterministic verification endpoint",
        pay_to_evm=expected_pay_to,
        amount_atomic="10800",
        extensions={"bazaar": {"discoverable": True}},
    )
    decoded_ch = decode_x402_header(encode_x402_header(ch_doc))
    reqs = decoded_ch["accepts"][0]

    pay_doc = create_x402_v2_eip3009_payment_payload(
        payment_requirements=reqs,
        private_key_hex=test_priv,
        nonce_hex="0x" + ("22" * 32),
        valid_after=0,
        valid_before=1800000000,
        extensions={"bazaar": {"discoverable": True}},
    )
    decoded_pay = decode_x402_header(encode_x402_header(pay_doc))
    assert decoded_pay["payload"]["authorization"]["from"] == expected_signer
    assert decoded_pay["payload"]["signature"] == expected_sig_hex

    nonces: set[str] = set()
    baseline = verify_x402_v2_eip3009_payment_offline(
        payment_payload=decoded_pay,
        payment_requirements=reqs,
        now_unix=1750000000,
        spent_nonces=nonces,
        max_client_budget_atomic=50000,
    )
    assert baseline["isValid"] is True and baseline["digestHex"] == expected_digest_hex

    mutant_results: dict[str, bool] = {}

    # M1: Nonce replay attack
    r_m1 = verify_x402_v2_eip3009_payment_offline(
        payment_payload=decoded_pay, payment_requirements=reqs, now_unix=1750000000, spent_nonces=nonces
    )
    mutant_results["M1_nonce_replay_rejected"] = (r_m1["isValid"] is False and r_m1["invalidReason"] == "EIP3009_NONCE_REPLAY")

    # M2: Forged / tampered authorization `value` without re-signing
    m2_pay = deepcopy(decoded_pay)
    m2_pay["payload"]["authorization"]["value"] = "999999"
    r_m2 = verify_x402_v2_eip3009_payment_offline(
        payment_payload=m2_pay, payment_requirements=reqs, now_unix=1750000000
    )
    mutant_results["M2_tampered_value_ecrecover_rejected"] = (
        r_m2["isValid"] is False and r_m2["invalidReason"] == "EIP3009_SIGNATURE_MISMATCH"
    )

    # M3: EIP-2 high-S signature malleability (`s' = N - s`, `v' = v ^ 1`)
    sig_raw = bytes.fromhex(expected_sig_hex[2:])
    r_bytes = sig_raw[:32]
    s_int = int.from_bytes(sig_raw[32:64], "big")
    high_s = (_SECP256K1_N - s_int).to_bytes(32, "big")
    flipped_v = bytes([28 if sig_raw[64] == 27 else 27])
    m3_pay = deepcopy(decoded_pay)
    m3_pay["payload"]["signature"] = "0x" + (r_bytes + high_s + flipped_v).hex()
    r_m3 = verify_x402_v2_eip3009_payment_offline(
        payment_payload=m3_pay, payment_requirements=reqs, now_unix=1750000000
    )
    mutant_results["M3_high_s_malleability_rejected"] = (r_m3["isValid"] is False and "high-S" in str(r_m3["invalidReason"]))

    # M4: `payTo` recipient diversion attack
    attacker_priv = "0x" + ("33" * 32)
    diverted_reqs = deepcopy(reqs)
    diverted_reqs["payTo"] = "0x1111111111111111111111111111111111111111"
    m4_pay = create_x402_v2_eip3009_payment_payload(
        payment_requirements=diverted_reqs, private_key_hex=attacker_priv, nonce_hex="0x" + ("44" * 32)
    )
    r_m4 = verify_x402_v2_eip3009_payment_offline(
        payment_payload=m4_pay, payment_requirements=reqs, now_unix=1750000000
    )
    mutant_results["M4_payto_diversion_rejected"] = (r_m4["isValid"] is False and "PAYTO_MISMATCH" in str(r_m4["invalidReason"]))

    # M5: Underpaid atomic USDC amount
    under_reqs = deepcopy(reqs)
    under_reqs["amount"] = "10799"
    m5_pay = create_x402_v2_eip3009_payment_payload(
        payment_requirements=under_reqs, private_key_hex=test_priv, nonce_hex="0x" + ("55" * 32)
    )
    r_m5 = verify_x402_v2_eip3009_payment_offline(
        payment_payload=m5_pay, payment_requirements=reqs, now_unix=1750000000
    )
    mutant_results["M5_underpaid_amount_rejected"] = (r_m5["isValid"] is False and r_m5["invalidReason"] == "EIP3009_UNDERPAID")

    # M6: Expired `validBefore` authorization window
    r_m6 = verify_x402_v2_eip3009_payment_offline(
        payment_payload=decoded_pay, payment_requirements=reqs, now_unix=1800000000
    )
    mutant_results["M6_expired_window_rejected"] = (
        r_m6["isValid"] is False and r_m6["invalidReason"] == "EIP3009_TIME_WINDOW_INVALID"
    )

    # M7: Cross-chain / fake USDC contract domain confusion (`Base Sepolia` signed against `Base Mainnet`)
    sepolia_reqs = deepcopy(reqs)
    sepolia_reqs["network"] = BASE_SEPOLIA_CAIP2
    sepolia_reqs["asset"] = BASE_SEPOLIA_USDC_ADDRESS
    m7_pay = create_x402_v2_eip3009_payment_payload(
        payment_requirements=sepolia_reqs, private_key_hex=test_priv, nonce_hex="0x" + ("77" * 32)
    )
    m7_pay["accepted"] = deepcopy(reqs)
    r_m7 = verify_x402_v2_eip3009_payment_offline(
        payment_payload=m7_pay, payment_requirements=reqs, now_unix=1750000000
    )
    mutant_results["M7_cross_chain_domain_confusion_rejected"] = (
        r_m7["isValid"] is False and r_m7["invalidReason"] == "EIP3009_SIGNATURE_MISMATCH"
    )

    # M8: IEEE-754 floating-point injection in `x402` header
    raw_float_hdr = base64.b64encode(b'{"x402Version":2,"amount":0.0108}').decode("ascii")
    float_rejected = False
    try:
        decode_x402_header(raw_float_hdr)
    except ValueError:
        float_rejected = True
    mutant_results["M8_ieee754_float_header_rejected"] = float_rejected

    killed = sum(1 for ok in mutant_results.values() if ok)
    return {
        "module": "x402_eip3009_v2_verifier_sdk",
        "protocol": "x402-v2-eip3009-transfer-with-authorization",
        "eth_account_kat_digest_match": baseline["digestHex"] == expected_digest_hex,
        "eth_account_kat_signature_match": decoded_pay["payload"]["signature"] == expected_sig_hex,
        "mutants_total": len(mutant_results),
        "mutants_killed": killed,
        "mutant_results": mutant_results,
        "all_passed": (killed == len(mutant_results)),
    }


if __name__ == "__main__":
    report = run_x402_eip3009_verification_suite()
    print(json.dumps(report, indent=2, sort_keys=True))
    raise SystemExit(0 if report["all_passed"] else 1)
