#!/usr/bin/env python3
"""Writes pairing-v1.json (docs/companion-protocol.md, "Pairing mode").

A third implementation of the construction, with the standard library only, so
that the provider and the companion core are both checked against bytes neither
of them produced. Every value here is synthetic. `--check` compares instead.
"""

import base64
import hashlib
import hmac
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "pairing-v1.json"
DOMAIN = b"vaultwarden-access/pair/v1\0"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def fields(*values: bytes) -> bytes:
    return b"".join(len(v).to_bytes(4, "big") + v for v in values)


def hkdf(salt: bytes, secret: bytes, info: bytes, length: int) -> bytes:
    # One block is enough: length <= 32.
    prk = hmac.new(salt, secret, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\1", hashlib.sha256).digest()[:length]


pin = bytes(range(0x10, 0x30))
invitation_id = bytes(range(0xA0, 0xB0))
secret = bytes((i * 7 + 3) % 256 for i in range(32))
joiner_nonce = bytes([0x55] * 32)
provider_nonce = bytes([0x99] * 32)
expires_at = 1_800_000_000
endpoint = "192.168.1.20:8443"
label = "Studio Mac"
csr = (HERE / "setup-csr-p256.der").read_bytes()


def mac(purpose: bytes, message: bytes) -> bytes:
    key = hkdf(invitation_id, secret, DOMAIN + purpose, 32)
    return hmac.new(key, message, hashlib.sha256).digest()


commitment = hashlib.sha256(DOMAIN + fields(b"commitment", joiner_nonce)).digest()
expiry = expires_at.to_bytes(8, "big")
t_join = DOMAIN + fields(endpoint.encode(), pin, invitation_id, expiry, csr, commitment)
t_full = t_join + fields(label.encode(), provider_nonce)
t_code = t_full + fields(joiner_nonce)
transcript_hash = hashlib.sha256(t_code).digest()
number = int.from_bytes(
    hkdf(transcript_hash, secret, DOMAIN + b"comparison-code" + invitation_id, 8), "big"
) % 10**8


def later(action: str) -> dict:
    return {
        "command": f"pair_{action}",
        "version": 1,
        "invitation_id": b64(invitation_id),
        "joiner_nonce": b64(joiner_nonce),
        "token": b64(mac(b"control", DOMAIN + fields(action.encode(), transcript_hash))),
    }


vector = {
    "pin": pin.hex(),
    "invitation_id": invitation_id.hex(),
    "secret": secret.hex(),
    "expires_at_unix_seconds": expires_at,
    "endpoint": endpoint,
    "label": label,
    "csr": csr.hex(),
    "joiner_nonce": joiner_nonce.hex(),
    "provider_nonce": provider_nonce.hex(),
    "invitation": "vwp1."
    + b64(pin + invitation_id + secret + expiry + endpoint.encode()),
    "transcript": t_code.hex(),
    "transcript_hash": transcript_hash.hex(),
    "comparison_code": f"{number // 10000:04}-{number % 10000:04}",
    "join": {
        "command": "pair_join",
        "version": 1,
        "invitation_id": b64(invitation_id),
        "csr": b64(csr),
        "commitment": b64(commitment),
        "mac": b64(mac(b"join", t_join)),
    },
    "joined": {
        "result": "joined",
        "version": 1,
        "label": label,
        "provider_nonce": b64(provider_nonce),
        "provider_mac": b64(mac(b"provider", t_full)),
        "expires_in_seconds": 570,
    },
    "status": later("status"),
    "received": later("received"),
}

text = json.dumps(vector, indent=2, sort_keys=True) + "\n"
if sys.argv[1:] == ["--check"]:
    sys.exit(0 if OUT.read_text() == text else "pairing-v1.json differs")
OUT.write_text(text)
