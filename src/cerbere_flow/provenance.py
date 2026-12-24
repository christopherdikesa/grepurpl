"""Canonical provenance envelopes with optional Ed25519 signatures.

Unsigned provenance records provide integrity hashes, not authenticity. A
signature is trusted only after verification against an independently trusted
public key.
"""
from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SCHEMA_VERSION = "grepurpl.provenance.v1"


def canonical_json(value: Any) -> bytes:
    """Serialize JSON deterministically; reject NaN and non-JSON objects."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sha256_digest(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def create_provenance(report: Mapping[str, Any]) -> dict[str, Any]:
    """Bind a report to its exact canonical bytes and selected source metadata."""
    raw = canonical_json(dict(report))
    return {
        "schema": SCHEMA_VERSION,
        "payload_sha256": sha256_digest(raw),
        "source": {
            "repository": report.get("repository"),
            "commit_sha": report.get("commit_sha"),
            "source_digest": report.get("source_digest"),
        },
        "tools": report.get("engines", report.get("engine_versions", {})),
        "rules_sha256": report.get("rules_sha256"),
        "trivy_database": report.get("trivy_database"),
        "report": dict(report),
    }


def sign_provenance(
    envelope: Mapping[str, Any], private_key_pem: bytes, *, key_id: str
) -> dict[str, Any]:
    """Sign the canonical envelope with an Ed25519 PEM private key."""
    if not key_id.strip():
        raise ValueError("A non-empty key_id is required")
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Signing key must be Ed25519")
    unsigned = dict(envelope)
    unsigned.pop("signature", None)
    signature = key.sign(canonical_json(unsigned))
    result = dict(unsigned)
    result["signature"] = {
        "algorithm": "Ed25519",
        "key_id": key_id,
        "value": base64.b64encode(signature).decode("ascii"),
    }
    return result


def verify_provenance(envelope: Mapping[str, Any], public_key_pem: bytes) -> bool:
    """Verify signature and embedded report digest. Invalid data returns False."""
    try:
        signature = envelope.get("signature")
        if not isinstance(signature, Mapping) or signature.get("algorithm") != "Ed25519":
            return False
        encoded = signature.get("value")
        if not isinstance(encoded, str):
            return False
        report = envelope.get("report")
        if not isinstance(report, Mapping):
            return False
        if envelope.get("schema") != SCHEMA_VERSION:
            return False
        if envelope.get("payload_sha256") != sha256_digest(canonical_json(dict(report))):
            return False
        key = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(key, Ed25519PublicKey):
            return False
        unsigned = dict(envelope)
        unsigned.pop("signature", None)
        key.verify(base64.b64decode(encoded, validate=True), canonical_json(unsigned))
        return True
    except (ValueError, TypeError, KeyError):
        return False
    except Exception as exc:
        # cryptography raises InvalidSignature, intentionally normalized to False.
        if type(exc).__name__ == "InvalidSignature":
            return False
        raise
