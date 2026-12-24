import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cerbere_flow.provenance import create_provenance, sign_provenance, verify_provenance
from cerbere_flow.sbom import create_python_sbom


def _keys() -> tuple[bytes, bytes]:
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def test_signed_provenance_verifies_and_detects_payload_tampering() -> None:
    private, public = _keys()
    report = {"repository":"owner/repo","commit_sha":"a" * 40,"findings":[]}
    envelope = sign_provenance(create_provenance(report), private, key_id="test-key")
    assert verify_provenance(envelope, public)
    changed = json.loads(json.dumps(envelope))
    changed["report"]["commit_sha"] = "b" * 40
    assert not verify_provenance(changed, public)


def test_signed_provenance_rejects_wrong_public_key() -> None:
    private, _ = _keys()
    _, other_public = _keys()
    envelope = sign_provenance(create_provenance({"findings":[]}), private, key_id="key")
    assert not verify_provenance(envelope, other_public)


def test_python_sbom_is_valid_spdx_23_shape_and_deterministic() -> None:
    first = create_python_sbom(tool_version="test")
    second = create_python_sbom(tool_version="test")
    assert first["spdxVersion"] == "SPDX-2.3"
    assert first["SPDXID"] == "SPDXRef-DOCUMENT"
    assert first["packages"]
    assert first["documentNamespace"] == second["documentNamespace"]
