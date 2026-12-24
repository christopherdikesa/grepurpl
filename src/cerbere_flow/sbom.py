"""Generate a deterministic SPDX 2.3 SBOM for installed Python distributions."""
from __future__ import annotations

import hashlib
import json
import re
from importlib import metadata
from typing import Any


def _spdx_id(name: str, version: str) -> str:
    token = re.sub(r"[^A-Za-z0-9.-]+", "-", f"{name}-{version}").strip("-.")
    return "SPDXRef-Package-" + token[:100]


def create_python_sbom(*, tool_version: str) -> dict[str, Any]:
    """Inventory installed Python distributions; this is not a source/container SBOM."""
    distributions: list[dict[str, Any]] = []
    relationships: list[dict[str, str]] = []
    ids: dict[str, str] = {}
    for dist in metadata.distributions():
        name = dist.metadata["Name"] if "Name" in dist.metadata else None
        version = dist.version
        if not name or not version:
            continue
        normalized = re.sub(r"[-_.]+", "-", name).lower()
        spdx_id = _spdx_id(normalized, version)
        ids[normalized] = spdx_id
        distributions.append({
            "name": name,
            "SPDXID": spdx_id,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:pypi/{normalized}@{version}",
            }],
        })
    for dist in metadata.distributions():
        source_name = dist.metadata["Name"] if "Name" in dist.metadata else None
        if not source_name:
            continue
        source_id = ids.get(re.sub(r"[-_.]+", "-", source_name).lower())
        if not source_id:
            continue
        for requirement in dist.requires or ():
            dependency = re.match(r"\s*([A-Za-z0-9_.-]+)", requirement)
            if not dependency:
                continue
            target_id = ids.get(re.sub(r"[-_.]+", "-", dependency.group(1)).lower())
            if target_id:
                relationships.append({
                    "spdxElementId": source_id,
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": target_id,
                })
    distributions.sort(key=lambda item: (item["name"].lower(), item["versionInfo"]))
    relationships.sort(key=lambda item: (item["spdxElementId"], item["relatedSpdxElement"]))
    material = json.dumps(distributions, sort_keys=True, separators=(",", ":")).encode()
    namespace = "https://grepurpl.dev/spdx/" + hashlib.sha256(material).hexdigest()
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "grepurpl-python-environment",
        "documentNamespace": namespace,
        "creationInfo": {
            "creators": [f"Tool: grepurpl-{tool_version}"],
            "comment": (
                "Installed Python distributions only; does not inventory OS, container "
                "or source artifacts."
            ),
        },
        "packages": distributions,
        "relationships": relationships,
    }
