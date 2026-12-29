"""Describe the complete Cargo.lock resolution as an SPDX 2.3 document."""
import re
import tomllib
from urllib.parse import quote
from pathlib import Path


def document(repository, commit, created):
    manifest = tomllib.loads(Path("Cargo.toml").read_text())["package"]
    lock = tomllib.loads(Path("Cargo.lock").read_text())["package"]
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("expected the full build commit")
    version = manifest["version"]
    home = f"https://github.com/{repository}"
    root = "SPDXRef-boundscope"
    packages = []
    relationships = [{
        "spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root,
    }]
    ids = {}
    for i, entry in enumerate(lock):
        name, release = entry["name"], entry["version"]
        package = {
            "name": name, "versionInfo": release, "filesAnalyzed": False,
            "copyrightText": "NOASSERTION", "licenseDeclared": "NOASSERTION",
            "licenseConcluded": "NOASSERTION",
        }
        if "source" not in entry:
            if (name, release) != ("boundscope", version) or root in ids.values():
                raise ValueError("unexpected local package in Cargo.lock")
            package.update({
                "SPDXID": root, "primaryPackagePurpose": "APPLICATION",
                "downloadLocation": f"git+{home}@{commit}",
                "licenseDeclared": manifest["license"],
                "comment": "Includes the full Cargo.lock graph, including build and target-specific dependencies.",
            })
        else:
            if entry["source"] != "registry+https://github.com/rust-lang/crates.io-index" or not re.fullmatch(
                    "[0-9a-f]{64}", entry.get("checksum", "")):
                raise ValueError("expected a crates.io package with a SHA-256 checksum")
            package.update({
                "SPDXID": f"SPDXRef-crate-{i}", "primaryPackagePurpose": "LIBRARY",
                "downloadLocation": f"https://crates.io/api/v1/crates/{name}/{release}/download",
                "checksums": [{"algorithm": "SHA256", "checksumValue": entry["checksum"]}],
                "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                  "referenceLocator": f"pkg:cargo/{name}@{quote(release, safe='')}"}],
            })
        packages.append(package)
        ids[f"{name} {release}"] = package["SPDXID"]
        # Cargo omits the version unless more than one release of the crate is locked.
        ids[name] = None if name in ids else package["SPDXID"]
    if root not in ids.values():
        raise ValueError("missing application in Cargo.lock")
    for entry, package in zip(lock, packages, strict=True):
        for dep in entry.get("dependencies", []):
            if not ids.get(dep):
                raise ValueError(f"unresolved dependency in Cargo.lock: {dep}")
            relationships.append({
                "spdxElementId": package["SPDXID"], "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": ids[dep],
            })
    return {
        "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "dataLicense": "CC0-1.0",
        "name": f"boundscope-v{version}", "documentNamespace": f"{home}/sbom/{commit}",
        "creationInfo": {"created": created, "creators": ["Tool: boundscope-sbom"]},
        "packages": packages, "relationships": relationships,
    }
