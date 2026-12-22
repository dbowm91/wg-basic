#!/usr/bin/env python3
"""Guard deployment-status documentation and installer trust labels.

Releases carry no Minisign signatures by maintainer decision (R004b waiver;
R005 checksum-only production update). Operator docs must document the
qualified native install path, integrity-bound transactional self-update, and
checksums-only limits without claiming publisher authentication from digests
alone.
"""

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    docs = (ROOT / "docs/installation.md").read_text(encoding="utf-8")
    wrapper = (ROOT / "release/eggpack/install.sh").read_text(encoding="utf-8")
    required_status = [
        "wg-basic system install",
        "checksums-only",
        "do not cryptographically\nauthenticate a publisher",
        "wg-basic update check",
        "wg-basic update run",
        "Minisign production signing is not\nused",
        "no release is authorized",
        "## Manual upgrade",
    ]
    forbidden_status = [
        "A supported production installer and system-service setup are not implemented.",
        "no\nsupported self-update path is available.",
        "Transactional self-update is **not** implemented",
        "update run` fail closed because there is no production signing trust",
    ]
    missing_status = [statement for statement in required_status if statement not in docs]
    if missing_status:
        raise RuntimeError(
            "deployment documentation omits current status: " + "; ".join(missing_status)
        )
    stale_status = [statement for statement in forbidden_status if statement in docs]
    if stale_status:
        raise RuntimeError(
            "deployment documentation still claims pre-R005 posture: "
            + "; ".join(stale_status)
        )
    if "integrity only" not in wrapper:
        raise RuntimeError("candidate mode does not distinguish integrity from authenticity")
    if "LOWER-ASSURANCE: trusting the HTTPS/GitHub-delivered installer bootstrap." not in wrapper:
        raise RuntimeError("convenience mode does not announce its trust boundary")
    if "PATH=/usr/sbin:/usr/bin:/sbin:/bin" not in wrapper or '"${TMPDIR:-/tmp}"' in wrapper:
        raise RuntimeError("installer relies on inherited PATH or TMPDIR")
    result = subprocess.run(
        ["sh", str(ROOT / "release/eggpack/install.sh"), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode or "lower assurance" not in result.stdout:
        raise RuntimeError("installer help does not disclose convenience-mode assurance")
    print("deployment status and installer trust-label checks passed")


if __name__ == "__main__":
    main()