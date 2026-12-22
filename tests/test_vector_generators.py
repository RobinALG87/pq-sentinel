# SPDX-License-Identifier: Apache-2.0
"""The published v1 vector generator must run and agree with the committed vectors.

Envelopes are randomized (KEM encapsulation, nonces), so a new run never reproduces the
committed bytes. The key material is derived from fixed labels and must match exactly.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

from pqenv import EncryptionKeyPair, PeerPolicy, SigningKeyPair, open_envelope

ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "vectors" / "generate_vectors.py"
COMMITTED = ROOT / "vectors" / "test_vectors_v1.json"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(GENERATOR), *args],
        cwd=ROOT,
        env=_env(),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _env() -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}


def test_v1_generator_output_opens_and_matches_committed_keys(tmp_path: Path) -> None:
    out = tmp_path / "v1.json"
    result = _run("--output", str(out))
    assert result.returncode == 0, result.stderr

    fresh = json.loads(out.read_text(encoding="utf-8"))
    committed = json.loads(COMMITTED.read_text(encoding="utf-8"))
    assert fresh["format"] == committed["format"]
    assert len(fresh["vectors"]) == len(committed["vectors"]) == 3

    for new, old in zip(fresh["vectors"], committed["vectors"], strict=True):
        for field in ("suite_id", "suite_name", "context", "plaintext_utf8", "sender_key", "recipient_key"):
            assert new[field] == old[field], field
        plaintext, _info = open_envelope(
            base64.urlsafe_b64decode(new["envelope_b64"]),
            recipient=EncryptionKeyPair.from_dict(new["recipient_key"]),
            sender=SigningKeyPair.from_dict(new["sender_key"]).public,
            expected_context=new["context"],
            policy=PeerPolicy.default(policy_id="vector-check"),
        )
        assert plaintext.decode("utf-8") == new["plaintext_utf8"]


def test_v1_generator_refuses_to_overwrite_without_force(tmp_path: Path) -> None:
    out = tmp_path / "v1.json"
    out.write_text("keep me", encoding="utf-8")
    result = _run("--output", str(out))
    assert result.returncode != 0
    assert "--force" in result.stderr
    assert out.read_text(encoding="utf-8") == "keep me"

    assert _run("--output", str(out), "--force").returncode == 0
    assert json.loads(out.read_text(encoding="utf-8"))["format"] == "pqenv-test-vectors-v1"
