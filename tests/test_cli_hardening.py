# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the hardened ``pqenv`` command-line interface.

Covers required --policy/--route-id, pqenv-signed-policy-v2 bundle flows,
provisioning with --admin-pub, the deprecated --msg-id-hex warning, refusal of
secrets passed directly on argv, environment-variable warnings without canary
leakage, plaintext-export warnings, vault v1+v2 keyinfo, clean errors for
malformed JSON, and serve option forwarding.

All keys, passphrases, tokens and canaries are freshly generated SYNTHETIC values.
No network listener is ever opened: ``create_server`` and ``probe_tls_endpoint`` are
monkeypatched, and the queue demo is stubbed. Fully annotated for ``mypy --strict``.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import pqenv.server as server_module
from pqenv import cli
from pqenv.admission import AdmissionStore
from pqenv.keys import (
    EncryptionKeyPair,
    EncryptionPublicKey,
    SigningKeyPair,
    SigningPublicKey,
    generate_encryption_keypair,
    generate_signing_keypair,
)
from pqenv.keystore import load_vault, save_vault, seal_key_to_vault
from pqenv.policy import PeerPolicy
from pqenv.signed_policy import save_policy_bundle, sign_policy_bundle
from pqenv.suites import get_suite

SUITE_NAME = "hybrid-mlkem768-x25519"
CANARY = "s7-c4n4ry-argv-9b2e41"
ENV_CANARY = "s7-env-c4n4ry-9b2e41"
STRONG_PW = "s7-correct-horse-9b2e41"


# ---------------------------------------------------------------------------
# Shared synthetic fixtures (module-scoped: key generation happens once)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def lab_keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Synthetic signing/encryption/admin keypairs saved as key JSON files."""
    d = tmp_path_factory.mktemp("cli_keys")
    suite = get_suite(SUITE_NAME)
    sk = generate_signing_keypair(suite)
    ek = generate_encryption_keypair(suite)
    admin = generate_signing_keypair(suite)
    paths = {
        "sign_key": d / "alice.sign.key.json",
        "sign_pub": d / "alice.sign.pub.json",
        "enc_key": d / "bob.enc.key.json",
        "enc_pub": d / "bob.enc.pub.json",
        "admin_key": d / "admin.sign.key.json",
        "admin_pub": d / "admin.sign.pub.json",
    }
    sk.save(paths["sign_key"])
    sk.public.save(paths["sign_pub"])
    ek.save(paths["enc_key"])
    ek.public.save(paths["enc_pub"])
    admin.save(paths["admin_key"])
    admin.public.save(paths["admin_pub"])
    return paths


@pytest.fixture(scope="module")
def policy_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """An explicit peer policy file (all suites allowed, no required context)."""
    d = tmp_path_factory.mktemp("cli_policy")
    p = d / "policy.json"
    PeerPolicy.default(policy_id="cli-cli-policy").save(p)
    return p


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    """Run the CLI in-process and return (exit_code, stdout, stderr)."""
    rc = cli.main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _epoch_policy(policy_id: str, epoch: int) -> PeerPolicy:
    """Construct a minimal explicit policy snapshot for one suite."""
    suite_id = int(get_suite(SUITE_NAME).suite_id)
    return PeerPolicy(
        policy_id=policy_id,
        epoch=epoch,
        allowed_suites=frozenset({suite_id}),
        retired_suites=frozenset(),
        archived_read_suites=frozenset(),
        revoked_key_ids=frozenset(),
    )


# ---------------------------------------------------------------------------
# 1. Required --policy / --route-id / --current-epoch / --admin-pub (parser level)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["seal", "--sender-key", "s", "--recipient-pub", "r", "-i", "i", "-o", "o"],
        ["open", "--recipient-key", "r", "--sender-pub", "s", "-i", "i", "-o", "o"],
        ["stream-seal", "--sender-key", "s", "--recipient-pub", "r", "-i", "i", "-o", "o"],
        ["stream-open", "--recipient-key", "r", "--sender-pub", "s", "-i", "i", "-o", "o"],
    ],
)
def test_seal_open_stream_require_policy_flag(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """D1: seal/open/stream-seal/stream-open refuse to parse without --policy."""
    with pytest.raises(SystemExit) as excinfo:
        cli.main(argv)
    assert excinfo.value.code == 2
    assert "--policy" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["policy-sign", "--admin-key", "k", "-o", "o"],
        ["policy-verify", "in", "--admin-pub", "p", "--current-epoch", "0"],
        [
            "policy-killswitch",
            "--admin-key",
            "k",
            "--suite",
            "s",
            "--reason",
            "r",
            "--policy",
            "p",
            "-o",
            "o",
        ],
        ["policy-apply", "--db", "d", "-i", "i"],
    ],
)
def test_policy_commands_require_route_id(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """D2: policy sign/verify/killswitch/apply refuse to parse without --route-id."""
    with pytest.raises(SystemExit) as excinfo:
        cli.main(argv)
    assert excinfo.value.code == 2
    assert "--route-id" in capsys.readouterr().err


def test_policy_verify_requires_current_epoch(capsys: pytest.CaptureFixture[str]) -> None:
    """Standalone verify fails closed when --current-epoch is omitted."""
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["policy-verify", "in", "--admin-pub", "p", "--route-id", "r"])
    assert excinfo.value.code == 2
    assert "--current-epoch" in capsys.readouterr().err


@pytest.mark.parametrize("missing", ["--admin-pub", "--policy"])
def test_provision_requires_admin_pub_and_policy(
    missing: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """D2: admit-provision requires --admin-pub AND an initial --policy file."""
    argv = [
        "admit-provision",
        "--db",
        "d",
        "--route-id",
        "r",
        "--sender-pub",
        "s",
        "--recipient-pub",
        "t",
    ]
    if missing == "--admin-pub":
        argv += ["--policy", "p"]
    else:
        argv += ["--admin-pub", "a"]
    with pytest.raises(SystemExit) as excinfo:
        cli.main(argv)
    assert excinfo.value.code == 2
    assert missing in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 2. Direct-argv secret refusal (F-02)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["vault-seal", "-i", "k.json", "-o", "v.pqk", "--passphrase", CANARY],
        ["vault-open", "-i", "v.pqk", "-o", "k.json", "--passphrase", CANARY],
        ["vault-passwd", "-i", "v.pqk", "--old-passphrase", CANARY],
        ["vault-passwd", "-i", "v.pqk", "--new-passphrase", CANARY],
        ["serve", "--token", CANARY],
        ["serve", "--admin-token", CANARY],
    ],
)
def test_direct_argv_secrets_refused(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """argv secrets are refused with a clear parser error; the value is never echoed."""
    with pytest.raises(SystemExit) as excinfo:
        cli.main(argv)
    assert excinfo.value.code == 2
    captured = capsys.readouterr()
    assert "REFUSED" in captured.err
    assert CANARY not in captured.err
    assert CANARY not in captured.out


# ---------------------------------------------------------------------------
# 3. Explicit-policy seal/open/stream roundtrips (positive controls)
# ---------------------------------------------------------------------------


def test_seal_open_roundtrip_with_explicit_policy(
    lab_keys: dict[str, Path], policy_file: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    payload = b"CLI synthetic roundtrip payload \x00\x01\x02"
    plain = tmp_path / "msg.bin"
    plain.write_bytes(payload)
    env = tmp_path / "msg.pqenv"
    rc, _, err = _run(
        [
            "seal",
            "--sender-key",
            str(lab_keys["sign_key"]),
            "--recipient-pub",
            str(lab_keys["enc_pub"]),
            "--policy",
            str(policy_file),
            "-i",
            str(plain),
            "-o",
            str(env),
        ],
        capsys,
    )
    assert rc == 0, err
    out_file = tmp_path / "opened.bin"
    rc, _, err = _run(
        [
            "open",
            "--recipient-key",
            str(lab_keys["enc_key"]),
            "--sender-pub",
            str(lab_keys["sign_pub"]),
            "--policy",
            str(policy_file),
            "-i",
            str(env),
            "-o",
            str(out_file),
        ],
        capsys,
    )
    assert rc == 0, err
    assert out_file.read_bytes() == payload


def test_stream_roundtrip_with_explicit_policy(
    lab_keys: dict[str, Path], policy_file: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    payload = b"CLI stream payload line\n" * 200
    plain = tmp_path / "stream.bin"
    plain.write_bytes(payload)
    env = tmp_path / "stream.pqenv"
    rc, _, err = _run(
        [
            "stream-seal",
            "--sender-key",
            str(lab_keys["sign_key"]),
            "--recipient-pub",
            str(lab_keys["enc_pub"]),
            "--policy",
            str(policy_file),
            "-i",
            str(plain),
            "-o",
            str(env),
        ],
        capsys,
    )
    assert rc == 0, err
    out_file = tmp_path / "stream_opened.bin"
    rc, _, err = _run(
        [
            "stream-open",
            "--recipient-key",
            str(lab_keys["enc_key"]),
            "--sender-pub",
            str(lab_keys["sign_pub"]),
            "--policy",
            str(policy_file),
            "-i",
            str(env),
            "-o",
            str(out_file),
        ],
        capsys,
    )
    assert rc == 0, err
    assert out_file.read_bytes() == payload


def test_seal_missing_policy_file_clean_error(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A missing --policy FILE is a clean exit-1 error, no traceback, no path leak."""
    plain = tmp_path / "m.bin"
    plain.write_bytes(b"x")
    rc, _, err = _run(
        [
            "seal",
            "--sender-key",
            str(lab_keys["sign_key"]),
            "--recipient-pub",
            str(lab_keys["enc_pub"]),
            "--policy",
            str(tmp_path / "nope.json"),
            "-i",
            str(plain),
            "-o",
            str(tmp_path / "o.pqenv"),
        ],
        capsys,
    )
    assert rc == 1
    assert "pqenv error" in err
    assert "Traceback" not in err
    assert str(tmp_path) not in err


def test_bench_constructs_explicit_policy(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Documented D1 exception: bench passes an explicit PeerPolicy, never None."""
    policies: list[PeerPolicy | None] = []

    def fake_seal(
        plaintext: bytes,
        *,
        sender: Any,
        recipient: Any,
        context: bytes | str = b"",
        policy: PeerPolicy | None = None,
    ) -> bytes:
        policies.append(policy)
        return plaintext

    def fake_open(
        data: bytes,
        *,
        recipient: Any,
        sender: Any,
        expected_context: bytes | str | None = None,
        policy: PeerPolicy | None = None,
        archive_read: bool = False,
        max_bytes: int = 0,
    ) -> tuple[bytes, Any]:
        policies.append(policy)
        return data, None

    def fake_inspect(data: bytes, *, max_bytes: int = 0) -> Any:
        return SimpleNamespace(overhead_bytes=0)

    def fake_gen_sign(suite: Any) -> Any:
        return SimpleNamespace(public=SimpleNamespace())

    def fake_gen_enc(suite: Any) -> Any:
        return SimpleNamespace(public=SimpleNamespace())

    monkeypatch.setattr(cli, "seal_envelope", fake_seal)
    monkeypatch.setattr(cli, "open_envelope", fake_open)
    monkeypatch.setattr(cli, "inspect_envelope", fake_inspect)
    monkeypatch.setattr(cli, "generate_signing_keypair", fake_gen_sign)
    monkeypatch.setattr(cli, "generate_encryption_keypair", fake_gen_enc)

    rc, _, err = _run(["bench", "--iterations", "1", "--payload-bytes", "8"], capsys)
    assert rc == 0, err
    assert policies, "bench must invoke seal/open"
    for p in policies:
        assert p is not None
        assert isinstance(p, PeerPolicy)
        assert p.policy_id == cli.BENCH_POLICY_ID


# ---------------------------------------------------------------------------
# 4. pqenv-signed-policy-v2 bundle flows
# ---------------------------------------------------------------------------


def test_policy_sign_verify_v2_roundtrip(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    route = "cli-sign-route"
    bundle = tmp_path / "p.bundle.json"
    rc, _, err = _run(
        [
            "policy-sign",
            "--admin-key",
            str(lab_keys["admin_key"]),
            "--route-id",
            route,
            "--reason",
            "cli initial",
            "-o",
            str(bundle),
        ],
        capsys,
    )
    assert rc == 0, err
    assert "no --policy file given" in err  # explicit default announced on stderr
    data = json.loads(bundle.read_text(encoding="utf-8"))
    assert data["format"] == "pqenv-signed-policy-v2"
    assert data["route_id"] == route
    assert data["policy"]["policy_id"] == route
    assert data["policy"]["epoch"] == 1

    rc, out, err = _run(
        [
            "policy-verify",
            str(bundle),
            "--admin-pub",
            str(lab_keys["admin_pub"]),
            "--route-id",
            route,
            "--current-epoch",
            "0",
            "--max-clock-skew",
            "300",
            "--json",
        ],
        capsys,
    )
    assert rc == 0, err
    verified = json.loads(out)
    assert verified["verified"] is True
    assert verified["format"] == "pqenv-signed-policy-v2"
    assert verified["route_id"] == route


def test_policy_verify_strict_epoch_and_route_binding(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    route = "cli-verify-route"
    bundle = tmp_path / "p.bundle.json"
    rc, _, err = _run(
        [
            "policy-sign",
            "--admin-key",
            str(lab_keys["admin_key"]),
            "--route-id",
            route,
            "-o",
            str(bundle),
        ],
        capsys,
    )
    assert rc == 0, err

    # Same-epoch bundle (1 <= 1) rejected: strict > semantics.
    rc, _, err = _run(
        [
            "policy-verify",
            str(bundle),
            "--admin-pub",
            str(lab_keys["admin_pub"]),
            "--route-id",
            route,
            "--current-epoch",
            "1",
            "--max-clock-skew",
            "300",
        ],
        capsys,
    )
    assert rc == 1
    assert "Traceback" not in err
    assert "epoch" in err.lower()

    # Cross-route verification rejected (route binding).
    rc, _, err = _run(
        [
            "policy-verify",
            str(bundle),
            "--admin-pub",
            str(lab_keys["admin_pub"]),
            "--route-id",
            "other-route",
            "--current-epoch",
            "0",
            "--max-clock-skew",
            "300",
        ],
        capsys,
    )
    assert rc == 1
    assert "Traceback" not in err


def test_policy_verify_freshness_window(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Freshness is FAIL-CLOSED — --max-clock-skew is REQUIRED.

    Omitting the flag is a parse error (exit 2), never a silent bounds-only pass.
    With the flag, a stale bundle is rejected (exit 1) and a fresh one verifies.
    """
    route = "cli-fresh-route"
    admin_key = SigningKeyPair.load(lab_keys["admin_key"])
    stale = sign_policy_bundle(
        PeerPolicy.default(policy_id=route),
        admin_key,
        route_id=route,
        reason="old bundle",
        issued_at=1_000_000,
    )
    stale_file = tmp_path / "stale.bundle.json"
    save_policy_bundle(stale, stale_file)

    # Omitting --max-clock-skew is now a PARSE ERROR (exit 2) — fail-closed.
    with pytest.raises(SystemExit) as excinfo:
        cli.main(
            [
                "policy-verify",
                str(stale_file),
                "--admin-pub",
                str(lab_keys["admin_pub"]),
                "--route-id",
                route,
                "--current-epoch",
                "0",
            ]
        )
    assert excinfo.value.code == 2
    assert "--max-clock-skew" in capsys.readouterr().err

    # With --max-clock-skew, the stale bundle is rejected (exit 1).
    rc, _, err = _run(
        [
            "policy-verify",
            str(stale_file),
            "--admin-pub",
            str(lab_keys["admin_pub"]),
            "--route-id",
            route,
            "--current-epoch",
            "0",
            "--max-clock-skew",
            "300",
        ],
        capsys,
    )
    assert rc == 1
    assert "Traceback" not in err
    assert "stale" in err.lower()


def test_policy_killswitch_v2_flow(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Kill switch produces a route-bound v2 bundle; archive read is opt-in."""
    db = tmp_path / "ks.db"
    route = "cli-ks-route"
    sign_pub = SigningPublicKey.load(lab_keys["sign_pub"])
    enc_pub = EncryptionPublicKey.load(lab_keys["enc_pub"])
    admin_pub = SigningPublicKey.load(lab_keys["admin_pub"])
    with AdmissionStore(db) as store:
        store.provision_route(
            route_id=route,
            sender_id_hex=sign_pub.key_id_hex,
            recipient_id_hex=enc_pub.key_id_hex,
            expected_context="",
            policy=PeerPolicy.default(policy_id=route),
            admin_pub=admin_pub,
        )
        live = store.get_route(route)
        assert live is not None
        live_epoch = live.active_epoch
        live_policy_file = tmp_path / "live.json"
        live.policy.save(live_policy_file)

    suite_id = int(get_suite(SUITE_NAME).suite_id)
    bundle = tmp_path / "ks.bundle.json"
    rc, _, err = _run(
        [
            "policy-killswitch",
            "--admin-key",
            str(lab_keys["admin_key"]),
            "--route-id",
            route,
            "--suite",
            SUITE_NAME,
            "--reason",
            "cli synthetic break",
            "--policy",
            str(live_policy_file),
            "-o",
            str(bundle),
        ],
        capsys,
    )
    assert rc == 0, err
    data = json.loads(bundle.read_text(encoding="utf-8"))
    assert data["format"] == "pqenv-signed-policy-v2"
    assert data["route_id"] == route
    assert data["policy"]["epoch"] == live_epoch + 1
    assert suite_id in data["policy"]["retired_suites"]
    assert data["policy"]["archived_read_suites"] == []  # default False

    # Explicit opt-in: warning emitted and archive read enabled.
    bundle2 = tmp_path / "ks2.bundle.json"
    rc, _, err = _run(
        [
            "policy-killswitch",
            "--admin-key",
            str(lab_keys["admin_key"]),
            "--route-id",
            route,
            "--suite",
            SUITE_NAME,
            "--reason",
            "cli synthetic break",
            "--policy",
            str(live_policy_file),
            "--allow-archive-read",
            "-o",
            str(bundle2),
        ],
        capsys,
    )
    assert rc == 0, err
    assert "--allow-archive-read" in err
    data2 = json.loads(bundle2.read_text(encoding="utf-8"))
    assert data2["policy"]["archived_read_suites"] == [suite_id]


def test_policy_apply_uses_store_pinned_trust(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """policy-apply verifies against the store-pinned admin key only."""
    db = tmp_path / "policy.db"
    route = "cli-policy-route"

    # 1. Provision via CLI (exercises required --admin-pub + --policy).
    init_policy = tmp_path / "init_policy.json"
    PeerPolicy.default(policy_id=route).save(init_policy)
    rc, _, err = _run(
        [
            "admit-provision",
            "--db",
            str(db),
            "--route-id",
            route,
            "--sender-pub",
            str(lab_keys["sign_pub"]),
            "--recipient-pub",
            str(lab_keys["enc_pub"]),
            "--admin-pub",
            str(lab_keys["admin_pub"]),
            "--policy",
            str(init_policy),
        ],
        capsys,
    )
    assert rc == 0, err

    # 2. Epoch-2 policy signed by the PINNED admin key via CLI policy-sign.
    epoch2_file = tmp_path / "epoch2.json"
    _epoch_policy(route, 2).save(epoch2_file)
    bundle2 = tmp_path / "epoch2.bundle.json"
    rc, _, err = _run(
        [
            "policy-sign",
            "--admin-key",
            str(lab_keys["admin_key"]),
            "--route-id",
            route,
            "--policy",
            str(epoch2_file),
            "--reason",
            "cli update",
            "-o",
            str(bundle2),
        ],
        capsys,
    )
    assert rc == 0, err

    # 3. Apply via CLI policy-apply (no caller trust anchor exists in the CLI).
    rc, _, err = _run(
        ["policy-apply", "--db", str(db), "--route-id", route, "-i", str(bundle2)],
        capsys,
    )
    assert rc == 0, err
    with AdmissionStore(db) as store:
        rec = store.get_route(route)
        assert rec is not None
        assert rec.active_epoch == 2

    # 4. An attacker-key bundle is rejected by the store-pinned trust.
    attacker = generate_signing_keypair(get_suite(SUITE_NAME))
    attacker_key = tmp_path / "attacker.sign.key.json"
    attacker.save(attacker_key)
    epoch3_file = tmp_path / "epoch3.json"
    _epoch_policy(route, 3).save(epoch3_file)
    bundle3 = tmp_path / "epoch3.bundle.json"
    rc, _, err = _run(
        [
            "policy-sign",
            "--admin-key",
            str(attacker_key),
            "--route-id",
            route,
            "--policy",
            str(epoch3_file),
            "-o",
            str(bundle3),
        ],
        capsys,
    )
    assert rc == 0, err  # signing a self-made bundle is local and succeeds
    rc, _, err = _run(
        ["policy-apply", "--db", str(db), "--route-id", route, "-i", str(bundle3)],
        capsys,
    )
    assert rc == 1
    assert "pqenv error" in err
    assert "Traceback" not in err
    with AdmissionStore(db) as store:
        rec = store.get_route(route)
        assert rec is not None
        assert rec.active_epoch == 2  # unchanged


def test_provision_rejects_epoch_squatting_and_policy_id_mismatch(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Store-side D2 rules surface as clean CLI errors; nothing is provisioned."""
    db = tmp_path / "prov.db"
    route = "cli-prov-route"
    base = [
        "admit-provision",
        "--db",
        str(db),
        "--route-id",
        route,
        "--sender-pub",
        str(lab_keys["sign_pub"]),
        "--recipient-pub",
        str(lab_keys["enc_pub"]),
        "--admin-pub",
        str(lab_keys["admin_pub"]),
    ]

    bad_epoch = tmp_path / "epoch2.json"
    _epoch_policy(route, 2).save(bad_epoch)
    rc, _, err = _run([*base, "--policy", str(bad_epoch)], capsys)
    assert rc == 1
    assert "epoch" in err.lower()
    assert "Traceback" not in err

    bad_id = tmp_path / "badid.json"
    PeerPolicy.default(policy_id="some-other-policy").save(bad_id)
    rc, _, err = _run([*base, "--policy", str(bad_id)], capsys)
    assert rc == 1
    assert "policy_id" in err
    assert "Traceback" not in err

    with AdmissionStore(db) as store:
        assert store.get_route(route) is None


# ---------------------------------------------------------------------------
# 5. Deprecated --msg-id-hex
# ---------------------------------------------------------------------------


def test_admit_deliver_deprecated_msg_id_ignored(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Caller msg id is warned about and ignored; dedup is the full header_hash."""
    db = tmp_path / "admission.db"
    route = "cli-admit-route"
    sign_pub = SigningPublicKey.load(lab_keys["sign_pub"])
    enc_pub = EncryptionPublicKey.load(lab_keys["enc_pub"])
    admin_pub = SigningPublicKey.load(lab_keys["admin_pub"])
    with AdmissionStore(db) as store:
        store.provision_route(
            route_id=route,
            sender_id_hex=sign_pub.key_id_hex,
            recipient_id_hex=enc_pub.key_id_hex,
            expected_context="",
            policy=PeerPolicy.default(policy_id=route),
            admin_pub=admin_pub,
        )

    policy = tmp_path / "policy.json"
    PeerPolicy.default(policy_id="cli-admit-policy").save(policy)
    plain = tmp_path / "msg.bin"
    plain.write_bytes(b"cli synthetic payload")
    env = tmp_path / "msg.pqenv"
    rc, _, err = _run(
        [
            "seal",
            "--sender-key",
            str(lab_keys["sign_key"]),
            "--recipient-pub",
            str(lab_keys["enc_pub"]),
            "--policy",
            str(policy),
            "-i",
            str(plain),
            "-o",
            str(env),
        ],
        capsys,
    )
    assert rc == 0, err

    caller_id = "c0ffee2542" + "0" * 54
    rc, out, err = _run(
        [
            "admit-deliver",
            "--db",
            str(db),
            "--route-id",
            route,
            "--recipient-key",
            str(lab_keys["enc_key"]),
            "--sender-pub",
            str(lab_keys["sign_pub"]),
            "-i",
            str(env),
            "--msg-id-hex",
            caller_id,
            "--json",
        ],
        capsys,
    )
    assert rc == 0, err
    assert "DEPRECATED" in err
    assert "IGNORED" in err
    first = json.loads(out)
    assert first["outcome"] == "ACCEPTED"
    assert first["msg_id_hex"] != caller_id
    assert len(first["msg_id_hex"]) == 64  # full header_hash, never the caller id

    # Replay with a DIFFERENT caller id (legacy --msg-id alias) still dedups.
    other_id = "deadbeef42" + "0" * 54
    rc, out, err = _run(
        [
            "admit-deliver",
            "--db",
            str(db),
            "--route-id",
            route,
            "--recipient-key",
            str(lab_keys["enc_key"]),
            "--sender-pub",
            str(lab_keys["sign_pub"]),
            "-i",
            str(env),
            "--msg-id",
            other_id,
            "--json",
        ],
        capsys,
    )
    assert rc == 0, err
    assert "DEPRECATED" in err
    second = json.loads(out)
    assert second["outcome"] == "DUPLICATE"
    assert second["msg_id_hex"] == first["msg_id_hex"]


# ---------------------------------------------------------------------------
# 6. Secret hygiene: env warnings, file preference, plaintext-export warnings
# ---------------------------------------------------------------------------


def test_env_passphrase_warning_no_canary_leak(
    lab_keys: dict[str, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """F-03: env passphrase works but warns on stderr; the value is never echoed."""
    monkeypatch.setenv("PQENV_PASSPHRASE", ENV_CANARY)
    vault = tmp_path / "sealed.pqk"
    rc, out, err = _run(
        ["vault-seal", "-i", str(lab_keys["sign_key"]), "-o", str(vault)], capsys
    )
    assert rc == 0, err
    assert "PQENV_PASSPHRASE" in err
    assert ENV_CANARY not in err
    assert ENV_CANARY not in out
    kp = load_vault(vault, ENV_CANARY)  # proves the env value was actually used
    assert isinstance(kp, SigningKeyPair)

    out_key = tmp_path / "opened.json"
    rc, out, err = _run(
        ["vault-open", "-i", str(vault), "-o", str(out_key)], capsys
    )
    assert rc == 0, err
    assert "PQENV_PASSPHRASE" in err
    assert ENV_CANARY not in err
    assert ENV_CANARY not in out
    assert "UNENCRYPTED" in err  # plaintext-export warning (F-07)


def test_passphrase_file_preferred_no_env_warning(
    lab_keys: dict[str, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--passphrase-file is silent (no env warning) and strips CRLF."""
    monkeypatch.delenv("PQENV_PASSPHRASE", raising=False)
    pw = "s7-file-passphrase-42"
    pwfile = tmp_path / "pw.txt"
    pwfile.write_text(pw + "\r\n", encoding="utf-8")
    vault = tmp_path / "sealed.pqk"
    rc, _, err = _run(
        [
            "vault-seal",
            "-i",
            str(lab_keys["enc_key"]),
            "-o",
            str(vault),
            "--passphrase-file",
            str(pwfile),
        ],
        capsys,
    )
    assert rc == 0, err
    assert "environment variable" not in err
    kp = load_vault(vault, pw)
    assert isinstance(kp, EncryptionKeyPair)


def test_keygen_plaintext_export_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-07: keygen warns about unencrypted-at-rest private key material."""
    rc, out, err = _run(
        [
            "keygen",
            "--suite",
            SUITE_NAME,
            "--role",
            "both",
            "--name",
            "cli",
            "--out-dir",
            str(tmp_path),
        ],
        capsys,
    )
    assert rc == 0, err
    assert "UNENCRYPTED" in err
    assert "ACL" in err
    priv_text = (tmp_path / "cli.sign.key.json").read_text(encoding="utf-8")
    assert "seed_pq" in priv_text
    seed_b64 = json.loads(priv_text)["seed_pq"]
    assert seed_b64 not in out
    assert seed_b64 not in err  # no secret material echoed in logs


def test_vault_open_plaintext_export_warning(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-07: vault-open warns that the exported private key is plaintext at rest."""
    pwfile = tmp_path / "pw.txt"
    pwfile.write_text(STRONG_PW, encoding="utf-8")
    vault = tmp_path / "k.pqk"
    save_vault(SigningKeyPair.load(lab_keys["sign_key"]), vault, STRONG_PW)
    out_key = tmp_path / "exported.json"
    rc, _, err = _run(
        [
            "vault-open",
            "-i",
            str(vault),
            "-o",
            str(out_key),
            "--passphrase-file",
            str(pwfile),
        ],
        capsys,
    )
    assert rc == 0, err
    assert "UNENCRYPTED" in err
    assert "plaintext" in err.lower()
    exported = json.loads(out_key.read_text(encoding="utf-8"))
    assert "seed_pq" in exported


# ---------------------------------------------------------------------------
# 7. keyinfo: vault v1+v2, key files, clean malformed-input errors (F-04/F-08)
# ---------------------------------------------------------------------------


def test_keyinfo_vault_v2(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vault = tmp_path / "k.pqk"
    save_vault(SigningKeyPair.load(lab_keys["sign_key"]), vault, STRONG_PW)
    rc, out, err = _run(["keyinfo", str(vault)], capsys)
    assert rc == 0, err
    data = json.loads(out)
    assert data["format"] == "pqenv-vault-v2"
    assert data["encrypted"] is True
    assert data["encrypted_verified"] is False  # display-only, no decryption
    assert data["display_only"] is True
    assert data["legacy"] is False
    assert data["kdf"] == "argon2id"
    assert data["suite_id"] == "0x0001"


def test_keyinfo_vault_v1_legacy(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Legacy pqenv-vault-v1 files are recognized.

    The synthetic fixture carries the minimum vault structure (kdf/cipher/
    ciphertext) required by keyinfo vault validation.
    """
    v1 = tmp_path / "legacy.pqk"
    v1.write_text(
        json.dumps(
            {
                "format": "pqenv-vault-v1",
                "suite_id": 1,
                "role": "sign",
                "key_id": "ab" * 32,
                "kdf": {"name": "argon2id"},
                "cipher": {"name": "AES-256-GCM"},
                "ciphertext": "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo",  # dummy b64
            }
        ),
        encoding="utf-8",
    )
    rc, out, err = _run(["keyinfo", str(v1)], capsys)
    assert rc == 0, err
    data = json.loads(out)
    assert data["format"] == "pqenv-vault-v1"
    assert data["legacy"] is True
    assert data["encrypted"] is True
    assert data["encrypted_verified"] is False  # display-only, no decryption
    assert data["display_only"] is True


def test_keyinfo_key_file(lab_keys: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    rc, out, err = _run(["keyinfo", str(lab_keys["sign_key"])], capsys)
    assert rc == 0, err
    data = json.loads(out)
    assert data["format"] == "pqenv-key-v1"
    assert data["encrypted"] is False


def test_keyinfo_malformed_json_clean_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    rc, _, err = _run(["keyinfo", str(bad)], capsys)
    assert rc == 1
    assert "pqenv error" in err
    assert "Traceback" not in err
    assert str(tmp_path) not in err  # no absolute-path disclosure (F-08)


def test_keyinfo_missing_suite_id_clean_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-04: missing suite_id is a clean typed error, never a raw KeyError traceback."""
    for name, fmt in (
        ("key.json", "pqenv-key-v1"),
        ("vault2.pqk", "pqenv-vault-v2"),
        ("vault1.pqk", "pqenv-vault-v1"),
    ):
        p = tmp_path / name
        p.write_text(json.dumps({"format": fmt}), encoding="utf-8")
        rc, _, err = _run(["keyinfo", str(p)], capsys)
        assert rc == 1, (name, err)
        assert "Traceback" not in err
        assert "KeyError" not in err
        assert "suite_id" in err
        assert str(tmp_path) not in err


def test_keyinfo_missing_file_no_path_disclosure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "does_not_exist.pqk"
    rc, _, err = _run(["keyinfo", str(missing)], capsys)
    assert rc == 1
    assert "Traceback" not in err
    assert str(tmp_path) not in err
    assert str(missing) not in err


def test_main_converts_malformed_policy_json(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """main converts expected KeyError from malformed policy JSON to a clean error."""
    bad_policy = tmp_path / "bad_policy.json"
    bad_policy.write_text(json.dumps({"format": "pqenv-policy-v1"}), encoding="utf-8")
    plain = tmp_path / "m.bin"
    plain.write_bytes(b"x")
    rc, _, err = _run(
        [
            "seal",
            "--sender-key",
            str(lab_keys["sign_key"]),
            "--recipient-pub",
            str(lab_keys["enc_pub"]),
            "--policy",
            str(bad_policy),
            "-i",
            str(plain),
            "-o",
            str(tmp_path / "o.pqenv"),
        ],
        capsys,
    )
    assert rc == 1
    assert "pqenv error" in err
    assert "Traceback" not in err
    assert "policy_id" in err


# ---------------------------------------------------------------------------
# 8. serve option forwarding (monkeypatched create_server; no listeners opened)
# ---------------------------------------------------------------------------


class _FakeServer:
    """Minimal stand-in for PQSentinelServer; never opens a socket."""

    def __init__(self) -> None:
        self.url = "http://127.0.0.1:8443"
        self.data_dir = Path("fake-data")
        self.scan_root = Path("fake-scan")
        self.token = "generated-api-token"
        self.serve_forever_called = False
        self.closed = False

    def serve_forever(self) -> None:
        self.serve_forever_called = True

    def shutdown(self) -> None:
        pass

    def server_close(self) -> None:
        self.closed = True


class _CreateServerCapture:
    """Callable capturing create_server invocation kwargs."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.server = _FakeServer()

    def __call__(self, host: str, port: int, **kwargs: Any) -> _FakeServer:
        self.calls.append({"host": host, "port": port, **kwargs})
        return self.server


def _patch_create_server(monkeypatch: pytest.MonkeyPatch) -> _CreateServerCapture:
    capture = _CreateServerCapture()
    monkeypatch.setattr(server_module, "create_server", capture)
    return capture


def test_serve_defaults_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """scan_root defaults to the resolved data dir (never None); admin routes disabled."""
    capture = _patch_create_server(monkeypatch)
    monkeypatch.delenv("PQSENTINEL_TOKEN", raising=False)
    monkeypatch.delenv("PQSENTINEL_ADMIN_TOKEN", raising=False)
    data_dir = tmp_path / "data"
    rc, out, err = _run(["serve", "--data-dir", str(data_dir)], capsys)
    assert rc == 0, err
    assert len(capture.calls) == 1
    call = capture.calls[0]
    assert call["scan_root"] == data_dir.resolve()
    assert call["scan_root"] is not None
    assert call["token"] is None  # server auto-generates; printed once
    assert call["admin_token"] is None
    assert call["tls_allowlist"] == []
    assert call["allow_private_tls"] is False
    assert "ADMIN ROUTES ARE DISABLED" in err  # documented fail-closed choice
    assert "Generated API token (one-time display): generated-api-token" in out
    assert capture.server.serve_forever_called
    assert capture.server.closed


def test_serve_forwards_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Explicit scan-root/token files/allowlist/allow-private-tls are forwarded."""
    capture = _patch_create_server(monkeypatch)
    monkeypatch.delenv("PQSENTINEL_TOKEN", raising=False)
    monkeypatch.delenv("PQSENTINEL_ADMIN_TOKEN", raising=False)
    data_dir = tmp_path / "data"
    scan_root = tmp_path / "scanroot"
    scan_root.mkdir()
    token_file = tmp_path / "token.txt"
    token_file.write_text("file-api-token\n", encoding="utf-8")
    admin_file = tmp_path / "admin.txt"
    admin_file.write_text("file-admin-token\n", encoding="utf-8")
    rc, out, err = _run(
        [
            "serve",
            "--data-dir",
            str(data_dir),
            "--scan-root",
            str(scan_root),
            "--token-file",
            str(token_file),
            "--admin-token-file",
            str(admin_file),
            "--tls-allowlist",
            "example.com:443",
            "--tls-allowlist",
            "127.0.0.1:8443",
            "--allow-private-tls",
        ],
        capsys,
    )
    assert rc == 0, err
    call = capture.calls[0]
    assert call["scan_root"] == scan_root.resolve()
    assert call["token"] == "file-api-token"
    assert call["admin_token"] == "file-admin-token"
    assert call["tls_allowlist"] == ["example.com:443", "127.0.0.1:8443"]
    assert call["allow_private_tls"] is True
    assert "--allow-private-tls" in err  # explicit opt-in warning
    assert "file-api-token" not in out
    assert "file-api-token" not in err  # token values never echoed
    assert "file-admin-token" not in out
    assert "file-admin-token" not in err
    assert "ADMIN ROUTES ARE DISABLED" not in err
    assert "Admin routes enabled" in out


def test_serve_env_admin_token_warning_no_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Env admin token is forwarded with a stderr warning; the value is never echoed."""
    capture = _patch_create_server(monkeypatch)
    canary = "s7-admin-c4n4ry-9b2e41"
    monkeypatch.setenv("PQSENTINEL_ADMIN_TOKEN", canary)
    monkeypatch.delenv("PQSENTINEL_TOKEN", raising=False)
    rc, out, err = _run(["serve", "--data-dir", str(tmp_path / "d")], capsys)
    assert rc == 0, err
    call = capture.calls[0]
    assert call["admin_token"] == canary
    assert "PQSENTINEL_ADMIN_TOKEN" in err
    assert canary not in out
    assert canary not in err


# ---------------------------------------------------------------------------
# 9. tls-probe allow_private forwarding (monkeypatched; loopback-only, no network)
# ---------------------------------------------------------------------------


class _FakeTlsResult:
    def to_json(self) -> str:
        return '{"fake": true}\n'


def test_tls_probe_default_allow_private_false(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """D7: default allow_private=False is forwarded; no connection is made."""
    captured: dict[str, Any] = {}

    def fake_probe(host: str, port: int, **kwargs: Any) -> _FakeTlsResult:
        captured["host"] = host
        captured["port"] = port
        captured.update(kwargs)
        return _FakeTlsResult()

    monkeypatch.setattr(cli, "probe_tls_endpoint", fake_probe)
    rc, _, err = _run(
        ["tls-probe", "--host", "127.0.0.1", "--port", "4433", "--json"], capsys
    )
    assert rc == 0, err
    assert captured["allow_private"] is False
    assert captured["host"] == "127.0.0.1"
    assert captured["port"] == 4433


def test_tls_probe_allow_private_flag_warns(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """D7: explicit --allow-private is forwarded and warned about."""
    captured: dict[str, Any] = {}

    def fake_probe(host: str, port: int, **kwargs: Any) -> _FakeTlsResult:
        captured.update(kwargs)
        return _FakeTlsResult()

    monkeypatch.setattr(cli, "probe_tls_endpoint", fake_probe)
    rc, _, err = _run(
        ["tls-probe", "--host", "127.0.0.1", "--allow-private", "--json"], capsys
    )
    assert rc == 0, err
    assert captured["allow_private"] is True
    assert "--allow-private" in err


# ---------------------------------------------------------------------------
# 10. Posture scanning recognizes current vault/policy formats
# ---------------------------------------------------------------------------


def test_posture_scan_recognizes_v2_vault_and_signed_policy(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI posture-scan sees pqenv-vault-v2 + signed-policy-v2."""
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    save_vault(
        SigningKeyPair.load(lab_keys["sign_key"]), scan_dir / "k.vault.json", STRONG_PW
    )
    admin_key = SigningKeyPair.load(lab_keys["admin_key"])
    bundle = sign_policy_bundle(
        PeerPolicy.default(policy_id="cli-scan-route"),
        admin_key,
        route_id="cli-scan-route",
        reason="cli scan",
    )
    save_policy_bundle(bundle, scan_dir / "policy.bundle.json")

    rc, out, err = _run(
        ["posture-scan", "--target", str(scan_dir), "--json"], capsys
    )
    assert rc == 0, err
    report = json.loads(out)
    finding_ids = {f["finding_id"] for f in report["findings"]}
    assert "PQENV-VAULT-ENCRYPTED" in finding_ids
    assert "pqenv-vault-v2" in out  # vault format recorded in the finding detail
    bundle_findings = [
        f for f in report["findings"] if "policy.bundle.json" in str(f.get("file_path", ""))
    ]
    assert bundle_findings, "signed-policy-v2 bundle must be recognized and assessed"


# ---------------------------------------------------------------------------
# 11. Queue demo call shape preserved
# ---------------------------------------------------------------------------


def test_queue_demo_call_shape_preserved(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """run_adversarial_queue_demo() is called with NO arguments; to_dict() shape kept."""
    calls: list[tuple[Any, ...]] = []

    class _FakeReport:
        admitted_msg_ids: list[str] = []
        deferred_preserved_msg_id: str = ""
        cutover_reissued_msg_id: str = ""
        cutover_reissue_count: int = 0
        invariants_verified: bool = True

        def to_dict(self) -> dict[str, Any]:
            return {"invariants_verified": True}

    def fake_demo(*args: Any, **kwargs: Any) -> _FakeReport:
        calls.append(args)
        return _FakeReport()

    monkeypatch.setattr(cli, "run_adversarial_queue_demo", fake_demo)
    rc, out, err = _run(["queue-demo", "--json"], capsys)
    assert rc == 0, err
    assert calls == [()]  # zero-argument call shape preserved
    data = json.loads(out)
    assert data["invariants_verified"] is True
    assert "requested_suite" in data


# ---------------------------------------------------------------------------
# 12. policy-verify fail-closed freshness regression tests
# ---------------------------------------------------------------------------


def test_policy_verify_requires_max_clock_skew(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """omitting --max-clock-skew is a parse error (exit 2), fail-closed."""
    route = "fresh-skew-required"
    admin_key = SigningKeyPair.load(lab_keys["admin_key"])
    bundle = sign_policy_bundle(
        PeerPolicy.default(policy_id=route), admin_key, route_id=route, reason="fresh"
    )
    bundle_file = tmp_path / "b.json"
    save_policy_bundle(bundle, bundle_file)
    with pytest.raises(SystemExit) as excinfo:
        cli.main(
            [
                "policy-verify",
                str(bundle_file),
                "--admin-pub",
                str(lab_keys["admin_pub"]),
                "--route-id",
                route,
                "--current-epoch",
                "0",
            ]
        )
    assert excinfo.value.code == 2
    assert "--max-clock-skew" in capsys.readouterr().err


@pytest.mark.parametrize("negative_value", ["-1", "-5", "-999999"])
def test_policy_verify_rejects_negative_max_clock_skew(
    negative_value: str,
    lab_keys: dict[str, Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """negative --max-clock-skew is rejected at parse time (exit 2)."""
    route = "fresh-neg-skew"
    admin_key = SigningKeyPair.load(lab_keys["admin_key"])
    bundle = sign_policy_bundle(
        PeerPolicy.default(policy_id=route), admin_key, route_id=route, reason="fresh"
    )
    bundle_file = tmp_path / "b.json"
    save_policy_bundle(bundle, bundle_file)
    with pytest.raises(SystemExit) as excinfo:
        cli.main(
            [
                "policy-verify",
                str(bundle_file),
                "--admin-pub",
                str(lab_keys["admin_pub"]),
                "--route-id",
                route,
                "--current-epoch",
                "0",
                "--max-clock-skew",
                negative_value,
            ]
        )
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "nonnegative" in err.lower() or "invalid" in err.lower()


@pytest.mark.parametrize("negative_value", ["-1", "-2", "-100"])
def test_policy_verify_rejects_negative_current_epoch(
    negative_value: str,
    lab_keys: dict[str, Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """negative --current-epoch is rejected at parse time (exit 2)."""
    route = "fresh-neg-epoch"
    admin_key = SigningKeyPair.load(lab_keys["admin_key"])
    bundle = sign_policy_bundle(
        PeerPolicy.default(policy_id=route), admin_key, route_id=route, reason="fresh"
    )
    bundle_file = tmp_path / "b.json"
    save_policy_bundle(bundle, bundle_file)
    with pytest.raises(SystemExit) as excinfo:
        cli.main(
            [
                "policy-verify",
                str(bundle_file),
                "--admin-pub",
                str(lab_keys["admin_pub"]),
                "--route-id",
                route,
                "--current-epoch",
                negative_value,
                "--max-clock-skew",
                "300",
            ]
        )
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "nonnegative" in err.lower() or "invalid" in err.lower()


def test_policy_verify_zero_skew_and_zero_epoch_accepted(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """zero values for --max-clock-skew and --current-epoch are VALID."""
    route = "fresh-zero-valid"
    admin_key = SigningKeyPair.load(lab_keys["admin_key"])
    bundle = sign_policy_bundle(
        PeerPolicy.default(policy_id=route), admin_key, route_id=route, reason="fresh"
    )
    bundle_file = tmp_path / "b.json"
    save_policy_bundle(bundle, bundle_file)
    rc, _, err = _run(
        [
            "policy-verify",
            str(bundle_file),
            "--admin-pub",
            str(lab_keys["admin_pub"]),
            "--route-id",
            route,
            "--current-epoch",
            "0",
            "--max-clock-skew",
            "0",
        ],
        capsys,
    )
    # epoch 1 > 0 passes strict epoch; issued_at == now within skew 0 may be
    # timing-sensitive, so accept either 0 (fresh enough) or 1 (stale/future).
    assert rc in (0, 1)
    assert "Traceback" not in err


def test_policy_verify_stale_bundle_rejected_with_skew(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """a stale (issued_at=0) bundle is rejected WHEN skew is given."""
    route = "fresh-stale-reject"
    admin_key = SigningKeyPair.load(lab_keys["admin_key"])
    stale = sign_policy_bundle(
        PeerPolicy.default(policy_id=route),
        admin_key,
        route_id=route,
        reason="fresh stale",
        issued_at=0,
    )
    stale_file = tmp_path / "stale.json"
    save_policy_bundle(stale, stale_file)
    rc, _, err = _run(
        [
            "policy-verify",
            str(stale_file),
            "--admin-pub",
            str(lab_keys["admin_pub"]),
            "--route-id",
            route,
            "--current-epoch",
            "0",
            "--max-clock-skew",
            "300",
        ],
        capsys,
    )
    assert rc == 1
    assert "stale" in err.lower()
    assert "Traceback" not in err


# ---------------------------------------------------------------------------
# 13. keyinfo mislabel detection regression tests
# ---------------------------------------------------------------------------


def test_keyinfo_rejects_mislabeled_plaintext_signing_key(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """plaintext signing key mislabeled pqenv-vault-v2 is REJECTED."""
    sk = SigningKeyPair.load(lab_keys["sign_key"])
    mislabeled = sk.to_dict()
    mislabeled["format"] = "pqenv-vault-v2"  # mislabel plaintext as vault
    p = tmp_path / "mislabeled_sign.json"
    p.write_text(json.dumps(mislabeled), encoding="utf-8")
    rc, out, err = _run(["keyinfo", str(p)], capsys)
    assert rc == 1
    assert '"encrypted": true' not in out
    assert "Traceback" not in err
    assert "plaintext" in err.lower() or "mislabeled" in err.lower()
    assert str(tmp_path) not in err  # no path disclosure


def test_keyinfo_rejects_mislabeled_plaintext_encryption_key(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """plaintext encryption key mislabeled pqenv-vault-v2 is REJECTED."""
    ek = EncryptionKeyPair.load(lab_keys["enc_key"])
    mislabeled = ek.to_dict()
    mislabeled["format"] = "pqenv-vault-v2"
    p = tmp_path / "mislabeled_enc.json"
    p.write_text(json.dumps(mislabeled), encoding="utf-8")
    rc, out, err = _run(["keyinfo", str(p)], capsys)
    assert rc == 1
    assert '"encrypted": true' not in out
    assert "Traceback" not in err
    assert str(tmp_path) not in err


def test_keyinfo_rejects_mislabeled_plaintext_as_v1(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """plaintext key mislabeled pqenv-vault-v1 (legacy) is also REJECTED."""
    sk = SigningKeyPair.load(lab_keys["sign_key"])
    mislabeled = sk.to_dict()
    mislabeled["format"] = "pqenv-vault-v1"
    p = tmp_path / "mislabeled_v1.json"
    p.write_text(json.dumps(mislabeled), encoding="utf-8")
    rc, out, err = _run(["keyinfo", str(p)], capsys)
    assert rc == 1
    assert '"encrypted": true' not in out
    assert "Traceback" not in err


@pytest.mark.parametrize(
    "missing_field",
    ["kdf", "cipher", "ciphertext"],
)
def test_keyinfo_rejects_vault_missing_structural_fields(
    missing_field: str,
    lab_keys: dict[str, Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """a 'vault' missing kdf/cipher/ciphertext is rejected, not displayed."""
    sk = SigningKeyPair.load(lab_keys["sign_key"])
    vault = json.loads(json.dumps(seal_key_to_vault(sk, STRONG_PW)))
    del vault[missing_field]
    p = tmp_path / f"missing_{missing_field}.json"
    p.write_text(json.dumps(vault), encoding="utf-8")
    rc, out, err = _run(["keyinfo", str(p)], capsys)
    assert rc == 1
    assert '"encrypted": true' not in out
    assert "Traceback" not in err
    assert missing_field in err.lower()
    assert str(tmp_path) not in err


def test_keyinfo_rejects_kind_private_claiming_vault(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """kind='private' in a file claiming vault format is rejected."""
    sk = SigningKeyPair.load(lab_keys["sign_key"])
    d = sk.to_dict()
    # Remove the seed fields but keep kind='private' — still a mislabel.
    del d["seed_pq"]
    del d["sk_cl"]
    d["format"] = "pqenv-vault-v2"
    # Add minimal vault-looking fields to try to bypass material-field detection
    d["kdf"] = {"name": "argon2id"}
    d["cipher"] = {"name": "AES-256-GCM"}
    d["ciphertext"] = "QUJD"
    p = tmp_path / "kind_private.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    rc, out, err = _run(["keyinfo", str(p)], capsys)
    assert rc == 1
    assert '"encrypted": true' not in out
    assert "Traceback" not in err


def test_keyinfo_genuine_vault_still_displays_correctly(
    lab_keys: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Positive control: a GENUINE vault still displays encrypted=true."""
    vault = tmp_path / "genuine.pqk"
    save_vault(SigningKeyPair.load(lab_keys["sign_key"]), vault, STRONG_PW)
    rc, out, err = _run(["keyinfo", str(vault)], capsys)
    assert rc == 0, err
    data = json.loads(out)
    assert data["encrypted"] is True
    assert data["encrypted_verified"] is False  # display-only honesty
    assert data["display_only"] is True
    assert data["format"] == "pqenv-vault-v2"
    # No secret material leaked in output
    assert "seed_pq" not in out
    assert "sk_cl" not in out
    assert "ciphertext" not in out
