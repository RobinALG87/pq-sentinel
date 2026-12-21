"""Generate synthetic PQ-Sentinel v2 test vectors (`test_vectors_v2.json`).

Covers:
1. All 4 suites (`0x0001..0x0004`, including `hybrid-mlkem1024-x448-chacha20`) in `PQEV1` wire format.
2. `PQEV2` chunked authenticated streaming envelope across suites (`0x0001..0x0004`).
3. Canonical policy digest & `SignedPolicyBundle` structure (`pqenv-signed-policy-v2`).

Synthetic test vectors ONLY; never use for real traffic. Uses the route-bound v2
policy API.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from pqenv.envelope import inspect_envelope, open_envelope, seal_envelope
from pqenv.keys import generate_encryption_keypair, generate_signing_keypair
from pqenv.policy import PeerPolicy
from pqenv.signed_policy import sign_policy_bundle, verify_policy_bundle
from pqenv.stream import inspect_stream, open_stream, seal_stream
from pqenv.suites import SUITE_BY_ID


def main() -> None:
    vectors: list[dict[str, object]] = []
    stream_vectors: list[dict[str, object]] = []
    plaintext = b"pq-sentinel-v2-synthetic-test-vector-payload"
    stream_payload = b"PQEV2-CHUNK-" * 600  # 7200 B (> 4096 B min chunk -> 2 chunks)
    context = "pqenv-v2-vector-channel"

    with TemporaryDirectory(prefix="pqenv_vec_v2_") as tmp_dir_raw:
        tmp_dir = Path(tmp_dir_raw)

        for spec in SUITE_BY_ID.values():
            sid = int(spec.suite_id)
            sender = generate_signing_keypair(spec)
            recipient = generate_encryption_keypair(spec)
            policy = PeerPolicy.default(policy_id=f"vec-v2-{sid:04x}")

            env = seal_envelope(
                plaintext,
                sender=sender,
                recipient=recipient.public,
                context=context,
                policy=policy,
            )
            recovered, info = open_envelope(
                env,
                recipient=recipient,
                sender=sender.public,
                expected_context=context,
                policy=policy,
            )
            assert recovered == plaintext
            inspected = inspect_envelope(env)
            assert inspected.total_bytes == info.total_bytes == len(env)

            vectors.append(
                {
                    "suite_id": f"0x{sid:04x}",
                    "suite_name": spec.name,
                    "aead": spec.aead,
                    "kdf_hash": spec.kdf_hash,
                    "sender_id": sender.key_id_hex,
                    "recipient_id": recipient.key_id_hex,
                    "sender_public": sender.public.to_dict(),
                    "recipient_public": recipient.public.to_dict(),
                    "sender_private_synthetic": sender.to_dict(),
                    "recipient_private_synthetic": recipient.to_dict(),
                    "context": context,
                    "plaintext_b64": base64.b64encode(plaintext).decode("ascii"),
                    "envelope_len": len(env),
                    "overhead_bytes": info.overhead_bytes,
                    "envelope_sha3_256": hashlib.sha3_256(env).hexdigest(),
                    "envelope_b64": base64.b64encode(env).decode("ascii"),
                }
            )

            in_file = tmp_dir / f"in_{sid:04x}.bin"
            env_file = tmp_dir / f"env_{sid:04x}.pqe2"
            out_file = tmp_dir / f"out_{sid:04x}.bin"
            in_file.write_bytes(stream_payload)
            s_info = seal_stream(
                in_file,
                env_file,
                sender=sender,
                recipient=recipient.public,
                context=context,
                msg_id=bytes.fromhex(f"aa{sid:02x}" * 8)[:16],
                issued_at=1_760_000_000,
                expires_at=0,
                chunk_size=4096,
                policy=policy,
            )
            insp_s = inspect_stream(env_file)
            assert insp_s.body_digest == s_info.body_digest
            open_info = open_stream(
                env_file,
                out_file,
                recipient=recipient,
                sender=sender.public,
                expected_context=context,
                policy=policy,
                now_utc=1_760_000_010,
            )
            assert out_file.read_bytes() == stream_payload
            assert open_info.chunk_count == 2

            stream_bytes = env_file.read_bytes()
            stream_vectors.append(
                {
                    "suite_id": f"0x{sid:04x}",
                    "suite_name": spec.name,
                    "chunk_size": 4096,
                    "chunk_count": s_info.chunk_count,
                    "plaintext_bytes": len(stream_payload),
                    "overhead_bytes": s_info.overhead_bytes,
                    "total_bytes": len(stream_bytes),
                    "header_hash_hex": s_info.header_hash.hex(),
                    "body_digest_hex": s_info.body_digest.hex(),
                    "stream_b64": base64.b64encode(stream_bytes).decode("ascii"),
                }
            )

        admin = generate_signing_keypair(SUITE_BY_ID[1].suite_id)
        root_policy = PeerPolicy.default("pq-sentinel-root-policy", required_context=context)
        bundle = sign_policy_bundle(
            root_policy,
            admin,
            route_id=root_policy.policy_id,
            issued_at=1_760_000_000,
            reason="Synthetic v2 policy bundle test vector",
        )
        verified_pol = verify_policy_bundle(
            bundle,
            admin.public,
            route_id=root_policy.policy_id,
            current_epoch=0,
        )
        assert verified_pol.canonical_policy_bytes() == root_policy.canonical_policy_bytes()

    out_path = Path(__file__).resolve().parent / "test_vectors_v2.json"
    doc = {
        "format": "pqenv-test-vectors-v2",
        "warning": "SYNTHETIC TEST VECTORS ONLY — DO NOT USE FOR PRODUCTION KEYS OR TRAFFIC",
        "pqev1_vectors": vectors,
        "pqev2_stream_vectors": stream_vectors,
        "signed_policy_vector": {
            "policy_sha3_256": root_policy.policy_hash_hex(),
            "admin_public": admin.public.to_dict(),
            "bundle": bundle.to_dict(),
        },
    }
    out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({len(vectors)} PQEV1 vectors, {len(stream_vectors)} PQEV2 vectors)")


if __name__ == "__main__":
    main()
