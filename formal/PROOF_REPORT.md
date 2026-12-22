Status: beta 0.3.0b1 · Symbolic Tamarin results, not independently reviewed · Date of runs: 2026-12-21, updated 2026-12-22

# PQ-Sentinel / `pqenv` (PQ-Envelope): formal models and Tamarin results

> **Beta notice.** These are symbolic (Dolev-Yao) Tamarin results from one run set, produced by the
> project itself. They have not been independently reviewed and the protocol has not been externally
> audited. Read section 4 before relying on any result.

Every result below comes from a raw log in `formal/logs/`. Each log header has the model sha256,
the container name, the exact command, the lemma selection and start/end times. Anything without a
completed log is **PENDING**. Numbers from earlier drafts of this report that appear in no log were
removed.

## 1. Tool and method

- Image `infsec/tamarin-prover:latest`, `tamarin-prover --version`:
  `tamarin-prover 1.4.1, (C) David Basin, Cas Cremers, Jannik Dreier, Simon Meier, Ralf Sasse, Benedikt Schmidt, ETH Zurich 2010-2019`,
  `Git revision: d2e1c57311ce4ed0ef46d0372c4995b8fdc25323, branch: master`; Maude 2.7.1 (log banners).
- Command form (formal dir mounted read-only; `/work` is the formal directory, `<formal-dir>` is its
  path on the host):
  `docker run --rm --name <container-name> -e LC_ALL=C.UTF-8 -v "<formal-dir>:/work:ro" [--cpus=4] infsec/tamarin-prover:latest [+RTS -N4 -RTS] --prove[=<lemma>] /work/<file>.spthy`.
  Runs from 22:20 UTC on used `--cpus=4 +RTS -N4 -RTS`; this was 5 to 20 times faster than the
  default (all cores). Earlier runs have no CPU limit; the command line is in each log.
- **Per-lemma runs.** Most results come from `--prove=<lemma>` runs, one lemma per container.
  In such a run the earlier `[reuse]` lemmas are assumed, not proved. A per-lemma result is
  therefore only as good as the reuse lemmas before it. Section 3 states, per model, whether
  every `[reuse]` lemma was itself verified on the same sha256. It was for all three models.
- Wellformedness: every completed log below says "All well-formedness checks were successful" and
  has 0 `WARNING` lines.
- Partial deconstructions: Tamarin's batch mode does not print them. Probe: `tamarin-prover
  interactive` in the container, then read the theory overview (logs `formal/logs/*.pdcheck.log`).
  The probe was run for the hardened and suite-class models and NC9/NC10/NC11/NC15. All show
  `Raw sources (22 cases, deconstructions complete)` and `Refined sources (22 cases, deconstructions complete)`.
  Not probed: policy, queue, baseline files. The small probe script mounted at `/pd` in those logs
  is not part of this release; the method is described in each probe log header.
- 7-bit ASCII: all 19 `.spthy` files checked (no byte >= 0x80, no CR, no TAB), 0 violations
  (re-checked on the released files, section 2.1).

## 2. Model files (sha256 of the file each result belongs to)

The sha256 values in this table and in section 3 are those of the files the runs were made on.
The released files differ from them only in comments; see section 2.1.

| File | sha256 | Role |
|---|---|---|
| `pqenv_v2_hardened.spthy` | `0146c567d75710d850350a7a8622bac52b4af3f8023cbdb250163c281382de7f` | PQEV2 stream as implemented, hybrid suites |
| `pqenv_v2_suite_class.spthy` (new) | `51d4b42844e7c744db7a33239dd01e6cd248f7551a2e170e02e5bbe086e798ab` | hybrid vs PQ-only suite 0x0003, hybrid stripping |
| `nc9_no_chunk_count.spthy` | `6c1b581f707b83b0dd81651160c6ed874f89a9ef340f40961ffada6db95137c9` | redundancy probe (expected VERIFIED) |
| `nc10_no_revocation_check.spthy` (new) | `b592c96d6d9f21a9fe154cef4bed633737f95bf6aee1ad01c296789ebc92dd15` | NC for L6/L7 |
| `nc11_no_classical_sig_check.spthy` (new) | `7c3ec931ecffdba8b0ac97eef7957d2be9b20f2b7d72faa6cc7504af39da45ff` | NC for L10h |
| `nc15_no_final_flag_binding.spthy` (new) | `47f435d64db4da6e01910d1082210569ac38778b5bac5a86a493a6ecccbb9d2e` | NC for L3 |
| `signed_policy_v2.spthy` | `5370814e15b23d49139cd94466e76032a6d7c9ff1d1593f4d0abc8acd55836a5` | signed policy v2 + store apply (2026-12-22: added inductive `[reuse]` helper `helper_route_state_pins_admin` + `hide_lemma=helper_admin_sig_auth` on `L1a`; rules and security lemmas unchanged; supersedes `1144efac...` / released `abbbbaba...`) |
| `nc5_attacker_admin.spthy` | `874c84d07f0a215a724707fa14dbee20e0b622e42acf74fd3f2cce146922e961` | NC for L1a |
| `nc6_cross_route_replay.spthy` | `1ec2b344967821ce62dffd57f3602716f4b2a0336720fa442763a15ab7d6eb1f` | NC for L2 (double mutation, documented) |
| `nc8_same_epoch.spthy` | `51db4482cbe99932668f47450f799b0bef58295b833109853de98e4a3529a6c3` | NC for L3_step |
| `queue_outbox_v1.spthy` | `c6a4d24e9ae1b39a09b3874f27ce92d0c0fc8a0bdfad473c2721417beeb4b00c` | queue outbox/inbox/consumer (2026-12-22: added `[heuristic=C]` on `Q0f`; rules and all lemma statements unchanged; supersedes `d144f316...` / released `fdc26080...`) |
| `nc7_no_confirm_fence.spthy` | `16bc6bcb478e8a90dc7ea503dae5db8c8ee08dee774e3e0f13e93e43f0fda0ab` | NC for Q1/Q6 |
| `queue_outbox_v1_digest_reuse.spthy` (new) | `4816f059a16275c2b414e5de7efaf2d04fbf72d4e3299ec8877b9759b0ee1fb4` | digest-reuse variant; generated from an EARLIER queue revision (`28bc95c5...`), stale, not run |
| `pqenv_v1.spthy` | `28cfe964cbafb3eb898870078b42e78258c051aa64df33f806cea0bd1fdc21da` | baseline, unchanged, not re-run |
| `pqenv_v2.spthy` | `937f271ea57fcba6a177d7b132e9851428c4334058a478b6a54755bab8666f9f` | pre-hardening baseline, diverges from code, not re-run |
| `nc1`..`nc4` | unchanged (`0546f767...`, `0266cb2d...`, `0fc17c1c...`, `ba9f14a0...`) | baseline NCs, not re-run |

### 2.1 Released files (comment-only edit)

Before release, the comments of all 19 model files were rewritten to remove author attribution and
internal tracking ids; no other token was changed. Each released file was checked against the file
listed above in two ways: (A) with all `//` and `/* */` comments removed, the whitespace-separated
token streams are identical; (B) `tamarin-prover` (same image, no `--prove`) prints byte-identical
output for both files, with all well-formedness checks successful. Per-file details, including the
full old sha256 values for `nc1`..`nc4`: `formal/logs/scrub_equivalence.log`. Results in section 3
stay tied to the sha256 they were produced on.

- `pqenv_v2_hardened.spthy`: released sha256 `0a9fdb072986d4017b99de80b9ccd83c74313c6e8d08318e87b461e7ae6b6d0f`. This file differs from the proved file (`0146c567...`) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `pqenv_v2_suite_class.spthy`: released sha256 `1eb6be3a50e509bea9cb8fd78d60c8edd67ef8c7f16b4ba3e6d1bf7e91f4f468`. This file differs from the proved file (`51d4b428...`) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `nc9_no_chunk_count.spthy`: released sha256 `34bc5d9914f2ea9c8a2adeb38fb6156dcf936e42000904d1efefbf63cbae5c8b`. This file differs from the proved file (`6c1b581f...`) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `nc10_no_revocation_check.spthy`: released sha256 `bac0fed072e9f5c920937079223570a097b9dea851970d82ecfd258594b20c4a`. This file differs from the proved file (`b592c96d...`) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `nc11_no_classical_sig_check.spthy`: released sha256 `16d045093664d6f15d944fba4741eb1c974503cb03fd2dc4cb69608ff5f816cb`. This file differs from the proved file (`7c3ec931...`) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `nc15_no_final_flag_binding.spthy`: released sha256 `c0faa72d6c7cbdcebfb7318f9506c09ff91d59f61a188272fdf349ae31249a8a`. This file differs from the run file (`47f435d6...`, result PENDING) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `signed_policy_v2.spthy`: updated on 2026-12-22 to sha256 `5370814e15b23d49139cd94466e76032a6d7c9ff1d1593f4d0abc8acd55836a5` (added `[reuse, use_induction, hide_lemma=helper_admin_sig_auth]` helper `helper_route_state_pins_admin` and `[hide_lemma=helper_admin_sig_auth]` on `L1a_pinned_admin_identity`; all 11 lemmas re-proved in one `--prove` run on this exact sha256, section 3.4; previously `abbbbabae0cd6c4b79d77f312e8d23615b227a7bd81697bb5d9c1aca724d996f` comment-equivalent to `1144efac...`).
- `nc5_attacker_admin.spthy`: released sha256 `240fc98e252fd7a02de10782c816812c12e11d4481181b3a9b8057bcd2cfde1a`. This file differs from the proved file (`874c84d0...`) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `nc6_cross_route_replay.spthy`: released sha256 `7ede958f9a753202ff72dee3bb41214b416370ca88755adb72e45f05edc0820f`. This file differs from the proved file (`1ec2b344...`) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `nc8_same_epoch.spthy`: released sha256 `ae2c0e411fc0b9e6c0d58bf4d6742e2e9500c2ca9e49c00879b90c6b1b2d7c32`. This file differs from the proved file (`51db4482...`) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `queue_outbox_v1.spthy`: updated on 2026-12-22 to sha256 `c6a4d24e9ae1b39a09b3874f27ce92d0c0fc8a0bdfad473c2721417beeb4b00c` (added `[heuristic=C]` attribute on `Q0f_superseded_payload_admitted_reachable`; all 21 lemmas re-proved in one `--prove` run on this exact sha256, section 3.5; previously `fdc260803c256133ff9daad5ae153191b750b2a393dd5c8c046929f84bfd60a1` comment-equivalent to `d144f316...`).
- `nc7_no_confirm_fence.spthy`: released sha256 `d2cf1af0d475fb77775f1b5a4d7c46a4504c1cf03ab29386d0c67750787aae65`. This file differs from the proved file (`16bc6bcb...`) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `queue_outbox_v1_digest_reuse.spthy`: released sha256 `e01c837b23e00f27a4e409f1d079e7c220727dbd3018183715b95ba5b85c482b`. This file differs from the listed file (`4816f059...`, stale, not run) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `pqenv_v1.spthy`: released sha256 `f9788ac56fd0b4bf14242def7698b8bffc184e388577960a2bfbf2df478d9a9d`. This file differs from the listed file (`28cfe964...`, not re-run) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `pqenv_v2.spthy`: released sha256 `f775bae7ee3fa26cfaca4dc845a04e20b697b89e34854d0bae66bcb30d61e2b8`. This file differs from the listed file (`937f271e...`, not re-run) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `nc1_no_sender_id.spthy`: released sha256 `b326882e90a9ab5c8bdd1702854d8c08c9f1452204668aa9dac61ea1a59526e7`. This file differs from the listed file (`0546f767...`, not re-run) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `nc2_no_context.spthy`: released sha256 `8a78dd161a9cb534559d88cc5f16990d929fd648f8e240f2ee4d5ff9b9a62d9b`. This file differs from the listed file (`0266cb2d...`, not re-run) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `nc3_no_retire_check.spthy`: released sha256 `7a4adf144618ac59cdad14a46a237ea6f5d47d769b0f843d4e9a77bca879e4bc`. This file differs from the listed file (`0fc17c1c...`, not re-run) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).
- `nc4_no_replay_guard.spthy`: released sha256 `ac25b81298232f410616c170e0f648f91745a9b3e7bf988c6734b3554dcfe3f8`. This file differs from the listed file (`ba9f14a0...`, not re-run) only in comments; comment-stripped token streams are identical and Tamarin parses both to the same theory (check log: `formal/logs/scrub_equivalence.log`).

## 3. Results

### 3.1 `pqenv_v2_hardened.spthy` (sha256 `0146c567...`), per-lemma runs, 19 of 21 verified, 2 PENDING

All eight `[reuse]` helpers and `L1` (also `[reuse]`) are verified on this sha256, so no per-lemma result rests on an unproved assumption.

| Lemma | Kind | Result (verbatim from the log's summary) | Log (`formal/logs/pqenv_v2_hardened__<lemma>.log`) wall-clock |
|---|---|---|---|
| helper_sender_sk_pq_secrecy | AT | verified (4 steps) | 7 s |
| helper_sender_sk_cl_secrecy | AT | verified (4 steps) | 9 s |
| helper_recip_sk_pq_secrecy | AT | verified (4 steps) | 7 s |
| helper_recip_sk_cl_secrecy | AT | verified (4 steps) | 9 s |
| helper_pq_sig_origin | AT | verified (104 steps) | 17 s |
| helper_cl_sig_origin | AT | verified (180 steps) | 32 s |
| helper_sig_auth | AT | verified (8 steps) | 7 s |
| helper_aead_binds_parties | AT | verified (50 steps) | 15 s |
| L0a_reachable_one_chunk | ET | verified (27 steps) | 27 s |
| L0b_reachable_two_chunks | ET | verified (28 steps) | 33 s |
| L0c_post_facto_compromise_reachable | ET | verified (28 steps) | 46 s |
| L5s_retire_after_verify_reachable | ET | verified (20 steps) | 24 s |
| L6s_revoke_sender_after_verify_reachable | ET | verified (20 steps) | 350 s (no CPU limit) |
| L7s_revoke_recipient_after_verify_reachable | ET | verified (20 steps) | 372 s (no CPU limit) |
| L1_hybrid_confidentiality | AT | verified (44 steps) | 14 s |
| L2_whole_body_integrity | AT | verified (60 steps) | 13 s |
| L2b_anti_surreptitious_forwarding | AT | **PENDING**: not completed in 292 s (run1, `formal/logs/pqenv_v2_hardened__L2b_anti_surreptitious_forwarding.run1_stopped.log`) and 486 s (`formal/logs/pqenv_v2_hardened__L2b_anti_surreptitious_forwarding.log`); both stopped by container name at the time box | - |
| L3_chunk_position_binding | AT | **PENDING**: not completed in 196 s (run1, `formal/logs/pqenv_v2_hardened__L3_chunk_position_binding.run1_stopped.log`) and 690 s (`formal/logs/pqenv_v2_hardened__L3_chunk_position_binding.log`); stopped by name | - |
| L5_no_suite_resurrection_live | AT | verified (246 steps) | 20 s |
| L6_revoked_sender_key_rejected | AT | verified (246 steps) | 327 s (no CPU limit) |
| L7_revoked_recipient_key_rejected | AT | verified (246 steps) | 392 s (no CPU limit) |

Non-vacuous revocation lemmas. In an earlier draft the revocation rule took a public-name key id,
while every key id actually checked is a hash term, so no real key could ever be revoked and L6/L7
held trivially. The current model takes the revoked key id from the network, so real key ids can be
revoked, and the logs show the gap is closed: L6s/L7s show that a REAL sender/recipient key id (computed
from its generated keys) can be revoked after an honest, uncompromised stream was verified. L6/L7
show that no verification happens after the revocation. NC10 removes only the revocation
restriction and falsifies both (section 3.3).
Runs on the previous draft of this model (sha256 `bef19fab...`) are superseded; they are not results
for the current file and are not included in `formal/logs/`.

### 3.2 `pqenv_v2_suite_class.spthy` (sha256 `51d4b428...`), one ALL run, 12 of 12 verified

Log `formal/logs/pqenv_v2_suite_class.log`, start 2026-12-21T22:20:46Z, end 22:21:19Z, 33 s, EXIT_CODE=0:

```text
summary of summaries:

analyzed: /work/pqenv_v2_suite_class.spthy

  helper_sig_sk_pq_secrecy (all-traces): verified (5 steps)
  helper_sig_sk_cl_secrecy (all-traces): verified (4 steps)
  helper_kem_sk_pq_secrecy (all-traces): verified (5 steps)
  helper_kem_sk_cl_secrecy (all-traces): verified (4 steps)
  L0a_hybrid_reachable (exists-trace): verified (16 steps)
  L0b_pqonly_reachable (exists-trace): verified (14 steps)
  L0c_pq_key_reuse_reachable (exists-trace): verified (28 steps)
  L0d_pqonly_single_family_break_reachable (exists-trace): verified (14 steps)
  L1h_hybrid_confidentiality (all-traces): verified (30 steps)
  L1p_pqonly_confidentiality (all-traces): verified (11 steps)
  L10h_hybrid_auth_needs_both_families (all-traces): verified (94 steps)
  L10p_no_hybrid_stripping (all-traces): verified (31 steps)
```

L0d is a **reachability** result: for the PQ-only suite 0x0003 one PQ KEM break suffices. This is the documented property of 0x0003, so the "both families" statements are about hybrid suites only.

### 3.3 Negative controls for the stream and suite models

| Control | Mutation (only change vs positive model) | Expected | Result (verbatim) | Log, wall-clock |
|---|---|---|---|---|
| nc10_no_revocation_check | restriction `Enforce_Key_Not_Revoked` deleted | L6, L7 falsified | `L6_revoked_sender_key_rejected (all-traces): falsified - found trace (14 steps)`; `L7_revoked_recipient_key_rejected (all-traces): falsified - found trace (14 steps)` | `formal/logs/nc10_no_revocation_check.log`, 188 s |
| nc11_no_classical_sig_check | classical-signature `Eq` check removed from hybrid verify | L10h falsified | `L10h_hybrid_auth_needs_both_families (all-traces): falsified - found trace (11 steps)` | `formal/logs/nc11_no_classical_sig_check.log`, 14 s |
| nc15_no_final_flag_binding | is_final removed from per-chunk key and AEAD tuple | L3 falsified | **PENDING**: not completed in 2880 s (no CPU limit, `formal/logs/nc15_no_final_flag_binding.run1_stopped.log`) or in 1506 s (`--cpus=4`, timeout, `formal/logs/nc15_no_final_flag_binding.log`) | `formal/logs/nc15_no_final_flag_binding*.log` |
| nc9_no_chunk_count | count constant removed from `body_digest` | REDUNDANCY PROBE: L2 expected VERIFIED | all 6 lemmas verified, `L2_whole_body_integrity (all-traces): verified (60 steps)` | `formal/logs/nc9_no_chunk_count.log`, 39 s |

Verbatim NC9 block. It supports the design choice to derive the chunk count from the framing rather
than carry it explicitly: with framing-derived count and signed records, the explicit count adds no
integrity in this model.

```text
summary of summaries:

analyzed: /work/nc9_no_chunk_count.spthy

  helper_sender_sk_pq_secrecy (all-traces): verified (4 steps)
  helper_sender_sk_cl_secrecy (all-traces): verified (4 steps)
  helper_pq_sig_origin (all-traces): verified (104 steps)
  helper_cl_sig_origin (all-traces): verified (180 steps)
  helper_sig_auth (all-traces): verified (8 steps)
  L2_whole_body_integrity (all-traces): verified (60 steps)
```

Because NC15 is PENDING and L3 positive is PENDING, the is_final / truncation binding (L3) has **no** machine-checked result yet.

### 3.4 `signed_policy_v2.spthy` (sha256 `5370814e...`) and NC5/NC6/NC8

On 2026-12-22, a minimal inductive `[reuse]` helper (`helper_route_state_pins_admin [reuse, use_induction, hide_lemma=helper_admin_sig_auth]`) and `[hide_lemma=helper_admin_sig_auth]` on `L1a_pinned_admin_identity` were added without changing any protocol rule or security statement. All **11 of 11** lemmas were verified in a single `--prove` (ALL) run with 0 warnings:

Log `formal/logs/policy__signed_policy_v2__ALL_2026-12-22.log`, start `2026-12-22T12:17:52Z`, end `2026-12-22T12:17:55Z`, wall-clock **3 s**, `EXIT_CODE=0`:
Command: `docker run --rm --name tam_b4_sp_all2 -e LC_ALL=C.UTF-8 -v "<formal-dir>:/work:ro" --cpus=4 infsec/tamarin-prover:latest +RTS -N4 -RTS --prove /work/signed_policy_v2.spthy`

```text
summary of summaries:

analyzed: /work/signed_policy_v2.spthy

  helper_admin_sk_pq_secrecy (all-traces): verified (4 steps)
  helper_admin_sk_cl_secrecy (all-traces): verified (4 steps)
  helper_admin_sig_auth (all-traces): verified (11 steps)
  helper_route_state_pins_admin (all-traces): verified (31 steps)
  L0a_reachable (exists-trace): verified (11 steps)
  L0b_two_updates_reachable (exists-trace): verified (19 steps)
  L1a_pinned_admin_identity (all-traces): verified (2 steps)
  L1b_policy_content_authentic (all-traces): verified (5 steps)
  L2_route_binding (all-traces): verified (12 steps)
  L3_step_epoch_strictly_increasing (all-traces): verified (2 steps)
  L4_policy_id_continuity (all-traces): verified (11 steps)
```

Negative controls (from 2026-12-21 per-lemma logs `formal/logs/policy__<model>__<lemma>.log`; rules unchanged):

| Model / Lemma | Kind | Result | Wall-clock |
|---|---|---|---|
| `L3_step_epoch_strictly_increasing` note | AT | verified (2 steps). This is a **step property that restates the restriction `Epoch_Strictly_Greater`**: global epoch monotonicity is NOT proved. | (in 3 s ALL run) |
| nc5_attacker_admin: L1a | AT | falsified - found trace (7 steps), as intended | 4 s |
| nc6_cross_route_replay: L2_route_binding | AT | falsified - found trace (7 steps), as intended (double mutation) | 5 s |
| nc8_same_epoch: L3_step_epoch_strictly_increasing | AT | falsified - found trace (7 steps), as intended | 4 s |

`L1a_pinned_admin_identity` is now closed on both sides: verified (2 steps) on `signed_policy_v2.spthy` (sha256 `5370814e...`) and falsified (7 steps) on `nc5_attacker_admin.spthy`.

### 3.5 `queue_outbox_v1.spthy` (sha256 `c6a4d24e...`) and NC7

On 2026-12-22, the per-lemma search heuristic `[heuristic=C]` was added to `Q0f_superseded_payload_admitted_reachable` (no protocol rules and no lemma statements changed). All **21 of 21** lemmas (5 of 5 safety lemmas and 16 of 16 exists-trace lemmas) were verified in a single `--prove` (ALL) run with 0 warnings (the standalone `Q0f` check also completed in 14 s, `formal/logs/queue_v2__Q0f_superseded_payload_admitted_reachable__2026-12-22.log`):

Log `formal/logs/queue_v2__ALL_2026-12-22.log`, start `2026-12-22T12:26:51Z`, end `2026-12-22T12:28:06Z`, wall-clock **75 s**, `EXIT_CODE=0`:
Command: `docker run --rm --name tam_b4_q_all -e LC_ALL=C.UTF-8 -v "<formal-dir>:/work:ro" --cpus=4 infsec/tamarin-prover:latest +RTS -N4 -RTS --prove /work/queue_outbox_v1.spthy`

```text
summary of summaries:

analyzed: /work/queue_outbox_v1.spthy

  Q0a_reachable (exists-trace): verified (13 steps)
  Q0b_reissue_then_confirm_reachable (exists-trace): verified (16 steps)
  Q0c_replay_path_confirms_reachable (exists-trace): verified (20 steps)
  Q0d_ack_duplicate_unresolved_reachable (exists-trace): verified (16 steps)
  Q0e_ack_stale_in_inbox_reachable (exists-trace): verified (15 steps)
  Q0f_superseded_payload_admitted_reachable (exists-trace): verified (31 steps)
  Q0f2_superseded_admitted_minimal_reachable (exists-trace): verified (14 steps)
  Q0g_two_digests_of_one_msg_admitted_reachable (exists-trace): verified (15 steps)
  Q0h_duplicate_safe_reachable (exists-trace): verified (18 steps)
  Q0i_replay_duplicate_unresolved_reachable (exists-trace): verified (12 steps)
  Q0j_admit_idempotent_reachable (exists-trace): verified (9 steps)
  Q0k_confirm_failed_reachable (exists-trace): verified (13 steps)
  Q0l_rejected_stale_reachable (exists-trace): verified (11 steps)
  Q0m_rejected_unknown_reachable (exists-trace): verified (2 steps)
  Q0n_mark_unresolved_from_pending_reachable (exists-trace): verified (7 steps)
  Q0o_operator_confirm_reachable (exists-trace): verified (6 steps)
  Q1_confirm_requires_publish (all-traces): verified (28 steps)
  Q2_no_confirm_after_supersede (all-traces): verified (654 steps)
  Q5_admitted_digest_was_published (all-traces): verified (14 steps)
  Q5b_superseded_admission_never_confirmed (all-traces): verified (646 steps)
  Q6_consumer_confirms_only_inbox_digests (all-traces): verified (6 steps)
```

Negative control NC7 (from 2026-12-21 per-lemma logs `formal/logs/nc7_v2__<lemma>.log`; rules unchanged):
- `nc7: Q1_confirm_requires_publish`: `falsified - found trace (4 steps)`, as intended (3 s)
- `nc7: Q6_consumer_confirms_only_inbox_digests`: `falsified - found trace (16 steps)`, as intended (16 s)
- Note on `Q6_consumer_confirms_only_inbox_digests`: its replay branch follows from restriction `Inbox_Lookup`.

The old claim "stale frame never admitted" is **not** made: both `Q0f` (31 steps) and the minimal `Q0f2` (14 steps) show a superseded payload can be admitted (labelled ADMITTED_UNRESOLVED); `Q5b` (646 steps) says it is never confirmed. Logs from an earlier queue revision (sha256 `28bc95c5...` / `89186fea...`) are superseded and are not included in `formal/logs/`.

### 3.6 Not re-run for this release

`pqenv_v1.spthy`, `pqenv_v2.spthy`, `nc1`..`nc4` (unchanged; their earlier results are not part of this log set and are not claimed here). `pqenv_v2.spthy` models a per-chunk-KEM wire that the code does not implement and PQEV2 admission lemmas for a path that is unimplemented (fail-closed). `queue_outbox_v1_digest_reuse.spthy` is stale (see section 2).

## 4. What was machine-checked, against which adversary, and what is abstracted

- **Adversary:** Dolev-Yao network; reveal of any long-term key; global break of each primitive family (classical KEM, PQ KEM, classical signature, PQ signature) as separate events; attacker-controlled revocation/retirement inputs; attacker-chosen public header fields.
- **Abstractions:** ideal KEM binding (no weak-binding ML-KEM model); per-chunk nonce/AAD modelled as a per-chunk key over `(k_base, idx, is_final)` with the header hash inside the encryption; streams of 1 or 2 chunks only; no clock comparison (expiry/issued_at); no archive_read mode, parser byte bounds, `.pqtmp` writes, seal-side policy; PQEV2 admission not modelled (unimplemented in code); no cross-protocol model between PQEV1, PQEV2 and policy signing under the same keys; domain strings are symbolic constants (distinctness, not byte equality). Queue: reads may return any earlier-written row state; database uniqueness (inbox and outbox keys) is an assumption (`OnlyOnce`); consumer C-UNRES is subsumed by the operator mark-unresolved rules; no liveness. Policy: global epoch monotonicity not proved; tombstone subset checks, admin-key revocation, clock checks not modelled.
- **Not claimed:** computational security, side channels, implementation correctness, forward secrecy against static-key theft, metadata privacy. All models were written and run within the project. There has been no independent review of the models or the results, and no external security audit.

## 5. Open work

Commands (PowerShell or Git Bash; give each container its own `--name`; `<formal-dir>` is the
host path of this directory):
`docker run --rm --name <container-name> -e LC_ALL=C.UTF-8 -v "<formal-dir>:/work:ro" --cpus=4 infsec/tamarin-prover:latest +RTS -N4 -RTS --prove=<lemma> /work/<file>.spthy`

1. `pqenv_v2_hardened.spthy` `--prove=L3_chunk_position_binding` and `--prove=L2b_anti_surreptitious_forwarding` (still PENDING). Each stalled in default heuristics because Tamarin solves `!KU(sign_pq(...))`, `!KU(sign_cl(...))`, and secondary chunk ciphertexts before discharging the disjunction produced by `L1_hybrid_confidentiality` / `helper_aead_binds_*`. Any change outside comments invalidates the section 3.1 and 3.3 runs; a comment-only change alters the sha256 and needs the section 2.1 equivalence check.
2. `nc15_no_final_flag_binding.spthy` `--prove` (ALL, still PENDING): did not finish in 48 or 25 minutes; Tamarin enters the `Sender_Seal_Stream_1` + `Recipient_Open_Stream_2` branch before reaching the `Sender_Seal_Stream_2` + `Recipient_Open_Stream_1` truncation counterexample.
3. Regenerate `queue_outbox_v1_digest_reuse.spthy` from the current queue model and run Q1/Q5/Q6 (digest-reuse scenario).
4. Re-run the baseline files (`pqenv_v1`, `pqenv_v2`, `nc1`..`nc4`) into this log set.
5. Partial-deconstruction probe for the policy and queue models.
6. Known modelling gaps not addressed here: a weak-binding KEM model; the v1-to-v2 policy lift (no v1 signing rule is modelled); cross-protocol key use between PQEV1, PQEV2 and policy signing; a PQEV1 admission model; revocation, archive mode and required_context in the v1 model.

## 6. Log set

`formal/logs/` holds 77 raw run logs plus `scrub_equivalence.log` (78 files total): the 74 raw run logs from 2026-12-21 (including the stopped and timed-out runs behind each PENDING entry, the partial-deconstruction probes `*.pdcheck.log`, and the queue/NC7 wellformedness runs) plus 3 new raw run logs from 2026-12-22 (`policy__signed_policy_v2__ALL_2026-12-22.log`, `queue_v2__Q0f_superseded_payload_admitted_reachable__2026-12-22.log`, and `queue_v2__ALL_2026-12-22.log`). Superseded runs from earlier model drafts are not included. `scrub_equivalence.log` is the comment-only equivalence check of section 2.1 (written after the 2026-12-21 runs; not a proof run).

The 74 run logs were edited after the runs in exactly these ways, and in no other:

1. **Path placeholders.** Host paths were replaced: the formal directory with `<formal-dir>`, and
   one other local scratch path with `<local-path>`. In the six probe logs the scratch
   subdirectory name in the probe mount was replaced too, giving `-v "<local-path>\run\pd:/pd:ro"`.
2. **Header neutralization.** The first header line of each log (the runner's attribution) was
   replaced by a neutral line of the form `Run set 2026-12-21 (<runner>) - raw Tamarin log, ...`
   (or `... - partial-deconstruction probe, ...`); in 25 queue logs the run-script name in that line
   was replaced by "the queue run script".
3. **Container-name prefix.** Three runner-specific container-name prefixes of the form
   `tam_<runner-label>_` were replaced by `tam_` everywhere in the logs (148 occurrences, all in
   the `container:` and `command:` header lines). Container names have no meaning for the results.

Tool output is otherwise unchanged. A line-by-line comparison with the pre-edit copies shows that
only the first line and the `container:` and `command:` lines of each log differ; every other line
(including `model_sha256`, start/end times, all Tamarin output, summaries, step counts,
`wall_clock_s`, `EXIT_CODE` and `run_status`) is byte-identical.
