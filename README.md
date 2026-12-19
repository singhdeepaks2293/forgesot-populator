# ForgeSoT Populator Adaptor — M1 plan-only + M2 lab sync + M3 schedule/handoff

Standalone adaptor that will populate ForgeSoT from molecule-new collected
data under strict governance (plan v3.1: Muse + Sonnet + Qwen4-Max + ChatGPT
AGREE WITH CHANGES; D1 batched baseline cap 20, D2 break-glass strict,
D3 low-risk lane rejected, Admin+L3 direct write, direct delete needs a
second person).

**M1 plan mode is plan-only on fixture JSON. It writes nothing** (M2 lab
sync below is the separate, ticket-gated write path). In M1 mode there is
no network, HTTP, SSH, ForgeSoT client, or ticket call — zero-write is by
construction for that mode.

## What M1 does

Input: fixture molecule-new export JSON + fixture ForgeSoT intended JSON +
mapping config (location/role/namespace/vlan-group, never invented).

Output: immutable plan snapshot (JSON + human report) classifying every
difference: baseline-create, documented-not-observed (neutral label, push is
a suggestion, never auto-queued), undocumented, conflict, re-parenting
(removal+create), quarantine (duplicate serial / identity mismatch),
identity-rebind, emergency-unreconciled, unknown (unobserved capability —
never absent/drift), no-op, direct-delete blocked/allowed (second-person).

Rules in code:
- Field semantics matrix: intent-writable / identity-fact /
  operational-never (negotiated speed, oper status, effective MTU) /
  derived-virtual (HSRP VIP/VMAC, DHCP, link-local) / unknown-quarantine.
  Operational and virtual values never become intended state.
- Canonicalization (versioned): Gi↔GigabitEthernet aliases, FQDN/short
  hostname, VLAN set/range, default-vs-explicit MTU (no phantom drift).
- Per-field observability: failed/truncated/unobserved = UNKNOWN.
- Two hashes: evidence hash (integrity) vs approval materiality hash
  (canonical intent projection, volatile excluded, direction inside hash);
  identical recollection keeps materiality. Batch voiding is per line item.
- Redaction: secret-looking strings never echoed in plan/report.

## Replicate (simple steps)

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cd ~/workspace/forgesot-populator
cargo test
cargo run -- plan --observed fixtures/observed.json \
  --intended fixtures/intended.json --mapping fixtures/mapping.json \
  --out /tmp/plan.json --report /tmp/report.txt
cargo run -- plan --observed fixtures/noop-observed.json \
  --intended fixtures/noop-intended.json --mapping fixtures/mapping.json
cargo run -- semantics
```

Malformed input exits non-zero and creates no output file (inputs are parsed
before any output is opened).

## Verified vs not verified

Verified (fixture only): classification, canonicalization, semantics matrix,
observability/UNKNOWN, two-hash materiality, per-line batch voiding,
second-person direct-delete model + conditional restore model, zero-write
(no network code/deps; CLI creates only the report files you name),
second-run no-op, adversarial fixtures in `tests/m1.rs`.

NOT verified / not in M1: live molecule-new export contract, live ForgeSoT
API, itsm-bridge tickets, SSH/host-key identity, authenticated manifest,
atomic server-side authorization, journal, GUI, scheduling. Those are M2+
gates, each needing separate owner say-so. No deploy, no push, no device
contact in M1. Packet capture N/A: M1 opens no network sockets.

Owner: Deepak Singh. Contributor: Muse.

## M2 lab sync (ticket-gated create-only)

Manual baseline (single or D1 batch cap 20, per-device atomic) into a lab
ForgeSoT, only after explicit ticket raise + approval. Adaptor token:
view/add (+change on device only for primary-IP PATCH), never delete.
Gate is adaptor-side (ForgeSoT has RBAC grants but no approval-capability
verification — known gap, see CAPTURE-LOG.md). Ticket provider: fixture
file in lab; itsm-bridge HTTP provider code path exists, not live-verified.

```bash
export POPULATOR_SOT_TOKEN=<adaptor token from vault/env, never in code>
# 1. raise (explicit human action; never auto-raised)
cargo run -- raise-ticket --observed fixtures/m2-observed.json \
  --mapping fixtures/m2-mapping.json --sot-url http://127.0.0.1:18099 \
  --ticket-file evidence/tickets.json --ticket-id CHG-LAB-1 \
  --raiser operator-asha --journal evidence/journal.jsonl
# 2. approver decides (fixture simulates ITSM; live = itsm-bridge)
cargo run -- ticket-decide --ticket-file evidence/tickets.json \
  --ticket-id CHG-LAB-1 --approver l3-priya --state approved \
  --journal evidence/journal.jsonl
# 3. sync create-only; second run with a fresh ticket creates 0
cargo run -- sync --observed fixtures/m2-observed.json \
  --mapping fixtures/m2-mapping.json --sot-url http://127.0.0.1:18099 \
  --ticket-file evidence/tickets.json --ticket-id CHG-LAB-1 \
  --raiser operator-asha --apply-user operator-asha \
  --journal evidence/journal.jsonl
cargo run -- journal-verify --journal evidence/journal.jsonl
# full lab proof (starts local ForgeSoT, seeds, syncs, negatives, proxy capture)
python3 scripts/e2e_m2.py
```

Replication in simple words: start ForgeSoT on your computer with a test
database, make the location/role/VLAN-group it should use, make a weak
adaptor user who can add but never delete, raise a ticket, get another
person to approve it, then run sync. Run sync again with a new ticket:
nothing new is created. Try syncing with a rejected ticket: it refuses
before writing anything. Every step is written in the journal file, and
each journal line is chained to the previous one so edits are detected.

M2 verified live (local lab ForgeSoT in VM): create-only sync of
manufacturer/platform/software/device-type/device/interfaces/VLANs/VRF/
prefixes/IPs/assignments/primary-IP/provenance, second-run no-op,
negative authz (pending/rejected/cancelled/unknown/forged/expired/hash/
replay/self-approval), adaptor DELETE/PATCH 403, direct-delete
second-person + conditional restore, template-instantiation and
primary-IP contract findings. Evidence: `evidence/`, `CAPTURE-LOG.md`.

M2 NOT verified: live itsm-bridge/ServiceNow ticket flow, live
molecule-new export, SSH host-key identity against a real device,
ForgeSoT server-side capability verification (does not exist yet),
true packet capture (CAP_NET_RAW dropped in this VM; proxy wire summary
instead), TLS client, GUI/scheduling (M3/M4). No prod, no device write.

## M3 scheduled diff + ForgeCTM handoff

Scheduled cycles refresh diff/conflicts automatically and do nothing else:
no ForgeSoT write, no ticket raised, no baseline, no ForgeCTM execution, no
device SSH. Items are detected locally ("detected — no ticket, awaiting
your decision"), deduplicated by device+object+class+direction, aged per
cycle, snapshotted immutably per cycle. Snooze expires and is audited;
security items (mgmt/VLAN/VRF/emergency/re-parenting) cannot be snoozed.
Flapping escalates. Rejected items stay locked with re-raise cooldown +
new justification. Stale = "last observed" local metadata only.

Undocumented/conflict sync stays locked until a human hits raise-ticket
(explicit CLI action) and ITSM approves; evidence updates on the same
ticket, material change voids approval. Emergency-unreconciled items get
no ForgeCTM rollback handoff and retro ticket stays mandatory even if a
direct write reconciles them (flagged, not closed).

ForgeCTM handoff: human-confirmed documented-not-observed items only,
provenance class visible, hash/direction/plan pinned, never auto-queued.
ForgeCTM has no external drift intake route (push plans accept
render|remediation only), so delivery verifies the CTM device and requests
an advisory remediation plan; push-plan creation, SoD approval and
RunForge execution remain ForgeCTM operator actions. Adaptor never pushes.

Cables are proposal-first: both-ends CDP/LLDP + known neighbour + fresh
evidence = proposal; unknown neighbour parked, stale/one-sided parked with
spoof warning, cable move = removal+create. Nothing auto-created.

```bash
# one scheduled cycle (intended from fixture, or GET-only from lab ForgeSoT)
cargo run -- cycle --observed fixtures/m3-observed.json \
  --intended fixtures/m3-intended.json --mapping fixtures/mapping.json \
  --state evidence/m3-state.json --snapshot-dir evidence/m3-snapshots
# daemon-style: interval + bounded cycles (cron/systemd can call `cycle` too)
cargo run -- schedule --interval-secs 3600 --cycles 1 \
  --observed fixtures/m3-observed.json --intended fixtures/m3-intended.json \
  --mapping fixtures/mapping.json --state evidence/m3-state.json
cargo run -- cables --observed fixtures/m3-observed.json --intended fixtures/m3-intended.json
# full lab proof: view-only ForgeSoT cycle (proxy GET-only) + ForgeCTM handoff
python3 scripts/e2e_m3.py
```

Replication in simple words: every cycle the adaptor only looks and writes
a local report. It cannot change ForgeSoT, cannot raise a ticket, cannot
push to a device. A human decides each item: raise ticket to accept the
device change into ForgeSoT, or confirm drift handoff to ForgeCTM, which
then runs its own approval before any push.

M3 verified live (local lab): E2E 12/12 — view-only scheduler token
(write 403), cycle wire GET-only through recording proxy, dedup/ageing,
immutable snapshots, ticket lock/unlock, ForgeCTM lab login/device/
advisory remediation plan, zero push plans created by adaptor.
Unit: cargo 34/34 (M1 17 + M2 7 + M3 10).

M3 NOT verified: live molecule-new scheduled export, live itsm-bridge,
ForgeCTM external drift intake (route does not exist), cable creation,
true packet capture (proxy fallback, see CAPTURE-LOG), GUI (M4).
No prod, no device write, no GitHub push without owner say-so.
