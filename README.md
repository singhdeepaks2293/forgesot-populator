# ForgeSoT Populator Adaptor — M1 (plan-only fixture)

Standalone adaptor that will populate ForgeSoT from molecule-new collected
data under strict governance (plan v3.1: Muse + Sonnet + Qwen4-Max + ChatGPT
AGREE WITH CHANGES; D1 batched baseline cap 20, D2 break-glass strict,
D3 low-risk lane rejected, Admin+L3 direct write, direct delete needs a
second person).

**M1 is plan-only on fixture JSON. It writes nothing.** There is no network,
HTTP, SSH, ForgeSoT client, or ticket code in this crate at all — zero-write
is by construction, and a test asserts no network deps/calls exist.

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
