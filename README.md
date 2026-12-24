# ForgeSoT Populator Adaptor — M1 plan + M2 lab sync + M3 schedule/handoff + M4 GUI/ops + M6 SSO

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

## M4 GUI + operations

One binary, `serve` (GUI + API) or `serve --no-ui` (API only, GUI 404).
GUI is a pure API client; every route enforces auth/RBAC server-side
(Bearer token, only SHA-256 hashes in the users file). Roles FINAL:
Admin/SoT Owner AND L3 Engineer direct write/delete (delete needs a
second-person Admin/L3 confirmer who AUTHENTICATES with their own
credential — `confirmer_token` break-glass/OIDC JWT,
`X-Confirmer-Authorization` header, or `confirmer_session` SSO session,
verified server-side, distinct from the requester; a name-only
confirmer is rejected, and both identities are journaled. CLI
direct-delete likewise requires `--users` plus requester/confirmer
tokens via env (`POPULATOR_REQUESTER_TOKEN`/`POPULATOR_CONFIRMER_TOKEN`)
or stdin, never argv);
L2/L1/Operator approval-only; Viewer read-only; adaptor service account
neither direct write nor delete (read only in GUI/API).

Screens: Dashboard (status + adapter health), Manual Run (manual only,
never scheduled, plan-only), Schedule (Diff/Conflicts only — server
refuses auto run/apply/ticket/baseline config), Diff (neutral
"documented, not observed"), Conflicts & Tickets (explicit
Approve & Raise Ticket with confirm; sync locked till approved),
Apply Queues (Adaptor Sync vs ForgeCTM Push, human direction,
handoff human-confirmed, never auto-queued), Baseline (enumerated
serials, D1 cap 20, no selectors), Cables (proposal-first),
Journal/Audit (hash-chain verify), Governance erosion (% direct vs
ticket-approved, emergency unreconciled age, snooze, stale approvals,
rejected-locked, voided approvals, flap escalation).

API: full OpenAPI at `GET /api/openapi.json` (24 paths). Actions wire
to real M1-M3 core state files: manual run = M1 plan, cycle = M3
scheduled-cycle function (read/plan only), raise/snooze/rejected/
sync-check = M3+M2 gate, handoff = M3 payload, baseline = M1 plan
filtered to enumerated serials, journal = M2 hash chain.

Honest labels: molecule-new observed = fixture file (not connected),
itsm-bridge = fixture ticket file (NOT live ITSM; decide endpoint
simulates approver, Admin/L3 only, no self-approval), ForgeSoT write
not configured in M4 lab (authorized direct write/delete returns 503,
no write performed; create-only sync remains M2 lab CLI path),
ForgeCTM not configured (handoff payload only, delivered=false;
ForgeCTM still has no external drift intake route). No button bypasses
ticket approval, human direction, or ForgeCTM SoD. Adaptor never pushes.

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cd ~/workspace/forgesot-populator
cargo test
# make a users file (tokens generated by you; store only hashes here,
# keep real tokens in your vault, never commit them)
python3 - <<'PY'
import hashlib, json, secrets
users=[]
for name, role in [("admin-a","admin"),("l3-priya","l3"),("op-asha","operator"),
                   ("view-vic","viewer"),("svc-adaptor","adaptor")]:
    tok = secrets.token_urlsafe(24)
    print(name, role, tok)  # copy into vault now; not stored in file
    users.append({"username": name, "role": role,
                  "token_sha256": hashlib.sha256(tok.encode()).hexdigest()})
open("/tmp/pop-users.json","w").write(json.dumps({"users": users}))
PY
cargo run -- serve --bind 127.0.0.1:8642 --users /tmp/pop-users.json
# open http://127.0.0.1:8642 , paste a token, sign in
cargo run -- serve --no-ui --bind 127.0.0.1:8643 --users /tmp/pop-users.json
curl -s http://127.0.0.1:8643/api/openapi.json
python3 scripts/e2e_m4.py   # full lab proof, 39 checks
```

Replication in simple words: start the one program, open the page,
paste your token. Viewer can only look. Operator can run a plan, raise
a ticket (only after pressing Approve & Raise Ticket and confirming),
and confirm drift handoff — but cannot write ForgeSoT directly and
cannot approve tickets. Only Admin/L3 can direct-write, and delete
needs a second Admin/L3 person. The schedule can only refresh diff
and conflicts; it can never apply, raise tickets, or baseline.

M4 verified live (local lab): cargo 40/40 (M1 17 + M2 7 + M3 10 + M4 6),
E2E 39/39 — GUI 200 all screens, --no-ui GUI 404 + API works, unauth/
bad token 401, role-matrix 403 negatives (viewer/adaptor/operator/L1/L2),
manual run plan-only, cycle tickets unchanged + zero-write, schedule
auto-ticket refused, explicit raise + lock/unlock, two queues, handoff
confirm, baseline cap, direct-delete second-person, cables, journal
verify, governance. GUI evidence `evidence/m4-gui.html` (no headless
browser in VM, so HTML evidence, no screenshot claimed); wire log in
`evidence/m4-e2e-summary.json` (HTTP client log, NOT packet capture).

M4 NOT verified: live molecule-new, live itsm-bridge/ServiceNow,
ForgeSoT server-side capability verification (still the main prod
gap), GUI-driven SoT sync/direct write (not configured, 503), ForgeCTM
delivery from GUI, TLS, SSO/OIDC, true packet capture. No prod, no
device write, no GitHub push/deploy without owner say-so.

## M6 SSO — Molecule OIDC relying party

Molecule is the identity provider (OIDC, ES256); this adaptor is a
relying party only. GUI gets **Login with Molecule**; the local
break-glass token login (M4 users file) works with or without SSO
configured (one rename only — see the admin collision migration
below).

Contract (env only, secret by reference, never logged/committed):

```bash
export MOLECULE_OIDC_ISSUER=http://<molecule-host>:<port>
export MOLECULE_OIDC_CLIENT_ID=forgesot-populator   # default if unset
export MOLECULE_OIDC_CLIENT_SECRET=<from vault>
export MOLECULE_OIDC_REDIRECT_URI=http://<populator-host>:8642/auth/oidc/callback
cargo run -- serve --bind 0.0.0.0:8642 --users /tmp/pop-users.json
```

Partial config (some but not all required vars) refuses to start —
SSO never silently disables itself. No vars = break-glass only, and
`/auth/oidc/login` answers 503 saying so.

Flow: `GET /auth/oidc/login` redirects to the provider
authorization endpoint (discovery document) with `state`, `nonce`,
and PKCE S256; state is also bound to an HttpOnly cookie.
`GET /auth/oidc/callback` checks state (single-use) + cookie,
exchanges the code at the token endpoint with the PKCE verifier,
and verifies the id_token against the provider JWKS: ES256 only,
`kid` lookup with one forced JWKS refresh on unknown kid (key
rotation), `iss` exact, `aud`/`azp` = client id, `exp`/`nbf`/`iat`
with 60s clock skew, `nonce` match, `sub` required. Success creates
a server-side session (random token, only its SHA-256 stored,
HttpOnly SameSite=Lax cookie, 8h). `POST /auth/logout` /
`GET /auth/oidc/logout` clear the session server-side and redirect
to the provider end-session endpoint when advertised.

Roles: the `roles` claim (array; `role` string and `groups` also
read; `forgesot-populator:<role>` prefix accepted) maps onto the
FINAL M4 matrix — admin/l3 direct (delete second-person; confirmer
must authenticate — break-glass token, OIDC JWT, or own SSO session —
and may be a shadow SSO user), l2/l1/operator approval-only, viewer
read-only. Highest recognized role wins; `adaptor` is never granted
via OIDC; no recognized role = no access. Shadow users are created
on first login/Bearer use keyed by `sub`, and every later
login/Bearer syncs the role — a downgrade (or role removal)
immediately applies to live sessions. API clients may send the OIDC
token as `Authorization: Bearer <JWT>`; it is verified the same way
(no nonce) and the same RBAC/approve gates apply. `/api/me` reports
`auth_source`: `break-glass` | `oidc-session` | `oidc-bearer`;
`/api/status` reports the `sso` block.

Admin name collision migration: Molecule's own admin user arrives
over OIDC as preferred_username `admin` with role `admin`, so the
local break-glass account must not also be called `admin` — audit
attribution, no-self-approval and direct-delete second-person checks
compare usernames, and two different people must never compare
equal. On startup `load_users` renames a local users-file account
with username `admin` AND role `admin` (only that exact pair) to
`breakglass-admin`, preserving its `token_sha256`, role and every
other JSON field (unknown top-level and per-user fields included).
The same token keeps working; `/api/me` reports
`breakglass-admin` / `admin` / `break-glass` for it, while the
Molecule OIDC admin is a separate shadow user reporting
`admin` / `admin` / `oidc-session` (login) or `oidc-bearer` (API
JWT), and the two can second-person-confirm each other's deletes by
presenting their own credential as confirmer (name-only never counts).
The rename always applies in memory and is persisted back to the
users file best-effort: on a read-only secret mount the write fails,
serve warns and continues, and the migration re-applies on every
start until the file is updated. Already-migrated files are left
untouched (idempotent). If `breakglass-admin` already exists as a
different account, startup fails loudly with the file unchanged —
accounts are never merged or dropped to make the rename fit;
rename/remove one manually.

Replication in simple words: set the four env vars, start the
program, open the page, press **Login with Molecule**. You sign in
on Molecule, come back, and the page knows your name and role.
Viewer can still only look, operator still cannot approve or write
directly, delete still needs a second Admin/L3 person. If Molecule
later lowers your role, your open session drops to the lower role
immediately. The old token login still works as break-glass — if
that local account was called `admin`, it now signs in as
`breakglass-admin` with the same token, and Molecule's `admin`
stays a different person.

M6 verified locally (fake OIDC provider, no real Molecule yet):
cargo 53/53 (lib 1 + M1 17 + M2 7 + M3 10 + M4 6 + M6 12), M4 E2E
39/39 unchanged, live HTTP smoke against a fake ES256 IdP (login
302 + PKCE, callback session, viewer run 403, Bearer JWT,
break-glass, logout). Tests cover role mapping incl. l1/l2,
expired/wrong-aud/wrong-iss/bad-nonce/alg-confusion/tampered
tokens, state replay + cookie mismatch, downgrade + revoke sync,
break-glass with/without SSO, partial-config refusal, and the
admin collision migration (persisted with hash/unknown fields
preserved + idempotent, only `admin`+`admin` renamed, existing
`breakglass-admin` conflict refused with file untouched,
read-only users file warns and continues in memory, OIDC `admin`
vs local `breakglass-admin` as separate accounts incl.
second-person delete).

M6 NOT verified / gaps: live Molecule issuer (contract assumed:
discovery + JWKS + `roles` claim in id_token/access token, scope
`openid profile`, no userinfo call), https issuer (no TLS client in
this binary yet — http lab/LAN only, same TLS gap as M2/M3; https
config is refused loudly, not silently downgraded), refresh tokens
(session is fixed 8h), RP-initiated logout `id_token_hint`. No
commit/push/deploy in M6 build; no prod, no device write.
