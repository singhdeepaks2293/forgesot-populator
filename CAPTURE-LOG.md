# CAPTURE-LOG — ForgeSoT Populator M2 lab sync (2026-12-19)

## Symptom / question
Prove from the wire what M2 sync actually sends to lab ForgeSoT: create-only
POSTs, primary-IP PATCH, negative-authz 403s, and that denied tickets send
no writes. Packet capture first, per standing rule.

## Capture attempt evidence
- `tcpdump`/`tshark`: not installed in this VM; `apt-get install tcpdump`
  -> "Unable to locate package".
- AF_PACKET raw socket (`scripts/capture_lo.py`, root): `PermissionError:
  Operation not permitted`. `capsh --print`: CAP_NET_RAW and CAP_NET_ADMIN
  dropped from the bounding set in this VM. Real packet capture is
  impossible here; on the owner's server (tcpdump available) re-run with
  `tcpdump -i lo -w m2.pcap port 18099` for a true pcap. NOT done yet.

## Fallback wire evidence (honest label)
Recording HTTP proxy between adaptor and ForgeSoT
(`scripts/proxy_capture.py`, adaptor -> :18100 -> ForgeSoT :18099).
Application-layer wire bytes, method/path/status only; no headers, bodies,
or token values stored. Summary: `evidence/m2-capture-summary.json`.
This is NOT a packet capture and is not claimed as one.

## Evidence from the wire (E2E run, 218 requests)
- Statuses: 200 x192, 201 x23, 403 x2, 404 x1.
- Creates: POST devices x2, interfaces x3, ip-addresses x3,
  ip-assignments x3, vlans x4 (3 sync + 1 lab delete-me), vrfs x1,
  prefixes x2, softwares x1, field-provenances x4.
- PATCH devices x2 = primary-IP set after assignment (If-Match).
- 403 x2 = adaptor DELETE device + adaptor PATCH interface (RBAC: no
  delete grant, no interface change grant). Denied-ticket syncs produced
  only GETs (gate runs before any write; journal gate-denied entries).
- DELETE vlans x1 = second-person direct delete (admin token path).
- No traffic to any device, ITSM, or non-loopback address: proxy target
  was 127.0.0.1:18099 only.

## Root-cause findings from contract probing (live lab ForgeSoT)
1. Device create instantiates device-type interface templates by default
   (`_instantiated_components: 1`, Ethernet99 appeared). Adaptor must use
   `POST /api/v1/devices?instantiate=false` and create observed interfaces
   itself, else duplicates/conflicts. Verified both ways.
2. Primary IP sequence is enforced: PATCH primary_ip4_id before
   ip_assignment -> 422 "not assigned to any interface of this device";
   after assignment -> 200, version 1->2, ETag "1". Sequence: device ->
   interface -> ip_address -> ip_assignment -> PATCH primary (If-Match).
3. `source+external_ref` unique across objects: reusing external_ref
   SN002 on a second device -> 409; field_provenance external_ref must be
   unique per object+field (ticket:object:field), not just ticket.
4. Namespace entity has no `slug` field; slug filter -> 422. Resolve by name.
5. Referenced VLAN delete RESTRICTs (409 tagged_vlan_ids) — direct-delete
   proof used an unreferenced lab VLAN.

## Fix / verification
All five findings implemented in `src/m2.rs`; `scripts/e2e_m2.py` re-run
29/29 PASS including second-run create 0, replay/rejected/cancelled/
unknown/forged/expired/hash-mismatch denials, adaptor 403s, direct-delete
second-person + conditional restore, journal hash-chain verify.
True pcap verification still owed on a host with CAP_NET_RAW/tcpdump.


## M3 scheduled cycle + ForgeCTM handoff (2026-12-19)
Question: prove scheduled cycle sends no writes and handoff creates no push.
Capture attempt: same VM limit (CAP_NET_RAW dropped, no tcpdump) — recording
proxy fallback, NOT packet capture. Evidence `evidence/m3-capture-summary.json`:
cycle wire = GET /api/v1/devices, /interfaces, /vlans only (2 cycles), zero
POST/PATCH/DELETE through proxy. Scheduler token view-only: direct write
attempt outside cycle returned 403 from ForgeSoT RBAC. ForgeCTM lab:
health/device/advisory remediation plan 201, push-plans list empty after
handoff. True pcap still owed on owner's server.

## M4 GUI + operations (2026-12-20)
Question: prove GUI/API auth + RBAC and that cycle/run send no external
writes. Capture attempt: same VM limit (CAP_NET_RAW dropped, no
tcpdump) — HTTP client wire log fallback, NOT packet capture. Evidence
`evidence/m4-e2e-summary.json`: 39/39 checks, method/path/status log for
GUI 200, --no-ui 404, 401 unauth, 403 role negatives, cycle with
tickets_before == tickets_after and zero_write counters, explicit
ticket raise only with confirm. GUI HTML evidence `evidence/m4-gui.html`
(no headless browser in VM; no screenshot claimed). True pcap still
owed on owner's server.
