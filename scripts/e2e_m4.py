#!/usr/bin/env python3
"""M4 lab E2E: serve GUI + --no-ui, auth/RBAC negative tests, manual run,
cycle zero-write (tickets unchanged), explicit ticket raise, queues,
baseline cap, governance, OpenAPI. Fixture adapters; tokens generated per
run, only SHA-256 hashes in users file. No prod/device/live ITSM.
Wire evidence = HTTP client log (method/path/status), NOT packet capture
(CAP_NET_RAW dropped in VM; see CAPTURE-LOG)."""
import hashlib, json, os, secrets, shutil, subprocess, sys, time
import urllib.request, urllib.error
from pathlib import Path

ROOT = Path.home() / "workspace/forgesot-populator"
BIN = ROOT / "target/debug/forgesot-populator"
WORK = Path("/tmp/pop-m4-e2e"); EVID = ROOT / "evidence"
PORT_UI, PORT_NOUI = 18642, 18643
checks, wire = [], []
def check(name, cond, extra=""):
    checks.append(name); print(("PASS " if cond else "FAIL ") + name + (f" {extra}" if extra else ""))
    if not cond: raise SystemExit(f"E2E FAILED at {name} {extra}")
def req(base, tok, method, path, body=None):
    r = urllib.request.Request(base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + tok} if tok else {})})
    try:
        with urllib.request.urlopen(r, timeout=10) as x:
            raw = x.read().decode(); wire.append({"method": method, "path": path, "status": x.status})
            try: return x.status, json.loads(raw)
            except Exception: return x.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode(); wire.append({"method": method, "path": path, "status": e.code})
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw

def main():
    shutil.rmtree(WORK, ignore_errors=True); WORK.mkdir(parents=True); EVID.mkdir(exist_ok=True)
    subprocess.run(["cargo", "build", "--offline"], cwd=ROOT, check=True,
                   env={**os.environ, "PATH": str(Path.home()/".cargo/bin")+":"+os.environ["PATH"]},
                   capture_output=True)
    # fresh state via one real M3 cycle (fixture), empty tickets/journal
    state, tickets, journal = WORK/"state.json", WORK/"tickets.json", WORK/"journal.jsonl"
    tickets.write_text('{"tickets": []}'); journal.write_text("")
    subprocess.run([str(BIN), "cycle", "--observed", str(ROOT/"fixtures/m3-observed.json"),
        "--intended", str(ROOT/"fixtures/m3-intended.json"),
        "--mapping", str(ROOT/"fixtures/mapping.json"),
        "--state", str(state), "--snapshot-dir", str(WORK/"snap")],
        check=True, capture_output=True, text=True)
    roles = {"admin-a":"admin","l3-priya":"l3","l2-raj":"l2","l1-asha":"l1",
             "op-asha":"operator","view-vic":"viewer","svc-adaptor":"adaptor"}
    toks = {u: secrets.token_urlsafe(24) for u in roles}
    users = {"users": [{"username": u, "role": r,
        "token_sha256": hashlib.sha256(toks[u].encode()).hexdigest()}
        for u, r in roles.items()]}
    (WORK/"users.json").write_text(json.dumps(users))
    def serve(port, no_ui):
        cmd = [str(BIN), "serve", "--bind", f"127.0.0.1:{port}",
               "--users", str(WORK/"users.json"), "--state", str(state),
               "--snapshot-dir", str(WORK/"snap"), "--ticket-file", str(tickets),
               "--journal", str(journal),
               "--schedule-file", str(WORK/"schedule.json"),
               "--observed", str(ROOT/"fixtures/m3-observed.json"),
               "--intended", str(ROOT/"fixtures/m3-intended.json"),
               "--mapping", str(ROOT/"fixtures/mapping.json")]
        if no_ui: cmd.append("--no-ui")
        p = subprocess.Popen(cmd, stdout=open(WORK/f"srv{port}.log","w"),
                             stderr=subprocess.STDOUT)
        for _ in range(50):
            try:
                if req(f"http://127.0.0.1:{port}", None, "GET", "/api/health")[0] == 200: break
            except Exception: time.sleep(0.1)
        return p
    ui, noui = serve(PORT_UI, False), serve(PORT_NOUI, True)
    B, N = f"http://127.0.0.1:{PORT_UI}", f"http://127.0.0.1:{PORT_NOUI}"
    try:
        s, html = req(B, None, "GET", "/")
        check("GUI 200 with all screens", s == 200 and all(x in html for x in
            ["Dashboard","Manual Run","Schedule","Conflicts","Apply Queues",
             "Baseline","Cables","Governance","Approve"]))
        (EVID/"m4-gui.html").write_text(html)
        s, _ = req(N, None, "GET", "/"); check("--no-ui GUI 404", s == 404)
        s, d = req(N, toks["view-vic"], "GET", "/api/status")
        check("--no-ui API works", s == 200 and d["items_total"] > 0)
        s, _ = req(B, None, "GET", "/api/status"); check("unauth 401", s == 401)
        s, _ = req(B, "wrong-token", "GET", "/api/status"); check("bad token 401", s == 401)
        s, d = req(B, None, "GET", "/api/openapi.json")
        check("OpenAPI routes", s == 200 and len(d["paths"]) >= 20)
        # role matrix negatives
        for user, path, body in [
            ("view-vic","/api/run",{}), ("view-vic","/api/cycle",{}),
            ("view-vic","/api/items/raise-ticket",{"key":"x","ticket_id":"T","confirm":True}),
            ("svc-adaptor","/api/direct-write",{"reason":"r"}),
            ("svc-adaptor","/api/direct-delete",{"confirmer":"l3-priya","reason":"r"}),
            ("op-asha","/api/direct-write",{"reason":"r"}),
            ("l2-raj","/api/direct-delete",{"confirmer":"l3-priya","reason":"r"}),
            ("op-asha","/api/schedule",{"interval_secs":900}),
            ("l1-asha","/api/tickets/decide",{"ticket_id":"T","state":"approved"})]:
            s, _ = req(B, toks[user], "POST", path, body)
            check(f"403 {user} {path}", s == 403, f"got {s}")
        s, d = req(B, toks["view-vic"], "GET", "/api/me")
        check("viewer read-only perms", d["permissions"] == ["read"])
        # manual run + cycle zero-write
        s, d = req(B, toks["op-asha"], "POST", "/api/run", {})
        check("manual run plan-only", s == 200 and d["trigger"] == "manual"
              and d["scheduled"] is False and d["plan"]["zero_write"]["tickets_raised"] == 0)
        s, d = req(B, toks["op-asha"], "POST", "/api/cycle", {})
        check("cycle zero external writes, no auto ticket", s == 200
              and d["tickets_before"] == d["tickets_after"] == 0
              and d["zero_write"]["forgesot_writes"] == 0)
        # schedule guard
        s, _ = req(B, toks["admin-a"], "POST", "/api/schedule",
                   {"interval_secs": 900, "auto_ticket": True})
        check("schedule auto-ticket refused 400", s == 400)
        s, d = req(B, toks["l3-priya"], "POST", "/api/schedule",
                   {"interval_secs": 900, "enabled": True})
        check("schedule diff/conflict only saved", s == 200 and d["scope"] == "diff-conflict-only")
        # conflicts + explicit raise
        s, d = req(B, toks["op-asha"], "GET", "/api/conflicts")
        undoc = [i for i in d["items"] if i["class"] == "undocumented"]
        check("conflicts listed, no ticket yet", undoc and all(not i["ticket_id"] for i in undoc))
        key = undoc[0]["dedup_key"]
        s, _ = req(B, toks["op-asha"], "POST", "/api/items/raise-ticket",
                   {"key": key, "ticket_id": "CHG-M4-1"})
        check("raise without confirm refused", s == 400)
        s, d = req(B, toks["op-asha"], "POST", "/api/items/raise-ticket",
                   {"key": key, "ticket_id": "CHG-M4-1", "confirm": True})
        check("Approve & Raise Ticket explicit", s == 201 and d["sync_locked"] is True)
        s, _ = req(B, toks["op-asha"], "POST", "/api/items/sync-check", {"key": key})
        check("sync locked while pending", s == 403)
        s, _ = req(B, toks["op-asha"], "POST", "/api/tickets/decide",
                   {"ticket_id": "CHG-M4-1", "state": "approved"})
        check("operator cannot decide (fixture approver)", s == 403)
        s, d = req(B, toks["l3-priya"], "POST", "/api/tickets/decide",
                   {"ticket_id": "CHG-M4-1", "state": "approved"})
        check("L3 fixture decide, labelled", s == 200 and "not live ITSM" in d["note"])
        s, d = req(B, toks["op-asha"], "POST", "/api/items/sync-check", {"key": key})
        check("sync unlocked after approval", s == 200 and d["unlocked"] is True)
        # queues + handoff human confirm
        s, q = req(B, toks["op-asha"], "GET", "/api/queues")
        check("two queues present", s == 200 and q["adaptor_sync"] and q["forgectm_push"])
        drift = [i["dedup_key"] for i in q["forgectm_push"]
                 if i["class"] == "documented-not-observed"]
        s, _ = req(B, toks["op-asha"], "POST", "/api/ctm-handoff", {"keys": drift})
        check("handoff without confirm refused", s == 400)
        s, d = req(B, toks["op-asha"], "POST", "/api/ctm-handoff",
                   {"keys": drift, "confirm": True})
        check("handoff payload, not delivered/auto-queued", s == 200
              and d["delivered"] is False and d["handoff"]["auto_queued"] is False)
        # baseline cap + selector
        s, _ = req(B, toks["op-asha"], "POST", "/api/baseline/plan",
                   {"serials": [f"SN{i}" for i in range(21)]})
        check("baseline cap 20 enforced", s == 400)
        s, d = req(B, toks["op-asha"], "POST", "/api/baseline/plan",
                   {"serials": ["SN002"]})
        check("baseline enumerated plan", s == 200 and d["per_device_atomic"] is True)
        # direct write/delete gates (authorized but not configured = 503, no write)
        s, _ = req(B, toks["l3-priya"], "POST", "/api/direct-delete",
                   {"confirmer": "admin-a", "reason": "r"})
        check("direct-delete name-only confirmer 403", s == 403)
        s, _ = req(B, toks["l3-priya"], "POST", "/api/direct-delete",
                   {"confirmer": "l3-priya", "confirmer_token": toks["l3-priya"],
                    "reason": "r"})
        check("direct-delete self-confirm 403", s == 403)
        s, _ = req(B, toks["l3-priya"], "POST", "/api/direct-delete",
                   {"confirmer": "l2-raj", "confirmer_token": toks["l2-raj"],
                    "reason": "r"})
        check("direct-delete non-Admin/L3 confirmer 403", s == 403)
        s, d = req(B, toks["l3-priya"], "POST", "/api/direct-delete",
                   {"confirmer": "admin-a", "confirmer_token": toks["admin-a"],
                    "reason": "lab cleanup"})
        check("direct-delete authenticated second-person ok, SoT not configured 503",
              s == 503 and d["confirmer"] == "admin-a")
        s, _ = req(B, toks["admin-a"], "POST", "/api/direct-write", {})
        check("direct-write reason required", s == 400)
        # cables, journal, governance, diff
        s, d = req(B, toks["view-vic"], "GET", "/api/cables")
        check("cables proposal-first", s == 200 and all(
            not c["auto_created"] for c in d["proposals"]))
        s, d = req(B, toks["view-vic"], "GET", "/api/journal")
        check("journal hash chain ok", s == 200 and d["verify"]["ok"] is True)
        s, d = req(B, toks["view-vic"], "GET", "/api/governance")
        check("governance dashboard data", s == 200
              and "pct_resolved_via_direct" in d and d["ticket_approved_count"] == 1)
        s, d = req(B, toks["view-vic"], "GET", "/api/diff")
        check("diff neutral label", s == 200 and "never decides" in d["label"])
    finally:
        ui.terminate(); noui.terminate()
    summary = {"checks_passed": len(checks), "checks": checks,
        "wire_log": wire, "capture": "HTTP client log only, NOT packet capture; "
        "true pcap owed on host with CAP_NET_RAW/tcpdump",
        "gui_evidence": "evidence/m4-gui.html (no headless browser in VM; HTML evidence)",
        "fixture_labels": "molecule/itsm/forgesot-write/forgectm not live-connected"}
    (EVID/"m4-e2e-summary.json").write_text(json.dumps(summary, indent=1))
    print(f"\nM4 E2E {len(checks)}/{len(checks)} PASS")

if __name__ == "__main__":
    main()
