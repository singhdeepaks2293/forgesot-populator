#!/usr/bin/env python3
"""M3 lab E2E: scheduled cycle read/plan-only against lab ForgeSoT with a
view-only token (proxy wire proof: GET only), ticket flow, ForgeCTM lab
handoff (advisory remediation, no push plan, no approval bypass).
Fixture observed data; no prod, no device, no live ITSM. Secrets ephemeral."""
import json, os, secrets, shutil, signal, subprocess, sys, time, urllib.request, urllib.error
from pathlib import Path

ROOT = Path.home() / "workspace/forgesot-populator"
SOT_BIN = Path.home() / "workspace/forgesot/target/debug/forgesot"
CTM_BIN = Path.home() / "workspace/forgectm/target/debug/forgectm"
POP_BIN = ROOT / "target/debug/forgesot-populator"
WORK = Path("/tmp/pop-m3-e2e"); EVID = ROOT / "evidence"
SOT_PORT, PROXY_PORT, CTM_PORT = 18199, 18200, 18640
checks = []
def check(name, cond, extra=""):
    checks.append(name); print(("PASS " if cond else "FAIL ") + name + (f" {extra}" if extra else ""))
    if not cond: raise SystemExit(f"E2E FAILED at {name} {extra}")
def run(cmd, env=None, expect=0):
    r = subprocess.run(cmd, capture_output=True, text=True, env={**os.environ, **(env or {})})
    if expect == 0 and r.returncode != 0:
        print(r.stdout, r.stderr); raise SystemExit(f"cmd failed: {cmd[:3]}")
    return r
def api(base, tok, method, path, body=None):
    req = urllib.request.Request(base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as x: return x.status, json.load(x)
    except urllib.error.HTTPError as e:
        try: return e.code, json.load(e)
        except Exception: return e.code, {}

def main():
    shutil.rmtree(WORK, ignore_errors=True); WORK.mkdir(parents=True); EVID.mkdir(exist_ok=True)
    for f in ["m3-state.json", "m3-tickets.json", "m3-capture-summary.json", "m3-handoff.json"]:
        (EVID / f).unlink(missing_ok=True)
    shutil.rmtree(EVID / "m3-snapshots", ignore_errors=True)
    run([str(SOT_BIN), "init", "--db", str(WORK / "lab.db")],
        {"FORGESOT_ADMIN_USER": "admin", "FORGESOT_ADMIN_PASSWORD": secrets.token_urlsafe(24)})
    def token_for(user):
        out = run([str(SOT_BIN), "token", "create", "--db", str(WORK / "lab.db"),
                   "--user", user, "--name", "lab"]).stdout
        return out.split(": ")[-1].strip()
    admin = token_for("admin")
    sot_base = f"http://127.0.0.1:{SOT_PORT}"
    srv = subprocess.Popen([str(SOT_BIN), "serve", "--api-only", "--bind",
        f"127.0.0.1:{SOT_PORT}", "--db", str(WORK / "lab.db")],
        stdout=open(WORK / "sot.log", "w"), stderr=subprocess.STDOUT)
    ctm_pw = secrets.token_urlsafe(24)
    ctm = subprocess.Popen([str(CTM_BIN), "serve", "--no-ui", "--port", str(CTM_PORT),
        "--data-dir", str(WORK / "ctm-data")],
        env={**os.environ, "FORGECTM_ADMIN_USER": "admin", "FORGECTM_ADMIN_PASSWORD": ctm_pw,
             "FORGECTM_BACKUP_PASSPHRASE": secrets.token_urlsafe(24)},
        stdout=open(WORK / "ctm.log", "w"), stderr=subprocess.STDOUT)
    cap = None
    try:
        for _ in range(60):
            try:
                if api(sot_base, admin, "GET", "/api/v1/status")[0] == 200: break
            except Exception: time.sleep(0.2)
        # seed intended: SN001 + documented interface + VLAN 15 ULL
        site = api(sot_base, admin, "GET", "/api/v1/location-types?slug=site")[1]["results"][0]
        loc = api(sot_base, admin, "POST", "/api/v1/locations",
                  {"name": "Pune DC", "slug": "pune-dc", "location_type_id": site["id"]})[1]
        role = api(sot_base, admin, "POST", "/api/v1/roles",
                   {"name": "access-switch", "slug": "access-switch"})[1]
        vg = api(sot_base, admin, "POST", "/api/v1/vlan-groups", {"name": "pune", "slug": "pune"})[1]
        api(sot_base, admin, "POST", "/api/v1/vlans", {"vid": 15, "name": "ULL", "group_id": vg["id"]})
        mfr = api(sot_base, admin, "POST", "/api/v1/manufacturers", {"name": "Arista", "slug": "arista"})[1]
        plat = api(sot_base, admin, "POST", "/api/v1/platforms",
                   {"name": "EOS", "slug": "eos", "manufacturer_id": mfr["id"]})[1]
        dt = api(sot_base, admin, "POST", "/api/v1/device-types",
                 {"manufacturer_id": mfr["id"], "model": "DCS-7050", "slug": "dcs-7050"})[1]
        dev = api(sot_base, admin, "POST", "/api/v1/devices?instantiate=false",
                  {"name": "sw-pune-01", "device_type_id": dt["id"], "role_id": role["id"],
                   "platform_id": plat["id"], "location_id": loc["id"], "serial": "SN001"})[1]
        api(sot_base, admin, "POST", "/api/v1/interfaces",
            {"device_id": dev["id"], "name": "GigabitEthernet1/0/3", "mode": "access"})
        # view-only scheduler user
        grp = api(sot_base, admin, "POST", "/api/v1/groups", {"name": "populator-scheduler"})[1]
        api(sot_base, admin, "POST", "/api/v1/users", {"username": "populator-scheduler",
            "password": secrets.token_urlsafe(24), "group_ids": [grp["id"]]})
        for ent in ["device", "interface", "vlan"]:
            s, b = api(sot_base, admin, "POST", "/api/v1/permissions",
                       {"group_id": grp["id"], "entity": ent, "actions": ["view"]})
            assert s == 201, (ent, b)
        viewer = token_for("populator-scheduler")
        # view-only token cannot write (prove before cycle)
        s, _ = api(sot_base, viewer, "POST", "/api/v1/vlans",
                   {"vid": 77, "name": "nope", "group_id": vg["id"]})
        check("scheduler token view-only (write 403)", s == 403, str(s))
        cap = subprocess.Popen([sys.executable, str(ROOT / "scripts/proxy_capture.py"),
            str(PROXY_PORT), str(SOT_PORT), str(EVID / "m3-capture-summary.json")],
            stdout=open(WORK / "capture.log", "w"), stderr=subprocess.STDOUT)
        time.sleep(0.5)
        state = str(EVID / "m3-state.json"); snaps = str(EVID / "m3-snapshots")
        env = {"POPULATOR_SOT_TOKEN": viewer}
        def pop(*a, expect=0, envx=None):
            return run([str(POP_BIN), *a], {**env, **(envx or {})}, expect)
        cycle_args = ["cycle", "--observed", str(ROOT / "fixtures/m3-observed.json"),
                      "--sot-url", f"http://127.0.0.1:{PROXY_PORT}",
                      "--mapping", str(ROOT / "fixtures/mapping.json"),
                      "--state", state, "--snapshot-dir", snaps]
        out = pop(*cycle_args).stdout; print(out)
        check("cycle1 zero-write report", "zero external writes" in out)
        st = json.load(open(state))
        check("items detected no ticket",
              all(i["ticket_id"] == "" for i in st["items"].values()) and len(st["items"]) >= 2)
        out = pop(*cycle_args).stdout
        st = json.load(open(state))
        check("cycle2 dedup ageing", st["cycle"] == 2 and
              all(i["age_cycles"] == 2 for i in st["items"].values()))
        check("snapshots immutable per cycle", len(list((EVID / "m3-snapshots").glob("*.json"))) == 2)
        # ticket flow on undocumented vlan 99
        key = next(k for k in st["items"] if "vlan 99" in k)
        tickets = str(EVID / "m3-tickets.json")
        r = pop("item-sync-check", "--state", state, "--ticket-file", tickets,
                "--key", key, "--raiser", "asha", "--apply-user", "asha", expect=1)
        check("undocumented sync locked no ticket", r.returncode != 0)
        pop("item-raise-ticket", "--state", state, "--ticket-file", tickets,
            "--key", key, "--ticket-id", "CHG-M3-LAB-1", "--raiser", "asha")
        pop("ticket-decide", "--ticket-file", tickets, "--ticket-id", "CHG-M3-LAB-1",
            "--approver", "priya-l3", "--state", "approved")
        out = pop("item-sync-check", "--state", state, "--ticket-file", tickets,
                  "--key", key, "--raiser", "asha", "--apply-user", "asha").stdout
        check("approved ticket unlocks sync check", "unlocked" in out)
        # ForgeCTM lab handoff
        ctm_base = f"http://127.0.0.1:{CTM_PORT}"
        tok = None
        for _ in range(60):
            try:
                s, b = api(ctm_base, "", "POST", "/api/auth/login",
                           {"username": "admin", "password": ctm_pw})
                if s == 200: tok = b["token"]; break
            except Exception: pass
            time.sleep(0.2)
        check("forgectm lab login", tok is not None)
        s, ctm_dev = api(ctm_base, tok, "POST", "/api/devices",
                         {"name": "sw-pune-01", "site": "Pune", "role": "access-switch",
                          "vendor": "Arista", "os_family": "EOS", "mgmt_ip": "10.0.0.1"})
        check("forgectm device created", s == 201, str(s))
        drift_key = next(k for k in st["items"] if "documented-not-observed" in k)
        out = pop("ctm-handoff", "--state", state, "--keys", drift_key,
                  "--confirmer", "priya-l3", "--out", str(EVID / "m3-handoff.json"),
                  "--ctm-url", ctm_base, "--ctm-device-id", str(ctm_dev["id"]),
                  envx={"FORGECTM_TOKEN": tok}).stdout
        print(out)
        check("handoff advisory delivered", "advisory" in out and "approval_bypassed" in out)
        s, plans = api(ctm_base, tok, "GET", "/api/push-plans")
        check("no push plan created by adaptor", s == 200 and
              len(plans.get("plans", plans if isinstance(plans, list) else [])) == 0)
        # stop proxy, verify GET-only wire evidence
        cap.send_signal(signal.SIGTERM); cap.wait(timeout=5); cap = None
        summary = json.load(open(EVID / "m3-capture-summary.json"))
        methods = {k.split()[0] for k in summary["http_requests"]}
        check("cycle wire GET-only via proxy", methods == {"GET"}, str(summary["http_requests"]))
        print(f"\nE2E M3 {len(checks)}/{len(checks)} PASS")
    finally:
        if cap: cap.send_signal(signal.SIGTERM)
        srv.terminate(); ctm.terminate()

if __name__ == "__main__":
    main()
