#!/usr/bin/env python3
"""M2 lab E2E: local ForgeSoT (temp SQLite, loopback) + ticket-gated
create-only sync + negative authz + capture. Fixture ticket provider.
No prod, no device, no live ITSM. Tokens ephemeral, never printed."""
import hashlib, json, os, secrets, shutil, signal, subprocess, sys, time, urllib.request, urllib.error
from pathlib import Path

ROOT = Path.home() / "workspace/forgesot-populator"
SOT_BIN = Path.home() / "workspace/forgesot/target/debug/forgesot"
POP_BIN = ROOT / "target/debug/forgesot-populator"
WORK = Path("/tmp/pop-m2-e2e"); EVID = ROOT / "evidence"
PORT = 18099; BASE = f"http://127.0.0.1:{PORT}"
checks = []
def check(name, cond, extra=""):
    checks.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f" {extra}" if extra else ""))
    if not cond: raise SystemExit(f"E2E FAILED at {name} {extra}")

def run(cmd, env=None, expect=0):
    e = {**os.environ, **(env or {})}
    r = subprocess.run(cmd, capture_output=True, text=True, env=e)
    if expect == 0 and r.returncode != 0:
        print(r.stdout, r.stderr); raise SystemExit(f"cmd failed: {cmd[:3]}")
    return r

def api(tok, method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as x: return x.status, json.load(x)
    except urllib.error.HTTPError as e: return e.code, json.load(e)

def token_for(user):
    out = run([str(SOT_BIN), "token", "create", "--db", str(WORK/"lab.db"),
               "--user", user, "--name", "lab"]).stdout
    return out.split(": ")[-1].strip()

def main():
    shutil.rmtree(WORK, ignore_errors=True); WORK.mkdir(parents=True); EVID.mkdir(exist_ok=True)
    for f in ["journal.jsonl", "tickets.json", "m2-capture-summary.json"]:
        (EVID/f).unlink(missing_ok=True)
    run([str(SOT_BIN), "init", "--db", str(WORK/"lab.db")],
        {"FORGESOT_ADMIN_USER": "admin", "FORGESOT_ADMIN_PASSWORD": secrets.token_urlsafe(24)})
    admin = token_for("admin")
    srv = subprocess.Popen([str(SOT_BIN), "serve", "--api-only", "--bind",
        f"127.0.0.1:{PORT}", "--db", str(WORK/"lab.db")],
        stdout=open(WORK/"sot.log", "w"), stderr=subprocess.STDOUT)
    cap = None
    try:
        for _ in range(50):
            try:
                if api(admin, "GET", "/api/v1/status")[0] == 200: break
            except Exception: time.sleep(0.2)
        cap = subprocess.Popen([sys.executable, str(ROOT/"scripts/proxy_capture.py"),
            "18100", str(PORT), str(EVID/"m2-capture-summary.json")],
            stdout=open(WORK/"capture.log", "w"), stderr=subprocess.STDOUT)
        time.sleep(0.5)
        # seed mapping prerequisites + template contract probe (admin)
        site = api(admin, "GET", "/api/v1/location-types?slug=site")[1]["results"][0]
        loc = api(admin, "POST", "/api/v1/locations",
            {"name": "Pune DC", "slug": "pune-dc", "location_type_id": site["id"]})[1]
        role = api(admin, "POST", "/api/v1/roles", {"name": "access-switch", "slug": "access-switch"})[1]
        api(admin, "POST", "/api/v1/vlan-groups", {"name": "pune", "slug": "pune"})
        mfr = api(admin, "POST", "/api/v1/manufacturers", {"name": "Arista", "slug": "arista"})[1]
        plat = api(admin, "POST", "/api/v1/platforms",
            {"name": "EOS", "slug": "eos", "manufacturer_id": mfr["id"]})[1]
        dt = api(admin, "POST", "/api/v1/device-types",
            {"manufacturer_id": mfr["id"], "model": "DCS-7050", "slug": "dcs-7050"})[1]
        api(admin, "POST", "/api/v1/interface-templates",
            {"device_type_id": dt["id"], "name": "Ethernet99"})
        s, tpldev = api(admin, "POST", "/api/v1/devices",
            {"name": "sw-tpl-probe", "device_type_id": dt["id"], "role_id": role["id"],
             "platform_id": plat["id"], "location_id": loc["id"], "serial": "SN-TPL"})
        ifs = api(admin, "GET", f"/api/v1/interfaces?device_id={tpldev['id']}")[1]
        check("template instantiation default creates Ethernet99",
              tpldev.get("_instantiated_components") == 1 and ifs["count"] == 1)
        api(admin, "DELETE", f"/api/v1/devices/{tpldev['id']}")
        # adaptor user: view/add, device change only (primary IP), NO delete
        grp = api(admin, "POST", "/api/v1/groups", {"name": "populator"})[1]
        api(admin, "POST", "/api/v1/users", {"username": "populator-adaptor",
            "password": secrets.token_urlsafe(24), "group_ids": [grp["id"]]})
        perms = {e: ["view", "add"] for e in
                 ["manufacturer","platform","software","device_type","interface",
                  "vlan","vrf","prefix","ip_address","ip_assignment","field_provenance"]}
        perms["device"] = ["view", "add", "change"]
        for e in ["location","role","namespace","vlan_group"]:
            perms[e] = ["view"]
        for ent, acts in perms.items():
            s, b = api(admin, "POST", "/api/v1/permissions",
                       {"group_id": grp["id"], "entity": ent, "actions": acts})
            assert s == 201, (ent, b)
        adaptor = token_for("populator-adaptor")
        env = {"POPULATOR_SOT_TOKEN": adaptor}
        journal = str(EVID/"journal.jsonl"); tickets = str(EVID/"tickets.json")
        base_args = ["--observed", str(ROOT/"fixtures/m2-observed.json"),
                     "--mapping", str(ROOT/"fixtures/m2-mapping.json"),
                     "--sot-url", "http://127.0.0.1:18100", "--ticket-file", tickets, "--journal", journal]
        def pop(*a, expect=0, envx=None):
            return run([str(POP_BIN), *a], {**env, **(envx or {})}, expect)
        # raise (explicit) -> sync pending denied -> decide -> sync ok
        out = pop("raise-ticket", *base_args, "--ticket-id", "CHG-LAB-1",
                  "--raiser", "operator-asha").stdout
        check("raise ticket explicit", "pending approval" in out)
        r = pop("sync", *base_args, "--ticket-id", "CHG-LAB-1",
                "--raiser", "operator-asha", "--apply-user", "operator-asha", expect=1)
        check("sync pending denied", r.returncode != 0 and "pending" in r.stderr)
        pop("ticket-decide", "--ticket-file", tickets, "--ticket-id", "CHG-LAB-1",
            "--approver", "l3-priya", "--state", "approved", "--journal", journal)
        out = pop("sync", *base_args, "--ticket-id", "CHG-LAB-1",
                  "--raiser", "operator-asha", "--apply-user", "operator-asha").stdout
        print(out)
        check("sync synced both devices", "SN002" in out and "SN003" in out)
        devs = api(admin, "GET", "/api/v1/devices?limit=100")[1]["results"]
        check("2 devices in ForgeSoT", len(devs) == 2, str([d["name"] for d in devs]))
        d2 = [d for d in devs if d["serial"] == "SN002"][0]
        ifs = api(admin, "GET", f"/api/v1/interfaces?device_id={d2['id']}")[1]["results"]
        check("adaptor interfaces only, no template Ethernet99",
              sorted(i["name"] for i in ifs) == ["Ethernet1", "Ethernet2"])
        check("description redacted in SoT",
              [i for i in ifs if i["name"]=="Ethernet1"][0].get("description") == "[REDACTED]")
        ips = api(admin, "GET", "/api/v1/ip-addresses?limit=100")[1]["results"]
        addrs = sorted(i["address"] for i in ips)
        check("static IPs only, HSRP VIP excluded",
              addrs == ["10.0.0.2/24", "10.0.0.3/24", "10.2.0.2/30"], str(addrs))
        check("primary IP set after assignment", bool(d2.get("primary_ip4_id")))
        prov = api(admin, "GET", f"/api/v1/field-provenances?object_id={d2['id']}")[1]
        check("field provenance recorded", prov["count"] >= 2)
        vlans = api(admin, "GET", "/api/v1/vlans?limit=100")[1]["results"]
        check("vlans 10/20/21", sorted(v["vid"] for v in vlans) == [10, 20, 21])
        # second run no-op with fresh ticket, then replay denied
        pop("raise-ticket", *base_args, "--ticket-id", "CHG-LAB-2", "--raiser", "operator-asha")
        pop("ticket-decide", "--ticket-file", tickets, "--ticket-id", "CHG-LAB-2",
            "--approver", "l3-priya", "--state", "approved", "--journal", journal)
        out = pop("sync", *base_args, "--ticket-id", "CHG-LAB-2",
                  "--raiser", "operator-asha", "--apply-user", "operator-asha").stdout
        print(out)
        check("second run create 0", "created: {}" in out)
        r = pop("sync", *base_args, "--ticket-id", "CHG-LAB-2",
                "--raiser", "operator-asha", "--apply-user", "operator-asha", expect=1)
        check("replay consumed denied", "already consumed" in r.stderr)
        # negative tickets
        for tid, state in [("CHG-REJ","rejected"),("CHG-CAN","cancelled"),("CHG-UNK","unknown")]:
            pop("raise-ticket", *base_args, "--ticket-id", tid, "--raiser", "operator-asha")
            pop("ticket-decide", "--ticket-file", tickets, "--ticket-id", tid,
                "--approver", "l3-priya", "--state", state, "--journal", journal)
            r = pop("sync", *base_args, "--ticket-id", tid,
                    "--raiser", "operator-asha", "--apply-user", "operator-asha", expect=1)
            check(f"sync {state} denied", r.returncode != 0 and "gate denied" in r.stderr)
        r = pop("sync", *base_args, "--ticket-id", "CHG-FORGED",
                "--raiser", "operator-asha", "--apply-user", "operator-asha", expect=1)
        check("forged ticket denied", "forged" in r.stderr)
        pop("raise-ticket", *base_args, "--ticket-id", "CHG-EXP",
            "--raiser", "operator-asha", "--ttl-secs", "60")
        pop("ticket-decide", "--ticket-file", tickets, "--ticket-id", "CHG-EXP",
            "--approver", "l3-priya", "--state", "approved", "--journal", journal)
        r = pop("sync", *base_args, "--ticket-id", "CHG-EXP", "--raiser", "operator-asha",
                "--apply-user", "operator-asha", "--now-unix", "1999999999", expect=1)
        check("expired TTL denied", "TTL expired" in r.stderr)
        # hash mismatch: changed observed after approval
        obs = json.loads((ROOT/"fixtures/m2-observed.json").read_text())
        obs["devices"][0]["interfaces"][0]["description"] = "changed after approval"
        (WORK/"observed-changed.json").write_text(json.dumps(obs))
        pop("raise-ticket", *base_args, "--ticket-id", "CHG-HASH", "--raiser", "operator-asha")
        pop("ticket-decide", "--ticket-file", tickets, "--ticket-id", "CHG-HASH",
            "--approver", "l3-priya", "--state", "approved", "--journal", journal)
        changed_args = [a if "m2-observed" not in a else str(WORK/"observed-changed.json")
                        for a in base_args]
        r = pop("sync", *changed_args, "--ticket-id", "CHG-HASH",
                "--raiser", "operator-asha", "--apply-user", "operator-asha", expect=1)
        check("hash mismatch denied", "hash mismatch" in r.stderr)
        # adaptor direct write/delete attempts: ForgeSoT RBAC 403
        import urllib.request as _u
        def papi(m, path, body=None):
            req = _u.Request("http://127.0.0.1:18100" + path, method=m,
                data=json.dumps(body).encode() if body is not None else None,
                headers={"Authorization": "Bearer " + adaptor, "Content-Type": "application/json"})
            try:
                with _u.urlopen(req) as x: return x.status, json.load(x)
            except urllib.error.HTTPError as e: return e.code, json.load(e)
        s, _ = papi("DELETE", f"/api/v1/devices/{d2['id']}")
        check("adaptor DELETE device 403 (no delete grant)", s == 403)
        s, _ = papi("PATCH", f"/api/v1/interfaces/{ifs[0]['id']}", {"description": "x"})
        check("adaptor PATCH interface 403 (no change grant)", s == 403)
        # direct delete authenticated second-person + restore (admin
        # SoT token, human path; party tokens env-only, never argv)
        dd_toks = {"priya-l3": secrets.token_urlsafe(24),
                   "raj-admin": secrets.token_urlsafe(24)}
        dd_users = WORK/"dd-users.json"
        dd_users.write_text(json.dumps({"users": [
            {"username": "priya-l3", "role": "l3",
             "token_sha256": hashlib.sha256(dd_toks["priya-l3"].encode()).hexdigest()},
            {"username": "raj-admin", "role": "admin",
             "token_sha256": hashlib.sha256(dd_toks["raj-admin"].encode()).hexdigest()}]}))
        dd_env = {"POPULATOR_SOT_TOKEN": admin,
                  "POPULATOR_REQUESTER_TOKEN": dd_toks["priya-l3"],
                  "POPULATOR_CONFIRMER_TOKEN": dd_toks["raj-admin"]}
        grp_id = api(admin, "GET", "/api/v1/vlan-groups?name=pune")[1]["results"][0]["id"]
        vlan21 = api(admin, "POST", "/api/v1/vlans",
                     {"vid": 4000, "name": "lab-delete-me", "group_id": grp_id})[1]
        r = run([str(POP_BIN), "direct-delete", "--sot-url", "http://127.0.0.1:18100", "--entity", "vlans",
                 "--id", vlan21["id"], "--requester", "priya-l3", "--confirmer", "raj-admin",
                 "--reason", "cleanup", "--journal", journal],
                {"POPULATOR_SOT_TOKEN": admin}, expect=1)
        check("direct delete name-only confirmer blocked", "name-only" in r.stderr)
        r = run([str(POP_BIN), "direct-delete", "--sot-url", "http://127.0.0.1:18100", "--entity", "vlans",
                 "--id", vlan21["id"], "--users", str(dd_users),
                 "--requester", "priya-l3", "--confirmer", "priya-l3",
                 "--reason", "cleanup", "--journal", journal],
                {**dd_env, "POPULATOR_CONFIRMER_TOKEN": dd_toks["priya-l3"]}, expect=1)
        check("direct delete self-confirm blocked", "cannot confirm own" in r.stderr)
        out = run([str(POP_BIN), "direct-delete", "--sot-url", "http://127.0.0.1:18100", "--entity", "vlans",
                   "--id", vlan21["id"], "--users", str(dd_users),
                   "--requester", "priya-l3", "--confirmer", "raj-admin",
                   "--reason", "cleanup lab vlan", "--journal", journal],
                  dd_env).stdout
        check("direct delete second-person ok", "deleted" in out)
        entries = [json.loads(l) for l in Path(journal).read_text().splitlines() if l.strip()]
        seq = [e["seq"] for e in entries if e["kind"] == "direct-delete"][-1]
        out = run([str(POP_BIN), "restore", "--sot-url", "http://127.0.0.1:18100", "--journal", journal,
                   "--seq", str(seq)], {"POPULATOR_SOT_TOKEN": admin}).stdout
        check("conditional restore ok", "restored" in out)
        vlans2 = api(admin, "GET", "/api/v1/vlans?limit=100")[1]["results"]
        check("vlan 4000 back after restore", 4000 in [v["vid"] for v in vlans2])
        out = pop("journal-verify", "--journal", journal).stdout
        check("journal chain intact", "hash chain intact" in out, out.strip())
    finally:
        if cap: cap.send_signal(signal.SIGTERM); cap.wait(timeout=5)
        srv.send_signal(signal.SIGINT)
        try: srv.wait(timeout=5)
        except Exception: srv.kill()
    summary = json.loads((EVID/"m2-capture-summary.json").read_text())
    check("proxy captured requests > 0", summary["requests"] > 0, str(summary["requests"]))
    check("capture saw POST devices", any("POST /api/v1/devices" in k for k in summary["http_requests"]))
    check("capture saw 403s", summary["http_statuses"].get("403", 0) >= 2,
          str(summary["http_statuses"]))
    print(json.dumps(summary, indent=1))
    print(f"E2E M2 PASS {sum(1 for _, ok in checks if ok)}/{len(checks)} checks")

if __name__ == "__main__":
    main()
