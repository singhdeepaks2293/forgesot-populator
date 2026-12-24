use forgesot_populator::m2::*;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

fn ticket(state: &str) -> Ticket {
    let mut lines = BTreeMap::new();
    lines.insert("SN002".into(), "linehash".into());
    Ticket { ticket_id: "CHG1".into(), sys_id: "sys1".into(), instance: "lab".into(),
        state: TicketState::parse(state), raiser: "operator-asha".into(),
        approver: "l3-priya".into(), direction: "sync-to-sot".into(),
        batch_hash: "batchhash".into(), line_hashes: lines,
        expires_at_unix: 2_000_000_000, content_version: "1".into() }
}
fn req() -> GateRequest {
    let mut lines = BTreeMap::new();
    lines.insert("SN002".into(), "linehash".into());
    GateRequest { direction: "sync-to-sot".into(), batch_hash: "batchhash".into(),
        line_hashes: lines, raiser: "operator-asha".into(),
        apply_user: "operator-asha".into(), now_unix: 1_800_000_000,
        consumed: BTreeSet::new() }
}
#[test]
fn gate_approved_passes() {
    assert_eq!(verify_capability(&ticket("approved"), &req()).unwrap(), vec!["SN002"]);
}
#[test]
fn gate_negative_states_fail_closed() {
    for st in ["rejected", "cancelled", "pending", "unknown", "expired", "revoked", "garbage"] {
        let e = verify_capability(&ticket(st), &req()).unwrap_err();
        assert!(e.contains("gate denied"), "{st}: {e}");
    }
}
#[test]
fn gate_hash_direction_ttl_replay_selfapproval() {
    let mut r = req(); r.batch_hash = "other".into();
    assert!(verify_capability(&ticket("approved"), &r).unwrap_err().contains("hash mismatch"));
    let mut r = req(); r.direction = "push-to-device".into();
    assert!(verify_capability(&ticket("approved"), &r).unwrap_err().contains("direction flip"));
    let mut r = req(); r.now_unix = 2_000_000_001;
    assert!(verify_capability(&ticket("approved"), &r).unwrap_err().contains("TTL expired"));
    let mut r = req(); r.consumed.insert("SN002".into());
    assert!(verify_capability(&ticket("approved"), &r).unwrap_err().contains("already consumed"));
    let mut t = ticket("approved"); t.approver = t.raiser.clone();
    assert!(verify_capability(&t, &req()).unwrap_err().contains("self-approval"));
    let mut t = ticket("approved"); t.approver = String::new();
    assert!(verify_capability(&t, &req()).unwrap_err().contains("approver identity missing"));
    let mut r = req(); r.line_hashes.insert("SN002".into(), "changed".into());
    assert!(verify_capability(&ticket("approved"), &r).unwrap_err().contains("line hash mismatch"));
    let mut r = req(); r.apply_user = String::new();
    assert!(verify_capability(&ticket("approved"), &r).unwrap_err().contains("identity required"));
}
#[test]
fn fixture_provider_raise_decide_forged_duplicate() {
    let dir = std::env::temp_dir().join(format!("pop-m2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tickets.json").to_string_lossy().to_string();
    let p = FixtureTickets { path: path.clone() };
    assert!(p.get("CHG-FORGED").unwrap_err().contains("forged"));
    let mut t = ticket("pending"); t.approver = String::new();
    p.raise(&t, "baseline").unwrap();
    assert!(p.raise(&t, "again").unwrap_err().contains("already exists"));
    assert!(p.decide("CHG1", "operator-asha", "approved").unwrap_err().contains("self-approval"));
    let decided = p.decide("CHG1", "l3-priya", "approved").unwrap();
    assert_eq!(decided.state, TicketState::Approved);
    assert_eq!(p.get("CHG1").unwrap().approver, "l3-priya");
}
#[test]
fn journal_hash_chain_and_tamper() {
    let dir = std::env::temp_dir().join(format!("pop-m2j-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("journal.jsonl").to_string_lossy().to_string();
    let _ = std::fs::remove_file(&path);
    let mut j = Journal::open(&path).unwrap();
    j.append("ticket-raised", json!({"ticket_id": "CHG1"})).unwrap();
    j.append("capability-consumed", json!({"ticket_id": "CHG1",
        "batch_hash": "batchhash", "serial": "SN002"})).unwrap();
    assert_eq!(Journal::verify(&path).unwrap(), 2);
    assert!(Journal::consumed_serials(&path, "CHG1", "batchhash").contains("SN002"));
    let text = std::fs::read_to_string(&path).unwrap().replace("CHG1", "CHG9");
    std::fs::write(&path, text).unwrap();
    assert!(Journal::verify(&path).is_err(), "tamper must break chain");
}
#[test]
fn direct_delete_second_person_rules() {
    let party = |u: &str, r: &str, src: &str| DirectDeleteParty::authenticated(u, r, src);
    let priya = party("priya", "l3", "break-glass");
    let raj = party("raj", "admin", "oidc-session");
    // valid distinct authenticated Admin/L3 confirmer passes
    assert!(verify_direct_delete(&priya, &raj, "cleanup").is_ok());
    // name-only confirmer (never authenticated) rejected, even though
    // the name/role look right
    let name_only = party("raj", "admin", "name-only");
    let e = verify_direct_delete(&priya, &name_only, "cleanup").unwrap_err();
    assert!(e.contains("not authenticated") && e.contains("name-only"), "{e}");
    // name-only requester rejected too
    assert!(verify_direct_delete(&party("priya", "l3", ""), &raj, "cleanup").is_err());
    // same person rejected, even via a different auth source
    let e = verify_direct_delete(&priya, &party("priya", "admin", "oidc-bearer"),
                                 "cleanup").unwrap_err();
    assert!(e.contains("cannot confirm own delete"), "{e}");
    // non-Admin/L3 confirmer rejected (l2, viewer, adaptor neither)
    for role in ["l2", "l1", "operator", "viewer", "adaptor"] {
        let e = verify_direct_delete(&priya, &party("raj", role, "break-glass"),
                                     "cleanup").unwrap_err();
        assert!(e.contains("Admin/L3 only"), "{role}: {e}");
    }
    // non-Admin/L3 requester rejected
    assert!(verify_direct_delete(&party("priya", "adaptor", "break-glass"),
                                 &raj, "cleanup").is_err());
    // empty identity / empty reason rejected
    assert!(verify_direct_delete(&party("", "l3", "break-glass"), &raj, "cleanup").is_err());
    assert!(verify_direct_delete(&priya, &party("", "admin", "break-glass"), "cleanup").is_err());
    assert!(verify_direct_delete(&priya, &raj, "").is_err());
    assert!(verify_direct_delete(&priya, &raj, "  ").is_err());
}
#[test]
fn http_date_sot_clock_parse() {
    // Sat, 19 Dec 2026 14:23:21 GMT
    assert_eq!(parse_http_date("Sat, 19 Dec 2026 14:23:21 GMT"), Some(1797690201));
    assert_eq!(parse_http_date("garbage"), None);
}
