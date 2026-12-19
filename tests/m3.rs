use forgesot_populator::m3::*;
use serde_json::{json, Value};
use std::path::PathBuf;

fn fixture(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn tmp(tag: &str) -> (String, String) {
    let dir = std::env::temp_dir().join(format!("pop-m3-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    (dir.join("state.json").to_string_lossy().into(),
     dir.join("snapshots").to_string_lossy().into())
}
fn cycle(tag: &str) -> (String, String, CycleReport) {
    let (state, snaps) = tmp(tag);
    let r = run_cycle(&state, &snaps, &fixture("m3-observed.json"),
        &fixture("m3-intended.json"), &fixture("mapping.json")).unwrap();
    (state, snaps, r)
}

#[test]
fn scheduled_cycle_detects_no_ticket_ages_and_snapshot_immutable() {
    let (state, snaps, r) = cycle("age");
    assert_eq!(r.cycle, 1);
    assert!(r.new_items >= 3, "drift+undocumented detected: {}", r.new_items);
    let st = load_state(&state);
    for (_, it) in st["items"].as_object().unwrap() {
        assert_eq!(it["ticket_id"], "", "scheduled cycle never raises ticket");
        assert_eq!(it["state"], "detected-no-ticket");
    }
    assert!(std::path::Path::new(&r.snapshot_path).exists());
    let r2 = run_cycle(&state, &snaps, &fixture("m3-observed.json"),
        &fixture("m3-intended.json"), &fixture("mapping.json")).unwrap();
    assert_eq!(r2.cycle, 2);
    assert_eq!(r2.new_items, 0, "dedup: same items aged, not duplicated");
    assert!(r2.aged_items >= 3);
    let st = load_state(&state);
    assert!(st["items"].as_object().unwrap().values()
        .all(|i| i["age_cycles"].as_u64().unwrap() == 2));
}

#[test]
fn single_flight_lock_blocks_overlap() {
    let (state, snaps) = tmp("lock");
    std::fs::write(format!("{state}.lock"), "held").unwrap();
    let err = match run_cycle(&state, &snaps, &fixture("m3-observed.json"),
        &fixture("m3-intended.json"), &fixture("mapping.json")) {
        Ok(_) => panic!("lock must block"), Err(e) => e };
    assert!(err.contains("single-flight"), "{err}");
}

#[test]
fn snooze_security_blocked_and_expiry() {
    let (state, snaps, _) = cycle("snooze");
    let st = load_state(&state);
    let vlan_key = st["items"].as_object().unwrap().keys()
        .find(|k| k.contains("vlan 99")).unwrap().clone();
    assert!(snooze(&state, &vlan_key, "asha", "later", 2).is_err(),
        "vlan item security-relevant, unsnoozable");
    let iface_key = st["items"].as_object().unwrap().keys()
        .find(|k| k.contains("GigabitEthernet1/0/2")).unwrap().clone();
    snooze(&state, &iface_key, "asha", "known work", 1).unwrap();
    for _ in 0..2 {
        run_cycle(&state, &snaps, &fixture("m3-observed.json"),
            &fixture("m3-intended.json"), &fixture("mapping.json")).unwrap();
    }
    let st = load_state(&state);
    assert_ne!(st["items"][&iface_key]["state"], "snoozed", "snooze expired");
    assert!(st["audit"].as_array().unwrap().iter()
        .any(|a| a["kind"] == "snooze-expired"));
}

#[test]
fn undocumented_ticket_flow_locked_then_unlocked_material_voids() {
    let (state, snaps, _) = cycle("ticket");
    let dir = std::path::Path::new(&state).parent().unwrap().to_path_buf();
    let tickets = dir.join("tickets.json").to_string_lossy().to_string();
    let st = load_state(&state);
    let key = st["items"].as_object().unwrap().keys()
        .find(|k| k.contains("vlan 99")).unwrap().clone();
    assert!(item_sync_check(&state, &tickets, &key, "asha", "asha").is_err(),
        "no ticket = locked");
    item_raise_ticket(&state, &tickets, &key, "CHG-M3-1", "asha", "", None).unwrap();
    assert!(item_raise_ticket(&state, &tickets, &key, "CHG-M3-2", "asha", "", None).is_err(),
        "no duplicate ticket");
    assert!(item_sync_check(&state, &tickets, &key, "asha", "asha").is_err(),
        "pending = locked");
    let provider = forgesot_populator::m2::FixtureTickets { path: tickets.clone() };
    provider.decide("CHG-M3-1", "priya-l3", "approved").unwrap();
    assert!(item_sync_check(&state, &tickets, &key, "asha", "asha").is_ok());
    // material change next cycle voids approval, same ticket
    let mut obs = fixture("m3-observed.json");
    obs["devices"][0]["vlans"][1]["name"] = json!("rogue-renamed");
    obs["manifest"]["run_id"] = json!("m3-run-2");
    run_cycle(&state, &snaps, &obs, &fixture("m3-intended.json"),
        &fixture("mapping.json")).unwrap();
    let st = load_state(&state);
    assert_eq!(st["items"][&key]["state"], "approval-voided-material-change");
    assert_eq!(st["items"][&key]["ticket_id"], "CHG-M3-1", "same ticket, evidence updated");
    assert!(item_sync_check(&state, &tickets, &key, "asha", "asha").is_err());
}

#[test]
fn rejected_cooldown_and_reraise_justification() {
    let (state, snaps, _) = cycle("reject");
    let dir = std::path::Path::new(&state).parent().unwrap().to_path_buf();
    let tickets = dir.join("tickets.json").to_string_lossy().to_string();
    let st = load_state(&state);
    let key = st["items"].as_object().unwrap().keys()
        .find(|k| k.contains("vlan 99")).unwrap().clone();
    mark_rejected(&state, &key, "priya-l3", 2).unwrap();
    assert!(item_raise_ticket(&state, &tickets, &key, "CHG-R1", "asha", "again", None)
        .unwrap_err().contains("cooldown"));
    for _ in 0..2 {
        run_cycle(&state, &snaps, &fixture("m3-observed.json"),
            &fixture("m3-intended.json"), &fixture("mapping.json")).unwrap();
    }
    assert!(item_raise_ticket(&state, &tickets, &key, "CHG-R1", "asha", "", None)
        .unwrap_err().contains("justification"));
    item_raise_ticket(&state, &tickets, &key, "CHG-R1", "asha",
        "business need confirmed", None).unwrap();
}

#[test]
fn cables_proposal_parked_stale_unknown() {
    let props = cable_proposals(&fixture("m3-observed.json"),
        &fixture("m3-intended.json"), 1, 10, 3600);
    let states: Vec<&str> = props.iter().map(|p| p["state"].as_str().unwrap()).collect();
    assert!(states.contains(&"proposal"), "{states:?}");
    assert!(states.contains(&"parked-unknown-neighbour"), "{states:?}");
    assert!(states.contains(&"parked-stale-evidence"), "{states:?}");
    assert!(props.iter().all(|p| p["executable"] == false && p["auto_created"] == false));
    // cable move = removal+create
    let mut intended = fixture("m3-intended.json");
    intended["cables"] = json!([{"a_serial": "SN001", "a_interface": "Gi1/0/1",
        "b_serial": "SN002", "b_interface": "Gi1/0/9"}]);
    let props = cable_proposals(&fixture("m3-observed.json"), &intended, 1, 10, 3600);
    assert!(props.iter().any(|p| p["state"] == "cable-move-removal-plus-create"));
}

#[test]
fn ctm_handoff_human_confirmed_drift_only_emergency_excluded() {
    let (state, _, _) = cycle("handoff");
    let st = load_state(&state);
    let drift_key = st["items"].as_object().unwrap().keys()
        .find(|k| k.contains("vlan 15")).unwrap().clone();
    let undoc_key = st["items"].as_object().unwrap().keys()
        .find(|k| k.contains("vlan 99")).unwrap().clone();
    assert!(build_handoff(&state, &[], "priya-l3", &json!({})).is_err(),
        "never auto-queued");
    assert!(build_handoff(&state, &[undoc_key], "priya-l3", &json!({})).is_err(),
        "undocumented is not CTM drift handoff");
    let payload = build_handoff(&state, &[drift_key.clone()], "priya-l3",
        &json!({drift_key.clone(): {"provenance_class": "machine-accepted",
            "source": "forgesot-populator", "ticket": "CHG-1"}})).unwrap();
    assert_eq!(payload["auto_queued"], false);
    assert_eq!(payload["executable"], false);
    assert_eq!(payload["items"][0]["provenance"]["provenance_class"], "machine-accepted");
    assert!(!payload["handoff_hash"].as_str().unwrap().is_empty());
}

#[test]
fn closed_loop_verified_flagged_reappear() {
    let (state, snaps, _) = cycle("closed");
    let st = load_state(&state);
    let key = st["items"].as_object().unwrap().keys()
        .find(|k| k.contains("vlan 99")).unwrap().clone();
    // item disappears with apply record + fresh collection -> verified
    let mut obs = fixture("m3-observed.json");
    obs["devices"][0]["vlans"] = json!([{"id": 10, "name": "users"}]);
    obs["devices"][0]["interfaces"][1]["vlans"] = json!([10]);
    obs["manifest"]["run_id"] = json!("m3-run-fresh");
    obs["resolutions"] = json!([{"dedup_key": key, "via": "ticket-approved",
        "apply_id": "apply-1", "verified_run_id": "m3-run-fresh"}]);
    let r = run_cycle(&state, &snaps, &obs, &fixture("m3-intended.json"),
        &fixture("mapping.json")).unwrap();
    assert!(r.closed.contains(&key), "{:?}", r.closed);
    // reappears -> failed apply flagged
    let r = run_cycle(&state, &snaps, &fixture("m3-observed.json"),
        &fixture("m3-intended.json"), &fixture("mapping.json")).unwrap();
    assert!(r.escalated.contains(&key));
    let st = load_state(&state);
    assert_eq!(st["items"][&key]["state"], "reappeared-after-apply");
}

#[test]
fn emergency_no_handoff_and_direct_write_flag() {
    let (state, snaps) = tmp("emerg");
    let mut obs = fixture("m3-observed.json");
    obs["devices"][0]["emergency"] = json!({"flag": true, "incident": "INC-1",
        "claimed_by": "asha", "sot_changed_via": "direct-write"});
    run_cycle(&state, &snaps, &obs, &fixture("m3-intended.json"),
        &fixture("mapping.json")).unwrap();
    let st = load_state(&state);
    let key = st["items"].as_object().unwrap().keys()
        .find(|k| k.contains("emergency")).unwrap().clone();
    assert!(build_handoff(&state, &[key], "priya-l3", &json!({})).is_err(),
        "no rollback handoff over emergency");
}

#[test]
fn flap_escalation() {
    let (state, snaps) = tmp("flap");
    // alternate vlan 99 present (undocumented) / renamed conflict-ish via name
    for i in 0..4 {
        let mut obs = fixture("m3-observed.json");
        if i % 2 == 1 {
            obs["devices"][0]["vlans"] = json!([{"id": 10, "name": "users"},
                {"id": 15, "name": "WRONG"}]);
        }
        obs["manifest"]["run_id"] = json!(format!("flap-{i}"));
        run_cycle(&state, &snaps, &obs, &fixture("m3-intended.json"),
            &fixture("mapping.json")).unwrap();
    }
    let st = load_state(&state);
    assert!(st["audit"].as_array().unwrap().iter()
        .any(|a| a["kind"] == "flap-escalated")
        || st["items"].as_object().unwrap().values()
            .any(|i| i["state"] == "escalated-flapping"),
        "flapping escalates instead of ticket churn");
}
