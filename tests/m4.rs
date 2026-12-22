use forgesot_populator::m4::*;
use forgesot_populator::sha256_hex;
use serde_json::json;

fn cfg(ui: bool) -> ServeConfig {
    let mk = |u: &str, r: &str| User { username: u.into(), role: r.into(),
        token_sha256: sha256_hex(format!("tok-{u}").as_bytes()),
        auth_source: "break-glass".into() };
    ServeConfig { bind: "127.0.0.1:0".into(), ui,
        state_path: "evidence/m3-state.json".into(),
        snapshot_dir: "/tmp/pop-m4-test-snap".into(),
        ticket_file: "evidence/m3-tickets.json".into(),
        journal_path: "evidence/journal.jsonl".into(),
        observed_path: "fixtures/m3-observed.json".into(),
        intended_path: "fixtures/m3-intended.json".into(),
        mapping_path: "fixtures/mapping.json".into(),
        schedule_path: "/tmp/pop-m4-test-schedule.json".into(),
        users: vec![mk("admin-a","admin"), mk("l3-priya","l3"), mk("l2-raj","l2"),
            mk("l1-asha","l1"), mk("op-asha","operator"), mk("view-vic","viewer"),
            mk("svc-adaptor","adaptor")],
        oidc: None, oidc_state: std::sync::Arc::new(
            forgesot_populator::oidc::OidcState::new()) }
}

#[test]
fn role_matrix_final() {
    for role in ["admin", "l3"] {
        assert!(permitted(role, "direct-write") && permitted(role, "direct-delete"));
        assert!(permitted(role, "schedule") && permitted(role, "decide"));
    }
    for role in ["l2", "l1", "operator"] {
        assert!(permitted(role, "run") && permitted(role, "raise"));
        assert!(!permitted(role, "direct-write") && !permitted(role, "direct-delete"));
        assert!(!permitted(role, "decide"));
    }
    assert!(permitted("viewer", "read"));
    for a in ["run","cycle","raise","snooze","handoff","baseline","direct-write"] {
        assert!(!permitted("viewer", a), "viewer {a}");
        assert!(!permitted("adaptor", a), "adaptor {a} neither direct nor human actions");
    }
    assert!(permitted("adaptor", "read"));
    assert!(!permitted("nobody", "read"));
}

#[test]
fn schedule_refuses_auto_anything() {
    for k in ["auto_apply","auto_ticket","auto_baseline","auto_run"] {
        let mut b = json!({"interval_secs": 3600}); b[k] = json!(true);
        assert!(validate_schedule(&b).is_err(), "{k}");
    }
    let ok = validate_schedule(&json!({"interval_secs": 900, "enabled": true})).unwrap();
    assert_eq!(ok["scope"], "diff-conflict-only");
    assert_eq!(ok["auto_ticket"], false);
    assert!(validate_schedule(&json!({"interval_secs": 5})).is_err());
}

#[test]
fn baseline_enumerated_cap20() {
    assert_eq!(validate_baseline(&json!({"serials":["SN1","SN2"]})).unwrap().len(), 2);
    let many: Vec<String> = (0..21).map(|i| format!("SN{i}")).collect();
    assert!(validate_baseline(&json!({"serials": many})).is_err());
    assert!(validate_baseline(&json!({"serials":["*"]})).is_err());
    assert!(validate_baseline(&json!({"serials":["all"]})).is_err());
    assert!(validate_baseline(&json!({"serials":[]})).is_err());
}

#[test]
fn governance_erosion_math() {
    let state = json!({"cycle": 3, "audit": [{"kind":"item-snoozed"}],
        "items": {"k1": {"dedup_key":"k1","class":"emergency-unreconciled",
            "state":"detected-no-ticket","age_cycles":2},
                  "k2": {"dedup_key":"k2","class":"undocumented",
            "state":"flagged-direct-write","age_cycles":1}}});
    let journal = vec![json!({"kind":"direct-delete"})];
    let tickets = vec![json!({"ticket_id":"T1","state":"approved"}),
        json!({"ticket_id":"T2","state":"pending","expires_at_unix":1})];
    let g = governance(&state, &journal, &tickets);
    assert_eq!(g["direct_write_or_delete_count"], 2);
    assert_eq!(g["pct_resolved_via_direct"], 66.7);
    assert_eq!(g["emergency_unreconciled"].as_array().unwrap().len(), 1);
    assert_eq!(g["stale_approvals"].as_array().unwrap().len(), 1);
    assert_eq!(g["snooze_events"], 1);
}

#[test]
fn openapi_lists_all_routes() {
    let doc = openapi_doc();
    let paths = doc["paths"].as_object().unwrap();
    for p in ["/api/status","/api/run","/api/cycle","/api/schedule","/api/diff",
              "/api/conflicts","/api/queues","/api/cables","/api/journal",
              "/api/governance","/api/items/raise-ticket","/api/ctm-handoff",
              "/api/baseline/plan","/api/direct-write","/api/direct-delete"] {
        assert!(paths.contains_key(p), "{p}");
    }
    assert_eq!(doc["openapi"], "3.0.3");
}

#[test]
fn gui_has_all_screens_and_no_bypass() {
    for s in ["Dashboard","Manual Run","Schedule","Diff","Conflicts & Tickets",
              "Apply Queues","Baseline","Cables","Journal / Audit","Governance",
              "Approve &amp; Raise Ticket","never scheduled","fixture"] {
        assert!(GUI_HTML.contains(s), "{s}");
    }
    let _ = cfg(true);
}
