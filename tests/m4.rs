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

#[test]
fn gui_xss_esc_single_quote_and_no_inline_handlers() {
    // esc() escapes & < > " AND single quote
    assert!(GUI_HTML.contains(r#"replace(/[&<>"']/g"#), "esc must include single quote");
    assert!(GUI_HTML.contains(r#""'":"&#39;""#), "single quote -> &#39;");
    assert!(GUI_HTML.contains(r#""&":"&amp;""#) && GUI_HTML.contains(r#""<":"&lt;""#)
        && GUI_HTML.contains(r#"">":"&gt;""#) && GUI_HTML.contains(r#"'"':"&quot;""#));
    // No inline event handlers anywhere in the served GUI: interpolated
    // values can never break out of a JS string in an onclick attribute.
    assert!(!GUI_HTML.contains("onclick"), "inline onclick must be gone");
    assert!(!GUI_HTML.contains("onerror") && !GUI_HTML.contains("onload"));
    // dedup_key (attacker-influenced) only lands in an esc()-escaped
    // data attribute, read back via dataset by the delegated listener.
    for action in ["raise", "sync-check", "snooze"] {
        assert!(GUI_HTML.contains(&format!(
            "data-action=\"{action}\" data-key=\"${{esc(i.dedup_key)}}\"")), "{action}");
    }
    assert!(GUI_HTML.contains("addEventListener(\"click\""));
    assert!(GUI_HTML.contains("b.dataset.key"));
    assert!(GUI_HTML.contains("data-action=\"tab\" data-screen=\"${esc(s)}\""));
    // Mirror of esc(): a stored-XSS dedup_key payload comes out inert
    // in both text and double-quoted attribute contexts.
    let esc = |x: &str| x.replace('&', "&amp;").replace('<', "&lt;")
        .replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;");
    for payload in ["x');alert(1);//", "\"><svg onload=alert(1)>",
                    "'-alert(1)-'", "<img src=x onerror=alert(1)>"] {
        let out = esc(payload);
        assert!(!out.contains(['<', '>', '"', '\'']),
            "payload {payload:?} escaped to {out:?} must have no raw <>'\"");
    }
}

fn cfg_temp_journal(tag: &str) -> (ServeConfig, String) {
    let journal = std::env::temp_dir()
        .join(format!("pop-m4-{tag}-{}.jsonl", std::process::id()))
        .to_string_lossy().into_owned();
    let _ = std::fs::remove_file(&journal);
    let mut c = cfg(true);
    c.journal_path = journal.clone();
    (c, journal)
}

#[test]
fn direct_delete_confirmer_must_authenticate() {
    let (c, journal) = cfg_temp_journal("direct-delete");
    let actor = "Bearer tok-l3-priya";
    let post = |auth: &str, body: serde_json::Value| {
        route(&c, "POST", "/api/direct-delete", auth, &body)
    };
    // name-only confirmer: real Admin username, no credential -> 403
    let r = post(actor, json!({"confirmer": "admin-a", "reason": "cleanup"}));
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r.body.contains("name-only"), "{}", r.body);
    // wrong confirmer token -> 403
    let r = post(actor, json!({"confirmer": "admin-a",
        "confirmer_token": "tok-not-real", "reason": "cleanup"}));
    assert_eq!(r.status, 403, "{}", r.body);
    // same person: actor's own token as confirmer -> 403
    let r = post(actor, json!({"confirmer": "l3-priya",
        "confirmer_token": "tok-l3-priya", "reason": "cleanup"}));
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r.body.contains("cannot confirm own delete"), "{}", r.body);
    // non-Admin/L3 confirmer with valid credential -> 403 (l2 + adaptor)
    for (name, tok) in [("l2-raj", "tok-l2-raj"), ("svc-adaptor", "tok-svc-adaptor"),
                        ("view-vic", "tok-view-vic")] {
        let r = post(actor, json!({"confirmer": name,
            "confirmer_token": tok, "reason": "cleanup"}));
        assert_eq!(r.status, 403, "{name}: {}", r.body);
        assert!(r.body.contains("Admin/L3 only"), "{name}: {}", r.body);
    }
    // confirmer name does not match authenticated confirmer -> 403
    let r = post(actor, json!({"confirmer": "l3-priya",
        "confirmer_token": "tok-admin-a", "reason": "cleanup"}));
    assert_eq!(r.status, 403, "{}", r.body);
    // valid distinct authenticated Admin confirmer passes the gate
    // (503 = authorized, SoT write not configured in lab, no delete)
    let r = post(actor, json!({"confirmer": "admin-a",
        "confirmer_token": "tok-admin-a", "reason": "cleanup",
        "entity": "vlans", "id": "v1"}));
    assert_eq!(r.status, 503, "{}", r.body);
    let doc: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(doc["requester"], "l3-priya");
    assert_eq!(doc["confirmer"], "admin-a");
    assert_eq!(doc["confirmer_role"], "admin");
    assert_eq!(doc["confirmer_auth_source"], "break-glass");
    // header form also works
    let headers = vec![("authorization".to_string(), actor.to_string()),
        ("x-confirmer-authorization".to_string(), "Bearer tok-admin-a".to_string())];
    let r = route_req(&c, "POST", "/api/direct-delete", &headers,
        &json!({"reason": "cleanup"}));
    assert_eq!(r.status, 503, "{}", r.body);
    // both identities recorded in journal/audit, chain intact, and the
    // not-performed entries do not inflate governance direct count
    let entries = forgesot_populator::m2::Journal::entries(&journal).unwrap();
    assert_eq!(entries.len(), 2, "only authorized attempts journaled");
    for e in &entries {
        assert_eq!(e["kind"], "direct-delete");
        assert_eq!(e["requester"], "l3-priya");
        assert_eq!(e["requester_role"], "l3");
        assert_eq!(e["confirmer"], "admin-a");
        assert_eq!(e["confirmer_role"], "admin");
        assert_eq!(e["confirmer_auth_source"], "break-glass");
        assert_eq!(e["result"], "not-performed-sot-not-configured");
    }
    assert_eq!(forgesot_populator::m2::Journal::verify(&journal).unwrap(), 2);
    let g = governance(&json!({"items": {}}), &entries, &[]);
    assert_eq!(g["direct_write_or_delete_count"], 0);
    let _ = std::fs::remove_file(&journal);
}
