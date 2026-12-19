use forgesot_populator::*;
use serde_json::{json, Value};

fn mapping() -> Value {
    json!({"version":"mapping-1","location":"Pune DC","role":"access-switch",
           "namespace":"global","vlan_group":"pune"})
}
fn dev(serial: &str, host: &str) -> Value {
    json!({"serial":serial,"hostname":host,"mgmt_ip":"10.0.0.1","platform":"EOS",
        "completeness":{"interfaces":true,"vlans":true,"ips":true},
        "interfaces":[{"name":"Gi1/0/1","description":"uplink","mode":"trunk",
            "vlans":"10,20-21","vrf":"","admin_status":"up",
            "ips":[{"address":"10.1.0.1/24","kind":"static"}]}],
        "vlans":[{"id":10,"name":"users"}]})
}
fn classes(plan: &Plan) -> Vec<&str> { plan.items.iter().map(|i| i.class.as_str()).collect() }

#[test]
fn semantics_operational_and_virtual_never_intent() {
    assert_eq!(field_class("speed_negotiated"), FieldClass::OperationalNever);
    assert_eq!(field_class("oper_status"), FieldClass::OperationalNever);
    assert_eq!(field_class("mtu_effective"), FieldClass::OperationalNever);
    assert_eq!(field_class("hsrp_vip"), FieldClass::DerivedVirtual);
    assert_eq!(field_class("dhcp_address"), FieldClass::DerivedVirtual);
    assert_eq!(field_class("link_local_address"), FieldClass::DerivedVirtual);
    assert_eq!(field_class("whatever"), FieldClass::UnknownQuarantine);
}

#[test]
fn canonicalization_aliases_hostname_vlan_ranges() {
    assert_eq!(canon_interface("Gi1/0/1"), "GigabitEthernet1/0/1");
    assert_eq!(canon_interface("Te1/1"), "TenGigabitEthernet1/1");
    assert_eq!(canon_hostname("SW-Pune-01.Example.COM."), "sw-pune-01");
    assert_eq!(canon_vlans(&json!("10,20-22")), canon_vlans(&json!([10, 20, 21, 22])));
    assert_ne!(canon_vlans(&json!("10,20,30")), canon_vlans(&json!("10-30")));
}

#[test]
fn second_run_noop_and_default_mtu_no_phantom_drift() {
    // intended has explicit MTU 1500 + long interface name; observed default + alias
    let mut want = dev("SN1", "sw1");
    want["interfaces"][0]["name"] = json!("GigabitEthernet1/0/1");
    want["interfaces"][0]["mtu_configured"] = json!(1500);
    want["interfaces"][0]["vlans"] = json!([10, 20, 21]);
    let plan = build_plan(&json!({"devices":[dev("SN1","sw1.example.com")]}),
        &json!({"devices":[want]}), &mapping()).unwrap();
    assert!(classes(&plan).iter().all(|c| *c == "no-op"), "{:?}", classes(&plan));
}

#[test]
fn truncated_collection_is_unknown_never_drift() {
    let mut obs = dev("SN1", "sw1");
    obs["truncated"] = json!(true);
    obs["interfaces"] = json!([]);
    obs["vlans"] = json!([]);
    let plan = build_plan(&json!({"devices":[obs]}),
        &json!({"devices":[dev("SN1","sw1")]}), &mapping()).unwrap();
    assert!(classes(&plan).contains(&"unknown"));
    assert!(!classes(&plan).contains(&"documented-not-observed"));
}

#[test]
fn partial_tab_vlan_unknown_but_interface_classified() {
    let mut obs = dev("SN1", "sw1");
    obs["completeness"]["vlans"] = json!(false);
    obs["vlans"] = json!([]);
    let plan = build_plan(&json!({"devices":[obs]}),
        &json!({"devices":[dev("SN1","sw1")]}), &mapping()).unwrap();
    assert!(plan.items.iter().any(|i| i.class == "unknown" && i.object == "vlan 10"));
}

#[test]
fn duplicate_serial_and_replaced_device_quarantine() {
    let plan = build_plan(
        &json!({"devices":[dev("SN1","sw1"), dev("SN1","sw1")]}),
        &json!({"devices":[]}), &mapping()).unwrap();
    assert!(classes(&plan).contains(&"quarantine-duplicate-serial"));
    // hostname reuse with new serial
    let plan = build_plan(&json!({"devices":[dev("SN-NEW","sw1")]}),
        &json!({"devices":[dev("SN-OLD","sw1")]}), &mapping()).unwrap();
    assert!(classes(&plan).contains(&"quarantine-identity-mismatch"));
}

#[test]
fn swapped_hostname_same_serial_is_rebind() {
    let plan = build_plan(&json!({"devices":[dev("SN1","sw-renamed")]}),
        &json!({"devices":[dev("SN1","sw1")]}), &mapping()).unwrap();
    assert!(classes(&plan).contains(&"identity-rebind"));
}

#[test]
fn hsrp_vip_excluded_not_undocumented() {
    let mut obs = dev("SN1", "sw1");
    obs["interfaces"][0]["ips"].as_array_mut().unwrap()
        .push(json!({"address":"10.1.0.254/24","kind":"hsrp-vip"}));
    let plan = build_plan(&json!({"devices":[obs]}),
        &json!({"devices":[dev("SN1","sw1")]}), &mapping()).unwrap();
    assert_eq!(plan.excluded["virtual_or_derived_ips_excluded"], json!(1));
    assert!(!plan.items.iter().any(|i| i.object.contains("254")));
}

#[test]
fn reparenting_ip_and_vlan_membership() {
    let mut obs = dev("SN1", "sw1");
    obs["interfaces"].as_array_mut().unwrap().push(json!(
        {"name":"Gi1/0/2","description":"","mode":"access","vlans":[10],"vrf":"",
         "admin_status":"up","ips":[{"address":"10.1.0.1/24","kind":"static"}]}));
    obs["interfaces"][0]["ips"] = json!([]);
    let plan = build_plan(&json!({"devices":[obs]}),
        &json!({"devices":[dev("SN1","sw1")]}), &mapping()).unwrap();
    assert!(plan.items.iter().any(|i| i.class == "reparenting" && i.object == "10.1.0.1/24"));
}

#[test]
fn identical_recollection_materiality_survives_evidence_differs() {
    let a = json!({"run_id":"r1","collected_at":"t1","serial":"SN1","hostname":"sw1"});
    let b = json!({"run_id":"r2","collected_at":"t2","serial":"SN1","hostname":"sw1","counters":99});
    assert_eq!(materiality_hash("sync-to-sot", &a, "mapping-1"),
               materiality_hash("sync-to-sot", &b, "mapping-1"));
    assert_ne!(sha256_hex(canon_json(&a).as_bytes()), sha256_hex(canon_json(&b).as_bytes()));
    // direction flip changes hash
    assert_ne!(materiality_hash("sync-to-sot", &a, "mapping-1"),
               materiality_hash("push-to-device", &a, "mapping-1"));
}

#[test]
fn emergency_direct_write_flags_not_closes() {
    let mut obs = dev("SN1", "sw1");
    obs["emergency"] = json!({"flag":true,"incident":"INC1","claimed_by":"priya-l3",
        "sot_changed_via":"direct-write"});
    let plan = build_plan(&json!({"devices":[obs]}),
        &json!({"devices":[dev("SN1","sw1")]}), &mapping()).unwrap();
    let item = plan.items.iter().find(|i| i.class == "emergency-unreconciled").unwrap();
    assert!(item.detail.contains("FLAGGED, not closed"));
    assert!(item.detail.contains("retro ticket"));
}

#[test]
fn direct_delete_second_person_and_restore() {
    let intended = json!({"devices":[], "direct_delete_requests":[
        {"device_serial":"SN1","object":"vlan 15","requester":"priya","confirmer":"priya",
         "before_image":{"id":15}},
        {"device_serial":"SN1","object":"vlan 16","requester":"priya","confirmer":"",
         "before_image":{"id":16}},
        {"device_serial":"SN1","object":"vlan 17","requester":"priya","confirmer":"raj",
         "before_image":{"id":17}}]});
    let plan = build_plan(&json!({"devices":[]}), &intended, &mapping()).unwrap();
    assert_eq!(plan.counts["direct-delete-blocked"], 2);
    assert_eq!(plan.counts["direct-delete-allowed"], 1);
    // restore only over recorded version
    assert!(restore(&json!({"id":17}), "v2", "v2").is_ok());
    assert!(restore(&json!({"id":17}), "v2", "v3").is_err());
}

#[test]
fn batch_per_line_voiding() {
    let approved = vec![json!({"serial":"A","line_hash":"h1"}),
                        json!({"serial":"B","line_hash":"h2"})];
    let current = vec![json!({"serial":"A","line_hash":"h1"}),
                       json!({"serial":"B","line_hash":"CHANGED"})];
    let (kept, voided) = void_changed_lines(&approved, &current);
    assert_eq!(kept, vec!["A"]);
    assert_eq!(voided, vec!["B"]);
}

#[test]
fn baseline_create_and_batch_cap() {
    let plan = build_plan(&json!({"devices":[dev("SN2","sw2")]}),
        &json!({"devices":[]}), &mapping()).unwrap();
    assert!(classes(&plan).contains(&"baseline-create"));
    assert_eq!(plan.baseline_batch["lines"].as_array().unwrap().len(), 1);
    let many: Vec<Value> = (0..21).map(|i| dev(&format!("SN{i}"), &format!("sw{i}"))).collect();
    assert!(build_plan(&json!({"devices":many}), &json!({"devices":[]}), &mapping()).is_err());
}

#[test]
fn documented_not_observed_neutral_never_auto_queued() {
    let mut want = dev("SN1", "sw1");
    want["vlans"].as_array_mut().unwrap().push(json!({"id":15,"name":"ULL"}));
    let plan = build_plan(&json!({"devices":[dev("SN1","sw1")]}),
        &json!({"devices":[want]}), &mapping()).unwrap();
    let item = plan.items.iter().find(|i| i.object == "vlan 15").unwrap();
    assert_eq!(item.class, "documented-not-observed");
    assert!(!item.auto_queued);
    assert!(plan.items.iter().all(|i| !i.auto_queued));
}

#[test]
fn redaction_and_malformed_input() {
    assert_eq!(redact("uplink password=hunter2"), "[REDACTED]");
    assert_eq!(redact("uplink to core"), "uplink to core");
    assert!(build_plan(&json!({"nope":1}), &json!({"devices":[]}), &mapping()).is_err());
    assert!(build_plan(&json!({"devices":[]}), &json!({"devices":[]}),
        &json!({"version":"m"})).is_err()); // mapping never invented
}

#[test]
fn zero_write_no_network_code_or_deps() {
    let root = env!("CARGO_MANIFEST_DIR");
    let cargo = std::fs::read_to_string(format!("{root}/Cargo.toml")).unwrap();
    for banned in ["reqwest", "axum", "tokio", "russh", "ureq", "hyper"] {
        assert!(!cargo.contains(banned), "network dep {banned} present");
    }
    for f in ["src/lib.rs"] { // M1 plan module only; M2 network lives in src/m2.rs
        let src = std::fs::read_to_string(format!("{root}/{f}")).unwrap();
        for banned in ["TcpStream", "UdpSocket", "std::net", "Command::new"] {
            assert!(!src.contains(banned), "{banned} in {f}");
        }
    }
}
