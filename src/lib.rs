//! ForgeSoT Populator Adaptor — M1 plan-only fixture reconciliation.
//! M1 plan mode is zero-write (this module has no network code). M2 lab sync
//! lives in `m2` (ticket-gated create-only, lab ForgeSoT only).
//! The adaptor never decides who is wrong; it classifies differences and
//! presents an authorized decision workflow (plan v3.1).

pub mod m2;
pub mod m3;
pub mod m4;
pub mod oidc;

use serde::Serialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const CLASSIFIER_VERSION: &str = "classifier-1";
pub const NORMALIZATION_VERSION: &str = "normalization-1";
pub const SEMANTICS_VERSION: &str = "semantics-1";
pub const BATCH_CAP: usize = 20;

// ---------- field semantics matrix (P0 #1) ----------
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FieldClass {
    IntentWritable,
    IdentityFact,
    OperationalNever,
    DerivedVirtual,
    UnknownQuarantine,
}

pub fn field_class(field: &str) -> FieldClass {
    match field {
        "hostname" | "description" | "mtu_configured" | "speed_configured"
        | "duplex_configured" | "admin_status" | "mode" | "vlans" | "vrf"
        | "ip_address_static" | "vlan_name" | "mgmt_ip" | "primary_ip" => {
            FieldClass::IntentWritable
        }
        "serial" | "platform" | "model" | "manufacturer" | "software"
        | "host_key_fingerprint" | "mac" => FieldClass::IdentityFact,
        "speed_negotiated" | "duplex_negotiated" | "oper_status" | "mtu_effective"
        | "counters" | "arp" | "mac_table" | "routes" | "bgp_neighbours"
        | "ospf_neighbours" => FieldClass::OperationalNever,
        "hsrp_vip" | "vrrp_vip" | "vmac" | "dhcp_address" | "link_local_address"
        | "eui64_address" => FieldClass::DerivedVirtual,
        _ => FieldClass::UnknownQuarantine,
    }
}

pub fn semantics_matrix() -> Value {
    let fields = [
        "hostname","description","mtu_configured","speed_configured","admin_status",
        "mode","vlans","vrf","ip_address_static","mgmt_ip","serial","platform",
        "host_key_fingerprint","mac","speed_negotiated","oper_status","mtu_effective",
        "arp","routes","hsrp_vip","vmac","dhcp_address","link_local_address",
    ];
    json!(fields.iter().map(|f| json!({"field": f, "class": field_class(f)})).collect::<Vec<_>>())
}

// ---------- canonicalization (P0 #3, versioned) ----------
pub fn canon_interface(name: &str) -> String {
    let n = name.trim();
    for (short, long) in [
        ("GigabitEthernet", "GigabitEthernet"), ("Gi", "GigabitEthernet"),
        ("TenGigabitEthernet", "TenGigabitEthernet"), ("Te", "TenGigabitEthernet"),
        ("FastEthernet", "FastEthernet"), ("Fa", "FastEthernet"),
        ("Ethernet", "Ethernet"), ("Eth", "Ethernet"), ("Et", "Ethernet"),
        ("Port-channel", "Port-channel"), ("Po", "Port-channel"),
        ("Loopback", "Loopback"), ("Lo", "Loopback"),
        ("Vlan", "Vlan"), ("Vl", "Vlan"),
    ] {
        if let Some(rest) = n.strip_prefix(short) {
            if rest.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                return format!("{long}{rest}");
            }
        }
    }
    n.to_string()
}

pub fn canon_hostname(h: &str) -> String {
    h.trim().trim_end_matches('.').split('.').next().unwrap_or("").to_ascii_lowercase()
}

/// VLANs as a set: accepts [10,20], "10,20-22", "10 20". Ranges expand.
pub fn canon_vlans(v: &Value) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    match v {
        Value::Array(a) => for x in a { out.extend(canon_vlans(x)); },
        Value::Number(n) => if let Some(n) = n.as_u64() { out.insert(n); },
        Value::String(s) => {
            for part in s.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()) {
                if let Some((a, b)) = part.split_once('-') {
                    if let (Ok(a), Ok(b)) = (a.parse::<u64>(), b.parse::<u64>()) {
                        if b >= a && b - a <= 4094 { out.extend(a..=b); }
                    }
                } else if let Ok(n) = part.parse::<u64>() { out.insert(n); }
            }
        }
        _ => {}
    }
    out
}

/// Default-vs-explicit: absent MTU means platform default 1500, equal to explicit 1500.
fn canon_mtu(v: &Value) -> u64 { v.as_u64().unwrap_or(1500) }

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}
fn arr<'a>(v: &'a Value, k: &str) -> Vec<&'a Value> {
    v.get(k).and_then(|x| x.as_array()).map(|a| a.iter().collect()).unwrap_or_default()
}
fn observed_ok(dev: &Value, capability: &str) -> bool {
    if dev.get("truncated").and_then(|x| x.as_bool()) == Some(true) { return false; }
    match dev.get("completeness").and_then(|c| c.get(capability)) {
        Some(Value::Bool(b)) => *b,
        _ => true,
    }
}

/// Redaction (P0 #7): allowlist output only; secret-looking strings never echoed.
pub fn redact(text: &str) -> String {
    let low = text.to_ascii_lowercase();
    if ["password", "passwd", "secret", "community", "api-key", "apikey", "token="]
        .iter().any(|k| low.contains(k)) {
        "[REDACTED]".to_string()
    } else { text.to_string() }
}

// ---------- hashing: two-hash materiality (Q3) ----------
pub fn sha256_hex(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }

/// Canonical JSON: sorted keys (serde_json Map is BTree-backed without preserve_order).
pub fn canon_json(v: &Value) -> String { serde_json::to_string(v).unwrap_or_default() }

/// Intent-relevant projection: volatile + operational + virtual fields removed.
pub fn intent_projection(v: &Value) -> Value {
    const DROP: &[&str] = &[
        "collected_at","run_id","timestamp","counters","speed_negotiated",
        "duplex_negotiated","oper_status","mtu_effective","arp","mac_table",
        "routes","bgp_neighbours","ospf_neighbours","last_observed",
    ];
    match v {
        Value::Object(m) => {
            let mut out = Map::new();
            for (k, val) in m {
                if DROP.contains(&k.as_str()) { continue; }
                if k == "ips" {
                    if let Value::Array(ips) = val {
                        let kept: Vec<Value> = ips.iter()
                            .filter(|ip| ip_kind_class(ip) == FieldClass::IntentWritable)
                            .map(intent_projection).collect();
                        out.insert(k.clone(), Value::Array(kept));
                        continue;
                    }
                }
                out.insert(k.clone(), intent_projection(val));
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(intent_projection).collect()),
        other => other.clone(),
    }
}

fn ip_kind_class(ip: &Value) -> FieldClass {
    match s(ip, "kind").as_str() {
        "static" | "" => FieldClass::IntentWritable,
        "hsrp-vip" => field_class("hsrp_vip"),
        "vrrp-vip" => field_class("vrrp_vip"),
        "dhcp" => FieldClass::DerivedVirtual,
        "link-local" | "eui64" => FieldClass::DerivedVirtual,
        _ => FieldClass::UnknownQuarantine,
    }
}

/// Approval materiality hash: direction inside the hash, volatile excluded.
/// Identical recollection (new run_id/timestamp/counters) keeps this hash.
pub fn materiality_hash(direction: &str, projection: &Value, mapping_version: &str) -> String {
    sha256_hex(canon_json(&json!({
        "direction": direction, "projection": intent_projection(projection),
        "classifier": CLASSIFIER_VERSION, "normalization": NORMALIZATION_VERSION,
        "semantics": SEMANTICS_VERSION, "mapping_version": mapping_version,
    })).as_bytes())
}

// ---------- plan items ----------
#[derive(Debug, Clone, Serialize)]
pub struct Item {
    pub class: String,
    pub device_serial: String,
    pub object: String,
    pub detail: String,
    pub direction_suggestion: String, // sync-to-sot | push-to-device | human-review | none
    pub approval_required: bool,
    pub auto_queued: bool, // always false in M1; push is suggestion only (R1)
    pub before: Value,
    pub after: Value,
    pub materiality_hash: String,
}

#[derive(Debug, Serialize)]
pub struct Plan {
    pub plan_id: String,
    pub mode: String, // plan-only-fixture
    pub classifier_version: String,
    pub normalization_version: String,
    pub semantics_version: String,
    pub mapping_version: String,
    pub evidence_hash: String,
    pub materiality_hash: String,
    pub counts: BTreeMap<String, usize>,
    pub items: Vec<Item>,
    pub baseline_batch: Value,
    pub excluded: Value,
    pub zero_write: Value,
}

struct Ctx { mapping_version: String, items: Vec<Item>, excluded_operational: usize, excluded_virtual: usize }
impl Ctx {
    fn push(&mut self, class: &str, serial: &str, object: &str, detail: String,
            direction: &str, approval: bool, before: Value, after: Value) {
        let mh = materiality_hash(direction, &json!({"class":class,"serial":serial,
            "object":object,"before":before,"after":after}), &self.mapping_version);
        self.items.push(Item { class: class.into(), device_serial: serial.into(),
            object: object.into(), detail, direction_suggestion: direction.into(),
            approval_required: approval, auto_queued: false, before, after,
            materiality_hash: mh });
    }
}

fn iface_map(dev: &Value) -> BTreeMap<String, &Value> {
    arr(dev, "interfaces").into_iter()
        .map(|i| (canon_interface(&s(i, "name")), i)).collect()
}
fn ip_map(dev: &Value) -> BTreeMap<String, (String, &Value)> {
    let mut m = BTreeMap::new();
    for i in arr(dev, "interfaces") {
        for ip in arr(i, "ips") {
            m.insert(s(ip, "address"), (canon_interface(&s(i, "name")), ip));
        }
    }
    m
}

pub fn build_plan(observed: &Value, intended: &Value, mapping: &Value) -> Result<Plan, String> {
    let obs_devs = observed.get("devices").and_then(|d| d.as_array())
        .ok_or("observed export missing devices[]")?;
    let int_devs = intended.get("devices").and_then(|d| d.as_array())
        .ok_or("intended missing devices[]")?;
    let mapping_version = s(mapping, "version");
    if mapping_version.is_empty() { return Err("mapping.version required".into()); }
    for k in ["location", "role", "namespace", "vlan_group"] {
        if s(mapping, k).is_empty() { return Err(format!("mapping.{k} required, never invented")); }
    }
    let mut ctx = Ctx { mapping_version: mapping_version.clone(), items: vec![],
        excluded_operational: 0, excluded_virtual: 0 };

    // duplicate serial quarantine (never last-write-wins)
    let mut serial_count: BTreeMap<String, usize> = BTreeMap::new();
    for d in obs_devs { *serial_count.entry(s(d, "serial")).or_default() += 1; }
    let dup: BTreeSet<String> = serial_count.iter()
        .filter(|(k, c)| **c > 1 && !k.is_empty()).map(|(k, _)| k.clone()).collect();
    for serial in &dup {
        ctx.push("quarantine-duplicate-serial", serial, "device",
            "same serial collected more than once; quarantined, never last-write-wins".into(),
            "human-review", true, json!(null), json!({"serial": serial}));
    }

    let int_by_serial: BTreeMap<String, &Value> =
        int_devs.iter().map(|d| (s(d, "serial"), d)).collect();
    let int_by_host: BTreeMap<String, &Value> =
        int_devs.iter().map(|d| (canon_hostname(&s(d, "hostname")), d)).collect();
    let mut baseline_lines: Vec<Value> = vec![];

    for dev in obs_devs {
        let serial = s(dev, "serial");
        if dup.contains(&serial) { continue; }
        if serial.is_empty() {
            ctx.push("quarantine-unknown-serial", "", &s(dev, "hostname"),
                "no serial: identity cannot be anchored".into(), "human-review", true,
                json!(null), json!({"hostname": s(dev,"hostname")}));
            continue;
        }
        // count excluded operational/virtual evidence
        for i in arr(dev, "interfaces") {
            for f in ["speed_negotiated", "oper_status", "mtu_effective"] {
                if i.get(f).is_some() { ctx.excluded_operational += 1; }
            }
            for ip in arr(i, "ips") {
                if ip_kind_class(ip) != FieldClass::IntentWritable { ctx.excluded_virtual += 1; }
            }
        }
        match int_by_serial.get(&serial) {
            None => {
                if let Some(other) = int_by_host.get(&canon_hostname(&s(dev, "hostname"))) {
                    ctx.push("quarantine-identity-mismatch", &serial, "device",
                        format!("hostname matches intended device serial {} but observed serial differs (replaced device / hostname reuse)",
                            s(other, "serial")),
                        "human-review", true,
                        json!({"serial": s(other,"serial")}), json!({"serial": serial}));
                    continue;
                }
                // baseline-create (manual trigger + approval; D1 batch line item)
                let after = json!({"serial": serial, "hostname": canon_hostname(&s(dev,"hostname")),
                    "mgmt_ip": s(dev,"mgmt_ip"), "platform": s(dev,"platform"),
                    "location": s(mapping,"location"), "role": s(mapping,"role"),
                    "namespace": s(mapping,"namespace"), "vlan_group": s(mapping,"vlan_group")});
                let line_hash = materiality_hash("sync-to-sot", &after, &mapping_version);
                baseline_lines.push(json!({"serial": serial, "line_hash": line_hash,
                    "void_granularity": "per-line-item", "atomicity": "per-device"}));
                ctx.push("baseline-create", &serial, "device",
                    "not in ForgeSoT; manual baseline + approval required".into(),
                    "sync-to-sot", true, json!(null), after);
            }
            Some(want) => diff_device(&mut ctx, dev, want),
        }
        // emergency state (D2/R4/Q2)
        if let Some(em) = dev.get("emergency") {
            if em.get("flag").and_then(|x| x.as_bool()) == Some(true) {
                let via = s(em, "sot_changed_via");
                if via == "direct-write" {
                    ctx.push("emergency-unreconciled", &serial, "device",
                        format!("resolved via direct write by {} — FLAGGED, not closed; retro ticket <=72h mandatory regardless",
                            s(em, "claimed_by")),
                        "human-review", true, json!(null),
                        json!({"incident": s(em,"incident"), "sot_changed_via": via}));
                } else {
                    ctx.push("emergency-unreconciled", &serial, "device",
                        "emergency, unreconciled; sync locked until retro approval; no drift rollback push".into(),
                        "human-review", true, json!(null),
                        json!({"incident": s(em,"incident")}));
                }
            }
        }
    }

    // intended devices not observed: stale = last-observed local metadata only (R5)
    let obs_serials: BTreeSet<String> = obs_devs.iter().map(|d| s(d, "serial")).collect();
    for d in int_devs {
        if !obs_serials.contains(&s(d, "serial")) {
            ctx.push("documented-not-observed", &s(d, "serial"), "device",
                format!("documented, not observed; last observed {} (local metadata, not absent fact)",
                    s(d, "last_observed")),
                "human-review", true,
                json!({"hostname": canon_hostname(&s(d,"hostname"))}), json!(null));
        }
    }

    // direct-delete requests: second-person confirm model (owner final).
    // Plan-only classification (zero-write): names here never authorize
    // anything — execution requires both parties to authenticate
    // (m2::verify_direct_delete / m4 route / CLI token check).
    for req in arr(intended, "direct_delete_requests") {
        let (requester, confirmer) = (s(req, "requester"), s(req, "confirmer"));
        let (class, detail) = if confirmer.is_empty() {
            ("direct-delete-blocked", "no second-person confirmer".to_string())
        } else if confirmer == requester {
            ("direct-delete-blocked", "requester cannot confirm own delete".to_string())
        } else {
            ("direct-delete-allowed", format!("plan only: second person {confirmer} named; execution still requires authenticated distinct Admin/L3 confirmer, before-image journaled, restore available"))
        };
        ctx.push(class, &s(req, "device_serial"), &s(req, "object"), detail,
            "human-review", true, req.get("before_image").cloned().unwrap_or(json!(null)),
            json!({"requester": requester, "confirmer": confirmer}));
    }

    if baseline_lines.len() > BATCH_CAP {
        return Err(format!("baseline batch {} exceeds cap {BATCH_CAP}; enumerated list only",
            baseline_lines.len()));
    }
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for i in &ctx.items { *counts.entry(i.class.clone()).or_default() += 1; }
    let evidence_hash = sha256_hex(canon_json(observed).as_bytes());
    let plan_materiality = materiality_hash("plan",
        &json!(ctx.items.iter().map(|i| &i.materiality_hash).collect::<Vec<_>>()),
        &mapping_version);
    Ok(Plan {
        plan_id: format!("plan-{}", &plan_materiality[..16]),
        mode: "plan-only-fixture".into(),
        classifier_version: CLASSIFIER_VERSION.into(),
        normalization_version: NORMALIZATION_VERSION.into(),
        semantics_version: SEMANTICS_VERSION.into(),
        mapping_version,
        evidence_hash,
        materiality_hash: plan_materiality,
        counts,
        baseline_batch: json!({"cap": BATCH_CAP, "lines": baseline_lines,
            "void_granularity": "per-line-item", "atomicity": "per-device-partial-success"}),
        excluded: json!({"operational_fields_ignored": ctx.excluded_operational,
            "virtual_or_derived_ips_excluded": ctx.excluded_virtual}),
        zero_write: json!({"forgesot_writes": 0, "tickets_raised": 0, "device_ssh": 0,
            "network_code_in_crate": false}),
        items: ctx.items,
    })
}

fn diff_device(ctx: &mut Ctx, dev: &Value, want: &Value) {
    let serial = s(dev, "serial");
    // graded identity: same serial, hostname/IP/platform change = rebind/revalidation
    if canon_hostname(&s(dev, "hostname")) != canon_hostname(&s(want, "hostname")) {
        ctx.push("identity-rebind", &serial, "hostname",
            "same serial, hostname changed; audited approval-gated rebind, never auto".into(),
            "human-review", true, json!(canon_hostname(&s(want,"hostname"))),
            json!(canon_hostname(&s(dev,"hostname"))));
    }
    if s(dev, "mgmt_ip") != s(want, "mgmt_ip") && !s(want, "mgmt_ip").is_empty() {
        ctx.push("identity-rebind", &serial, "mgmt_ip",
            "same serial, mgmt IP changed; rebind approval".into(), "human-review", true,
            json!(s(want,"mgmt_ip")), json!(s(dev,"mgmt_ip")));
    }
    if s(dev, "platform") != s(want, "platform") && !s(want, "platform").is_empty() {
        ctx.push("identity-revalidation", &serial, "platform",
            "same serial, platform changed; investigation + approval".into(),
            "human-review", true, json!(s(want,"platform")), json!(s(dev,"platform")));
    }

    let (obs_if, int_if) = (iface_map(dev), iface_map(want));
    let ifaces_observed = observed_ok(dev, "interfaces");
    for (name, wi) in &int_if {
        match obs_if.get(name) {
            None => {
                if ifaces_observed {
                    ctx.push("documented-not-observed", &serial, name,
                        "documented, not observed (neutral label; push is suggestion, human confirms)".into(),
                        "push-to-device", true, json!({"interface": name}), json!(null));
                } else {
                    ctx.push("unknown", &serial, name,
                        "interface capability not observed/failed/truncated: UNKNOWN, never absent/drift".into(),
                        "human-review", false, json!({"interface": name}), json!(null));
                }
            }
            Some(oi) => diff_interface(ctx, &serial, name, oi, wi, dev),
        }
    }
    for name in obs_if.keys() {
        if !int_if.contains_key(name) && ifaces_observed {
            ctx.push("undocumented", &serial, name,
                "present on device, not documented; sync locked until ticket approved".into(),
                "sync-to-sot", true, json!(null), json!({"interface": name}));
        }
    }
    // IPs + re-parenting (P0 #2)
    let (obs_ip, int_ip) = (ip_map(dev), ip_map(want));
    for (addr, (want_iface, _)) in &int_ip {
        match obs_ip.get(addr) {
            Some((obs_iface, ip)) if ip_kind_class(ip) == FieldClass::IntentWritable => {
                if obs_iface != want_iface {
                    ctx.push("reparenting", &serial, addr,
                        format!("IP moved {want_iface} -> {obs_iface}: removal+create, both approval-gated"),
                        "human-review", true, json!({"interface": want_iface}),
                        json!({"interface": obs_iface}));
                } else {
                    ctx.push("no-op", &serial, addr, "matches intended".into(),
                        "none", false, json!({"interface": want_iface}),
                        json!({"interface": obs_iface}));
                }
            }
            _ => {
                if observed_ok(dev, "ips") {
                    ctx.push("documented-not-observed", &serial, addr,
                        "documented IP not observed".into(), "push-to-device", true,
                        json!({"interface": want_iface}), json!(null));
                } else {
                    ctx.push("unknown", &serial, addr,
                        "IP capability not observed: UNKNOWN".into(), "human-review", false,
                        json!({"interface": want_iface}), json!(null));
                }
            }
        }
    }
    for (addr, (iface, ip)) in &obs_ip {
        if !int_ip.contains_key(addr) && ip_kind_class(ip) == FieldClass::IntentWritable
            && observed_ok(dev, "ips") {
            ctx.push("undocumented", &serial, addr,
                format!("static IP on {iface} not documented; sync locked until approved"),
                "sync-to-sot", true, json!(null), json!({"interface": iface}));
        }
    }
    // VLANs
    let obs_v: BTreeMap<u64, String> = arr(dev, "vlans").iter()
        .filter_map(|v| v.get("id").and_then(|x| x.as_u64()).map(|id| (id, s(v, "name")))).collect();
    let int_v: BTreeMap<u64, String> = arr(want, "vlans").iter()
        .filter_map(|v| v.get("id").and_then(|x| x.as_u64()).map(|id| (id, s(v, "name")))).collect();
    for (id, name) in &int_v {
        match obs_v.get(id) {
            None => {
                if observed_ok(dev, "vlans") {
                    ctx.push("documented-not-observed", &serial, &format!("vlan {id}"),
                        "documented VLAN not observed".into(), "push-to-device", true,
                        json!({"name": name}), json!(null));
                } else {
                    ctx.push("unknown", &serial, &format!("vlan {id}"),
                        "VLAN capability not observed: UNKNOWN, never drift".into(),
                        "human-review", false, json!({"name": name}), json!(null));
                }
            }
            Some(oname) if oname != name => ctx.push("conflict", &serial,
                &format!("vlan {id}"), "same VLAN id, different name".into(),
                "human-review", true, json!({"name": name}), json!({"name": oname})),
            _ => {}
        }
    }
    for id in obs_v.keys() {
        if !int_v.contains_key(id) && observed_ok(dev, "vlans") {
            ctx.push("undocumented", &serial, &format!("vlan {id}"),
                "VLAN on device not documented; sync locked until approved".into(),
                "sync-to-sot", true, json!(null), json!({"name": obs_v[id]}));
        }
    }
}

fn diff_interface(ctx: &mut Ctx, serial: &str, name: &str, oi: &Value, wi: &Value, dev: &Value) {
    let mut diffs: Vec<String> = vec![];
    let (mut before, mut after) = (Map::new(), Map::new());
    let mut check = |field: &str, b: Value, a: Value, diffs: &mut Vec<String>| {
        if b != a { diffs.push(field.into()); before.insert(field.into(), b); after.insert(field.into(), a); }
    };
    check("description", json!(redact(&s(wi, "description"))), json!(redact(&s(oi, "description"))), &mut diffs);
    check("mtu_configured", json!(canon_mtu(wi.get("mtu_configured").unwrap_or(&Value::Null))),
        json!(canon_mtu(oi.get("mtu_configured").unwrap_or(&Value::Null))), &mut diffs);
    check("mode", json!(s(wi, "mode")), json!(s(oi, "mode")), &mut diffs);
    check("admin_status", json!(s(wi, "admin_status")), json!(s(oi, "admin_status")), &mut diffs);
    let (wv, ov) = (canon_vlans(wi.get("vlans").unwrap_or(&Value::Null)),
                    canon_vlans(oi.get("vlans").unwrap_or(&Value::Null)));
    // VLAN membership / VRF change = re-parenting, not plain conflict
    if wv != ov {
        ctx.push("reparenting", serial, name,
            "VLAN membership changed: removal+create approval".into(), "human-review", true,
            json!({"vlans": wv.iter().collect::<Vec<_>>()}),
            json!({"vlans": ov.iter().collect::<Vec<_>>()}));
    }
    if s(wi, "vrf") != s(oi, "vrf") {
        ctx.push("reparenting", serial, name,
            "VRF changed: removal+create approval".into(), "human-review", true,
            json!({"vrf": s(wi,"vrf")}), json!({"vrf": s(oi,"vrf")}));
    }
    let _ = dev;
    if diffs.is_empty() && wv == ov && s(wi, "vrf") == s(oi, "vrf") {
        ctx.push("no-op", serial, name, "intent-writable fields match (operational ignored)".into(),
            "none", false, json!({"interface": name}), json!({"interface": name}));
    } else if !diffs.is_empty() {
        ctx.push("conflict", serial, name,
            format!("fields differ: {}; sync locked until ticket approved", diffs.join(",")),
            "human-review", true, Value::Object(before), Value::Object(after));
    }
}

/// D1 per-line-item voiding: changed line drops out, siblings remain covered.
pub fn void_changed_lines(approved: &[Value], current: &[Value]) -> (Vec<String>, Vec<String>) {
    let cur: BTreeMap<String, String> = current.iter()
        .map(|l| (s(l, "serial"), s(l, "line_hash"))).collect();
    let (mut kept, mut voided) = (vec![], vec![]);
    for l in approved {
        if cur.get(&s(l, "serial")) == Some(&s(l, "line_hash")) { kept.push(s(l, "serial")); }
        else { voided.push(s(l, "serial")); }
    }
    (kept, voided)
}

/// Conditional restore model: only over the exact version the journal recorded.
pub fn restore(before_image: &Value, recorded_version: &str, current_version: &str)
    -> Result<Value, String> {
    if recorded_version != current_version {
        return Err("restore refused: current version moved since delete".into());
    }
    Ok(before_image.clone())
}

pub fn human_report(plan: &Plan) -> String {
    let mut out = format!(
        "ForgeSoT Populator M1 plan-only (fixture data, zero writes)\nplan_id: {}\n\
         classifier {} / normalization {} / semantics {} / mapping {}\n\
         evidence_hash: {}\nmateriality_hash: {}\ncounts: {:?}\n\
         excluded operational fields: {} ; virtual/derived IPs: {}\n\n",
        plan.plan_id, plan.classifier_version, plan.normalization_version,
        plan.semantics_version, plan.mapping_version, plan.evidence_hash,
        plan.materiality_hash, plan.counts,
        plan.excluded["operational_fields_ignored"], plan.excluded["virtual_or_derived_ips_excluded"]);
    for i in &plan.items {
        out += &format!("[{}] {} {} — {} | suggestion: {} | approval: {} | auto-queued: {}\n",
            i.class, i.device_serial, i.object, i.detail, i.direction_suggestion,
            i.approval_required, i.auto_queued);
    }
    out += "\nNo ForgeSoT write, ticket, SSH, or push was performed or is possible in M1.\n";
    out
}
