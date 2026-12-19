//! M3: scheduled diff/conflict refresh (read/plan only), undocumented/conflict
//! ticket flow, ForgeCTM drift handoff, cables proposal-first.
//! Scheduled cycles NEVER write ForgeSoT, raise tickets, or execute ForgeCTM:
//! the cycle function takes no SoT/ticket/CTM client at all. Optional intended
//! fetch is GET-only with a view-only token. ForgeCTM has no external drift
//! intake route (checked 2026-12-19: push plans accept render|remediation
//! only, remediation generated from CTM's own drift) — handoff is a signed
//! payload + CTM device verification + advisory remediation request; push
//! plan creation/approval stays a ForgeCTM operator action, never bypassed.

use crate::m2::{http_request, now_unix, s, verify_capability, FixtureTickets,
                GateRequest, Journal, SotClient, Ticket, TicketProvider, TicketState};
use crate::{build_plan, canon_hostname, canon_interface, canon_json, materiality_hash,
            redact, sha256_hex, Plan};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn arr<'a>(v: &'a Value, k: &str) -> Vec<&'a Value> {
    v.get(k).and_then(|x| x.as_array()).map(|a| a.iter().collect()).unwrap_or_default()
}
pub fn dedup_key(serial: &str, object: &str, class: &str, direction: &str) -> String {
    format!("{serial}|{object}|{class}|{direction}")
}
fn security_relevant(class: &str, object: &str) -> bool {
    matches!(class, "emergency-unreconciled" | "reparenting")
        || object.contains("mgmt_ip") || object.starts_with("vlan")
        || object.contains("vrf")
}

// ---------- state ----------
pub fn load_state(path: &str) -> Value {
    std::fs::read_to_string(path).ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({"cycle": 0, "items": {}, "flap_history": {},
            "last_observed": {}, "audit": [], "apply_records": {}}))
}
pub fn save_state(path: &str, state: &Value) -> Result<(), String> {
    std::fs::write(path, serde_json::to_string_pretty(state).unwrap())
        .map_err(|e| e.to_string())
}
fn audit(state: &mut Value, kind: &str, fields: Value) {
    let cycle = state["cycle"].as_u64().unwrap_or(0);
    let mut e = json!({"cycle": cycle, "ts_unix": now_unix(), "kind": kind});
    if let (Value::Object(m), Value::Object(f)) = (&mut e, fields) {
        for (k, v) in f { m.insert(k, v); }
    }
    state["audit"].as_array_mut().unwrap().push(e);
}

// ---------- single-flight lock ----------
pub struct CycleLock { path: String }
impl CycleLock {
    pub fn acquire(state_path: &str) -> Result<CycleLock, String> {
        let path = format!("{state_path}.lock");
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                use std::io::Write;
                let _ = writeln!(f, "pid {} ts {}", std::process::id(), now_unix());
                Ok(CycleLock { path })
            }
            Err(_) => Err(format!(
                "single-flight: cycle lock {path} held; refusing overlapping cycle")),
        }
    }
}
impl Drop for CycleLock {
    fn drop(&mut self) { let _ = std::fs::remove_file(&self.path); }
}

// ---------- cables proposal-first ----------
/// CDP/LLDP neighbours from observed export. Proposal only when both ends
/// report each other, neighbour known, evidence fresh. One-sided/stale =
/// parked with spoof/stale warning. Never creates a cable in M3.
pub fn cable_proposals(observed: &Value, intended: &Value, cycle: u64,
                       ttl_cycles: u64, max_age_secs: i64) -> Vec<Value> {
    let known_serials: BTreeSet<String> = arr(observed, "devices").iter()
        .chain(arr(intended, "devices").iter()).map(|d| s(d, "serial")).collect();
    let known_hosts: BTreeSet<String> = arr(observed, "devices").iter()
        .chain(arr(intended, "devices").iter())
        .map(|d| canon_hostname(&s(d, "hostname"))).collect();
    // index reports: (serial, local_iface) -> (neighbour_serial, neighbour_iface)
    let mut reports: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
    for d in arr(observed, "devices") {
        for n in arr(d, "neighbours") {
            reports.insert((s(d, "serial"), canon_interface(&s(n, "local_interface"))),
                (s(n, "neighbour_serial"), canon_interface(&s(n, "neighbour_interface"))));
        }
    }
    // intended cables for move detection: (serial, iface) -> (peer_serial, peer_iface)
    let mut intended_cables: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
    for c in arr(intended, "cables") {
        intended_cables.insert((s(c, "a_serial"), canon_interface(&s(c, "a_interface"))),
            (s(c, "b_serial"), canon_interface(&s(c, "b_interface"))));
        intended_cables.insert((s(c, "b_serial"), canon_interface(&s(c, "b_interface"))),
            (s(c, "a_serial"), canon_interface(&s(c, "a_interface"))));
    }
    let mut out = vec![];
    let mut seen_pairs: BTreeSet<String> = BTreeSet::new();
    for d in arr(observed, "devices") {
        let serial = s(d, "serial");
        for n in arr(d, "neighbours") {
            let local = canon_interface(&s(n, "local_interface"));
            let peer_serial = s(n, "neighbour_serial");
            let peer_host = canon_hostname(&s(n, "neighbour_hostname"));
            let peer_iface = canon_interface(&s(n, "neighbour_interface"));
            let pair = format!("{serial}/{local}<->{peer_serial}/{peer_iface}");
            let pair_rev = format!("{peer_serial}/{peer_iface}<->{serial}/{local}");
            if seen_pairs.contains(&pair) || seen_pairs.contains(&pair_rev) { continue; }
            seen_pairs.insert(pair.clone());
            let age = n.get("age_secs").and_then(|x| x.as_i64()).unwrap_or(0);
            let reciprocal = reports.get(&(peer_serial.clone(), peer_iface.clone()))
                == Some(&(serial.clone(), local.clone()));
            let known = known_serials.contains(&peer_serial)
                || (!peer_host.is_empty() && known_hosts.contains(&peer_host));
            let (state, warning) = if !known {
                ("parked-unknown-neighbour", "neighbour not in observed/intended; parked, not dropped")
            } else if age > max_age_secs {
                ("parked-stale-evidence", "neighbour evidence stale; possible spoof/stale LLDP, human review")
            } else if !reciprocal {
                ("parked-one-sided", "only one end reports link; possible spoof, human review")
            } else if let Some(cur) = intended_cables.get(&(serial.clone(), local.clone())) {
                if *cur == (peer_serial.clone(), peer_iface.clone()) {
                    ("already-documented", "")
                } else {
                    ("cable-move-removal-plus-create",
                     "termination moved: removal+create approval, never re-point")
                }
            } else {
                ("proposal", "")
            };
            out.push(json!({
                "pair": pair, "a_serial": serial, "a_interface": local,
                "b_serial": peer_serial, "b_hostname": peer_host, "b_interface": peer_iface,
                "protocol": s(n, "protocol"), "age_secs": age,
                "reciprocal": reciprocal, "state": state, "warning": warning,
                "executable": false, "auto_created": false,
                "approval_required": state != "already-documented",
                "created_cycle": cycle, "expires_cycle": cycle + ttl_cycles,
                "materiality_hash": materiality_hash("cable-proposal",
                    &json!({"pair": pair, "state": state}), "mapping-1"),
            }));
        }
    }
    out
}

// ---------- scheduled cycle (read/plan only) ----------
pub struct CycleReport {
    pub cycle: u64, pub plan: Plan, pub snapshot_path: String,
    pub new_items: usize, pub aged_items: usize, pub closed: Vec<String>,
    pub flagged: Vec<String>, pub escalated: Vec<String>,
    pub cables: Vec<Value>, pub counts: BTreeMap<String, usize>,
}

/// One scheduled cycle. No SoT/ticket/CTM client parameters exist here:
/// zero external writes by construction. Local state + snapshot only.
pub fn run_cycle(state_path: &str, snapshot_dir: &str, observed: &Value,
                 intended: &Value, mapping: &Value) -> Result<CycleReport, String> {
    let _lock = CycleLock::acquire(state_path)?;
    let mut state = load_state(state_path);
    let cycle = state["cycle"].as_u64().unwrap_or(0) + 1;
    state["cycle"] = json!(cycle);
    let plan = build_plan(observed, intended, mapping)?;
    let run_id = observed.get("manifest").map(|m| s(m, "run_id")).unwrap_or_default();

    // last-observed local metadata only (R5): never SoT fact
    for d in arr(observed, "devices") {
        state["last_observed"][s(d, "serial")] =
            json!({"cycle": cycle, "run_id": run_id, "label": "last observed"});
    }

    let resolutions: BTreeMap<String, &Value> = arr(observed, "resolutions").iter()
        .map(|r| (s(r, "dedup_key"), *r)).collect();
    let mut current_keys: BTreeSet<String> = BTreeSet::new();
    let (mut new_items, mut aged_items) = (0usize, 0usize);
    let mut escalated = vec![];
    let mut pending_audits: Vec<(String, Value)> = vec![];

    for item in &plan.items {
        if item.class == "no-op" { continue; }
        let key = dedup_key(&item.device_serial, &item.object, &item.class,
                            &item.direction_suggestion);
        current_keys.insert(key.clone());
        // flap history per device|object across classes
        let flap_key = format!("{}|{}", item.device_serial, item.object);
        let hist = state["flap_history"][&flap_key].as_array().cloned().unwrap_or_default();
        let mut hist: Vec<Value> = hist;
        if hist.last().and_then(|x| x.as_str()) != Some(item.class.as_str()) {
            hist.push(json!(item.class));
        }
        let transitions = hist.len().saturating_sub(1);
        state["flap_history"][&flap_key] = json!(hist);

        let items = state["items"].as_object_mut().unwrap();
        match items.get_mut(&key) {
            None => {
                new_items += 1;
                items.insert(key.clone(), json!({
                    "dedup_key": key, "class": item.class, "serial": item.device_serial,
                    "object": item.object, "direction": item.direction_suggestion,
                    "detail": item.detail, "state": "detected-no-ticket",
                    "ticket_id": "", "materiality_hash": item.materiality_hash,
                    "evidence_hash": plan.evidence_hash, "plan_id": plan.plan_id,
                    "first_cycle": cycle, "last_cycle": cycle, "age_cycles": 1,
                    "snooze_until_cycle": 0, "rejected_cycle": 0,
                    "cooldown_cycles": 0, "apply_id": "", "approval_voided": false,
                    "security_relevant": security_relevant(&item.class, &item.object),
                }));
                pending_audits.push(("item-detected".into(), json!({"dedup_key": key,
                    "note": "detected - no ticket, awaiting user decision"})));
            }
            Some(tracked) => {
                aged_items += 1;
                let age = tracked["age_cycles"].as_u64().unwrap_or(1) + 1;
                tracked["age_cycles"] = json!(age);
                tracked["last_cycle"] = json!(cycle);
                tracked["detail"] = json!(item.detail);
                // material change on ticketed item: evidence updates on same
                // ticket, approval voided (sync locked again)
                if tracked["materiality_hash"].as_str() != Some(&item.materiality_hash) {
                    if !s(tracked, "ticket_id").is_empty()
                        && matches!(s(tracked, "state").as_str(),
                                    "ticket-approved" | "ticket-pending") {
                        tracked["approval_voided"] = json!(true);
                        tracked["state"] = json!("approval-voided-material-change");
                        pending_audits.push(("approval-voided".into(), json!({"dedup_key": key,
                            "ticket_id": tracked["ticket_id"],
                            "note": "evidence updated on same ticket; material change voids approval"})));
                    }
                    tracked["materiality_hash"] = json!(item.materiality_hash);
                }
                tracked["evidence_hash"] = json!(plan.evidence_hash);
                tracked["plan_id"] = json!(plan.plan_id);
                // snooze expiry
                let until = tracked["snooze_until_cycle"].as_u64().unwrap_or(0);
                if s(tracked, "state") == "snoozed" && cycle > until {
                    tracked["state"] = json!("detected-no-ticket");
                    pending_audits.push(("snooze-expired".into(), json!({"dedup_key": key})));
                }
                if transitions >= 3 && s(tracked, "state") != "escalated-flapping" {
                    tracked["state"] = json!("escalated-flapping");
                    escalated.push(key.clone());
                    pending_audits.push(("flap-escalated".into(), json!({"dedup_key": key,
                        "transitions": transitions})));
                }
            }
        }
    }

    for (kind, fields) in pending_audits { audit(&mut state, &kind, fields); }
    // disappeared items: closed-loop verification (Q2/R4)
    let (mut closed, mut flagged) = (vec![], vec![]);
    let keys: Vec<String> = state["items"].as_object().unwrap().keys().cloned().collect();
    for key in keys {
        if current_keys.contains(&key) { continue; }
        let tracked = &state["items"][&key];
        if matches!(s(tracked, "state").as_str(),
                    "closed-verified" | "flagged-direct-write") { continue; }
        let res = resolutions.get(&key);
        let via = res.map(|r| s(r, "via")).unwrap_or_default();
        let apply_id = res.map(|r| s(r, "apply_id")).unwrap_or_default();
        let fresh = res.map(|r| s(r, "verified_run_id"))
            .map(|v| !v.is_empty() && v != s(tracked, "evidence_run_id"))
            .unwrap_or(false);
        let emergency = s(tracked, "class") == "emergency-unreconciled";
        let (new_state, note) = if via == "direct-write" {
            ("flagged-direct-write",
             "resolved via direct write - FLAGGED not closed; audited closure required, emergency retro ticket mandatory if emergency")
        } else if via == "rollback" {
            ("closed-rollback", "reappeared-then-rolled-back distinguished from new change")
        } else if !apply_id.is_empty() && fresh {
            ("closed-verified", "apply-id correlated, fresh collection shows no-op")
        } else if !apply_id.is_empty() {
            ("pending-verify", "apply recorded but no fresh collection yet; not closed")
        } else if emergency {
            ("flagged-direct-write",
             "emergency item disappeared without ticket path - flagged, retro ticket mandatory")
        } else {
            ("closed-unexplained", "item gone without apply record; human review, not silent success")
        };
        if new_state == "pending-verify" { continue; }
        state["items"][&key]["state"] = json!(new_state);
        state["items"][&key]["apply_id"] = json!(apply_id);
        audit(&mut state, "item-closure", json!({"dedup_key": key,
            "state": new_state, "via": via, "note": note}));
        if new_state.starts_with("flagged") { flagged.push(key); } else { closed.push(key); }
    }
    // reappearing after verified closure = failed apply, flagged
    for key in &current_keys {
        let tracked = state["items"][key].clone();
        if s(&tracked, "state") == "closed-verified" {
            state["items"][key]["state"] = json!("reappeared-after-apply");
            audit(&mut state, "reappeared-after-apply", json!({"dedup_key": key,
                "apply_id": tracked["apply_id"],
                "note": "failed apply flagged, not a fresh undocumented change"}));
            escalated.push(key.clone());
        }
    }

    let cables = cable_proposals(observed, intended, cycle, 10, 3600);
    state["cable_proposals"] = json!(cables);
    audit(&mut state, "cycle-complete", json!({"plan_id": plan.plan_id,
        "new_items": new_items, "aged_items": aged_items,
        "zero_write": {"forgesot_writes": 0, "tickets_raised": 0,
                       "ctm_executions": 0, "device_ssh": 0}}));

    // immutable snapshot per cycle: create_new, never overwrite under review
    std::fs::create_dir_all(snapshot_dir).map_err(|e| e.to_string())?;
    let snapshot_path = format!("{snapshot_dir}/cycle-{cycle}-{}.json", plan.plan_id);
    let snapshot = json!({"cycle": cycle, "plan": serde_json::to_value(&plan).unwrap(),
        "cable_proposals": cables, "items": state["items"]});
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&snapshot_path) {
        Ok(mut f) => {
            use std::io::Write;
            writeln!(f, "{}", serde_json::to_string_pretty(&snapshot).unwrap())
                .map_err(|e| e.to_string())?;
        }
        Err(_) => return Err(format!("snapshot {snapshot_path} exists; immutable, refusing overwrite")),
    }
    save_state(state_path, &state)?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_, it) in state["items"].as_object().unwrap() {
        *counts.entry(s(it, "state")).or_default() += 1;
    }
    Ok(CycleReport { cycle, plan, snapshot_path, new_items, aged_items,
        closed, flagged, escalated, cables, counts })
}

// ---------- snooze / rejected lifecycle ----------
pub fn snooze(state_path: &str, key: &str, by: &str, reason: &str,
              cycles: u64) -> Result<Value, String> {
    if by.is_empty() || reason.trim().is_empty() {
        return Err("snooze denied: user + reason required (audited)".into());
    }
    let mut state = load_state(state_path);
    let cycle = state["cycle"].as_u64().unwrap_or(0);
    let item = state["items"].get_mut(key).ok_or("item not found")?;
    if item["security_relevant"].as_bool() == Some(true) {
        return Err("snooze denied: security-relevant item (mgmt/vlan/vrf/emergency/reparenting) cannot be snoozed".into());
    }
    item["state"] = json!("snoozed");
    item["snooze_until_cycle"] = json!(cycle + cycles);
    let out = item.clone();
    audit(&mut state, "item-snoozed", json!({"dedup_key": key, "by": by,
        "reason": redact(reason), "until_cycle": cycle + cycles}));
    save_state(state_path, &state)?;
    Ok(out)
}
pub fn mark_rejected(state_path: &str, key: &str, by: &str,
                     cooldown_cycles: u64) -> Result<Value, String> {
    let mut state = load_state(state_path);
    let cycle = state["cycle"].as_u64().unwrap_or(0);
    let item = state["items"].get_mut(key).ok_or("item not found")?;
    item["state"] = json!("rejected-locked");
    item["rejected_cycle"] = json!(cycle);
    item["cooldown_cycles"] = json!(cooldown_cycles);
    let out = item.clone();
    audit(&mut state, "item-rejected", json!({"dedup_key": key, "by": by,
        "cooldown_cycles": cooldown_cycles,
        "note": "sync stays locked; re-raise needs cooldown + new justification"}));
    save_state(state_path, &state)?;
    Ok(out)
}

// ---------- undocumented/conflict ticket flow (explicit raise only) ----------
pub fn item_raise_ticket(state_path: &str, ticket_file: &str, key: &str,
                         ticket_id: &str, raiser: &str, justification: &str,
                         journal_path: Option<&str>) -> Result<Ticket, String> {
    if raiser.is_empty() { return Err("raiser identity required".into()); }
    let mut state = load_state(state_path);
    let cycle = state["cycle"].as_u64().unwrap_or(0);
    let item = state["items"].get(key).cloned().ok_or("item not found")?;
    if !matches!(s(&item, "class").as_str(),
                 "undocumented" | "conflict" | "baseline-create" | "reparenting"
                 | "emergency-unreconciled") {
        return Err(format!("ticket raise refused for class {} (sync-to-sot items only)",
            s(&item, "class")));
    }
    if s(&item, "state") == "rejected-locked" {
        let ready = item["rejected_cycle"].as_u64().unwrap_or(0)
            + item["cooldown_cycles"].as_u64().unwrap_or(0);
        if cycle < ready {
            return Err(format!("re-raise blocked: cooldown until cycle {ready} (now {cycle})"));
        }
        if justification.trim().is_empty() {
            return Err("re-raise after rejection needs new justification".into());
        }
    }
    if !s(&item, "ticket_id").is_empty()
        && s(&item, "state") != "approval-voided-material-change" {
        return Err(format!("item already has ticket {}; no duplicates, evidence updates on same ticket",
            s(&item, "ticket_id")));
    }
    let hash = s(&item, "materiality_hash");
    let ticket = Ticket { ticket_id: ticket_id.into(), sys_id: String::new(),
        instance: "lab-fixture".into(), state: TicketState::Pending,
        raiser: raiser.into(), approver: String::new(),
        direction: "sync-to-sot".into(), batch_hash: hash.clone(),
        line_hashes: [(s(&item, "serial"), hash)].into_iter().collect(),
        expires_at_unix: now_unix() + 86400, content_version: "1".into() };
    let provider = FixtureTickets { path: ticket_file.into() };
    let raised = provider.raise(&ticket,
        &format!("{} {} justification={}", s(&item, "class"), key, redact(justification)))?;
    state["items"][key]["ticket_id"] = json!(ticket_id);
    state["items"][key]["state"] = json!("ticket-pending");
    state["items"][key]["approval_voided"] = json!(false);
    audit(&mut state, "ticket-raised-explicit", json!({"dedup_key": key,
        "ticket_id": ticket_id, "raiser": raiser,
        "note": "user Approve & Raise Ticket action; never auto-raised"}));
    save_state(state_path, &state)?;
    if let Some(j) = journal_path {
        Journal::open(j)?.append("ticket-raised", json!({"ticket_id": ticket_id,
            "dedup_key": key, "raiser": raiser}))?;
    }
    Ok(raised)
}

/// Sync unlock check for one item: reuses M2 capability gate exactly.
pub fn item_sync_check(state_path: &str, ticket_file: &str, key: &str,
                       raiser: &str, apply_user: &str) -> Result<String, String> {
    let state = load_state(state_path);
    let item = state["items"].get(key).ok_or("item not found")?;
    if item["approval_voided"].as_bool() == Some(true) {
        return Err("sync locked: approval voided by material evidence change".into());
    }
    let ticket_id = s(item, "ticket_id");
    if ticket_id.is_empty() {
        return Err("sync locked: no ticket (detected, awaiting Approve & Raise Ticket)".into());
    }
    let provider = FixtureTickets { path: ticket_file.into() };
    let ticket = provider.get(&ticket_id)?;
    let hash = s(item, "materiality_hash");
    let req = GateRequest { direction: "sync-to-sot".into(), batch_hash: hash.clone(),
        line_hashes: [(s(item, "serial"), hash)].into_iter().collect(),
        raiser: raiser.into(), apply_user: apply_user.into(),
        now_unix: now_unix(), consumed: BTreeSet::new() };
    verify_capability(&ticket, &req)?;
    Ok(format!("sync unlocked for {key} via ticket {ticket_id} approver {}",
        ticket.approver))
}

// ---------- ForgeCTM handoff ----------
/// Build handoff payload for documented-not-observed items a human confirmed.
/// Emergency items excluded (no rollback push over unreconciled emergency).
pub fn build_handoff(state_path: &str, confirmed_keys: &[String], confirmer: &str,
                     provenance: &Value) -> Result<Value, String> {
    if confirmer.is_empty() { return Err("handoff denied: human confirmer required".into()); }
    if confirmed_keys.is_empty() {
        return Err("handoff denied: no human-confirmed items (never auto-queued)".into());
    }
    let state = load_state(state_path);
    let mut items = vec![];
    for key in confirmed_keys {
        let item = state["items"].get(key)
            .ok_or_else(|| format!("handoff denied: item {key} not found"))?;
        if s(item, "class") == "emergency-unreconciled" {
            return Err(format!("handoff denied: {key} emergency-unreconciled, no rollback push"));
        }
        if s(item, "class") != "documented-not-observed" {
            return Err(format!("handoff denied: {key} class {} is not documented-not-observed drift",
                s(item, "class")));
        }
        let prov = provenance.get(key).cloned().unwrap_or_else(|| json!({
            "provenance_class": "human-engineered", "source": "forgesot-intended"}));
        items.push(json!({"dedup_key": key, "serial": item["serial"],
            "object": item["object"], "detail": item["detail"],
            "materiality_hash": item["materiality_hash"],
            "direction": "push-to-device", "provenance": prov,
            "age_cycles": item["age_cycles"]}));
    }
    let payload = json!({
        "schema": "forgesot-populator/forgectm-handoff/1",
        "plan_id": state["items"][&confirmed_keys[0]]["plan_id"],
        "direction": "push-to-device", "human_confirmed_by": confirmer,
        "auto_queued": false, "executable": false,
        "requires_forgectm": ["simulation", "separation-of-duties approval",
            "hash-pinned push plan", "RunForge execution", "pre/post checks", "rollback"],
        "adaptor_never_pushes_device": true, "items": items,
        "note": "ForgeCTM has no external drift intake route; operator creates push plan from render/remediation inside ForgeCTM. Approval never bypassed.",
    });
    let mut out = payload.clone();
    out["handoff_hash"] = json!(sha256_hex(canon_json(&payload).as_bytes()));
    Ok(out)
}

/// Deliver handoff to lab ForgeCTM: verify health + device, request advisory
/// remediation plan (real route). Does NOT create/approve/submit push plan.
pub fn deliver_handoff(ctm_base: &str, token: &str, payload: &Value,
                       ctm_device_id: i64) -> Result<Value, String> {
    let auth = format!("Bearer {token}");
    let (status, _, health) = http_request(ctm_base, "GET", "/api/health", None,
        &[("Authorization", &auth)])?;
    if status != 200 { return Err(format!("ForgeCTM health HTTP {status}")); }
    let (status, _, device) = http_request(ctm_base, "GET",
        &format!("/api/devices/{ctm_device_id}"), None, &[("Authorization", &auth)])?;
    if status != 200 { return Err(format!("ForgeCTM device {ctm_device_id} HTTP {status}")); }
    let (status, _, plan) = http_request(ctm_base, "POST", "/api/remediation-plans",
        Some(&json!({"device_id": ctm_device_id, "include_drift": true})),
        &[("Authorization", &auth)])?;
    if status != 201 {
        return Err(format!("ForgeCTM remediation-plans HTTP {status}: {}",
            redact(&plan.to_string())));
    }
    Ok(json!({"delivered": true, "ctm_health": health.get("status").cloned().unwrap_or(json!("ok")),
        "ctm_device": device.get("name").cloned().unwrap_or(json!(ctm_device_id)),
        "advisory_remediation_plan_id": plan.get("id").cloned().unwrap_or(json!(null)),
        "advisory": true, "executable": false,
        "push_plan_created": false, "approval_bypassed": false,
        "handoff_hash": payload["handoff_hash"],
        "note": "advisory remediation requested in ForgeCTM; push plan + SoD approval remain ForgeCTM operator actions"}))
}

// ---------- intended fetch from lab ForgeSoT (GET only, view token) ----------
pub fn fetch_intended(client: &SotClient) -> Result<Value, String> {
    let devices = client.list("devices", &[])?;
    let vlans = client.list("vlans", &[])?;
    let mut out_devices = vec![];
    for d in &devices {
        let ifaces = client.list("interfaces", &[("device_id", &s(d, "id"))])?;
        out_devices.push(json!({
            "serial": s(d, "serial"), "hostname": s(d, "name"),
            "mgmt_ip": "", "platform": "", "last_observed": "",
            "provenance_class": if s(d, "source") == "forgesot-populator" {
                "machine-accepted" } else { "human-engineered" },
            "interfaces": ifaces.iter().map(|i| json!({
                "name": s(i, "name"), "mode": s(i, "mode"),
                "description": s(i, "description"), "vlans": [], "vrf": "",
                "admin_status": if i.get("enabled").and_then(|x| x.as_bool()) == Some(false) {
                    "down" } else { "up" }, "ips": []})).collect::<Vec<_>>(),
            "vlans": vlans.iter().map(|v| json!({
                "id": v.get("vid").cloned().unwrap_or(json!(0)),
                "name": s(v, "name")})).collect::<Vec<_>>(),
        }));
    }
    Ok(json!({"devices": out_devices, "source": "forgesot-readonly-get"}))
}

pub fn cycle_report(r: &CycleReport) -> String {
    format!("M3 scheduled cycle {} complete (read/plan only, zero external writes)\n\
        plan_id {} snapshot {}\nnew {} aged {} closed {:?} flagged {:?} escalated {:?}\n\
        item states {:?}\ncable proposals {}\n\
        no ForgeSoT write, no ticket raised, no ForgeCTM execution, no device SSH\n",
        r.cycle, r.plan.plan_id, r.snapshot_path, r.new_items, r.aged_items,
        r.closed, r.flagged, r.escalated, r.counts, r.cables.len())
}
