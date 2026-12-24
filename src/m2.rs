//! M2 lab sync: manual baseline + ticket-gated create-only sync to lab ForgeSoT.
//! Honest scope: ForgeSoT has RBAC entity/action grants but NO approval-capability
//! verification (checked in src/api.rs/auth.rs 2026-12-19) — the capability gate
//! lives adaptor-side here; ForgeSoT atomic server-side authz remains a gap.
//! Adaptor token gets view/add (+change on device only, for primary-IP PATCH),
//! never delete. Tickets: fixture provider (lab) + itsm-bridge HTTP provider
//! (code path, not live-verified in M2).

use crate::{canon_hostname, canon_interface, canon_json, canon_vlans, materiality_hash,
            redact, sha256_hex, BATCH_CAP};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}
pub fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}
fn arr<'a>(v: &'a Value, k: &str) -> Vec<&'a Value> {
    v.get(k).and_then(|x| x.as_array()).map(|a| a.iter().collect()).unwrap_or_default()
}
pub fn slugify(x: &str) -> String {
    let mut out = String::new();
    for c in x.trim().to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() { out.push(c); }
        else if !out.ends_with('-') && !out.is_empty() { out.push('-'); }
    }
    out.trim_matches('-').to_string()
}

// ---------- journal: append-only, hash-chained (P0 #6/Q1) ----------
pub struct Journal { pub path: String, seq: u64, prev: String }
impl Journal {
    pub fn open(path: &str) -> Result<Journal, String> {
        let mut seq = 0u64; let mut prev = "genesis".to_string();
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let e: Value = serde_json::from_str(line)
                    .map_err(|e| format!("journal corrupt: {e}"))?;
                seq = e.get("seq").and_then(|x| x.as_u64()).unwrap_or(0);
                prev = s(&e, "entry_hash");
            }
        }
        Ok(Journal { path: path.into(), seq, prev })
    }
    pub fn append(&mut self, kind: &str, fields: Value) -> Result<Value, String> {
        self.seq += 1;
        let mut e = Map::new();
        e.insert("seq".into(), json!(self.seq));
        e.insert("ts_unix".into(), json!(now_unix()));
        e.insert("kind".into(), json!(kind));
        e.insert("prev_hash".into(), json!(self.prev));
        if let Value::Object(m) = fields { for (k, v) in m { e.insert(k, v); } }
        let hash = sha256_hex(canon_json(&Value::Object(e.clone())).as_bytes());
        e.insert("entry_hash".into(), json!(hash));
        let entry = Value::Object(e);
        let mut f = std::fs::OpenOptions::new().create(true).append(true)
            .open(&self.path).map_err(|x| x.to_string())?;
        writeln!(f, "{}", canon_json(&entry)).map_err(|x| x.to_string())?;
        self.prev = hash;
        Ok(entry)
    }
    pub fn entries(path: &str) -> Result<Vec<Value>, String> {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        text.lines().filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).map_err(|e| e.to_string())).collect()
    }
    pub fn verify(path: &str) -> Result<usize, String> {
        let entries = Self::entries(path)?;
        let mut prev = "genesis".to_string();
        for e in &entries {
            if s(e, "prev_hash") != prev { return Err(format!("journal chain broken at seq {}", e["seq"])); }
            let mut body = e.as_object().cloned().unwrap_or_default();
            let claimed = s(e, "entry_hash");
            body.remove("entry_hash");
            if sha256_hex(canon_json(&Value::Object(body)).as_bytes()) != claimed {
                return Err(format!("journal entry tampered at seq {}", e["seq"]));
            }
            prev = claimed;
        }
        Ok(entries.len())
    }
    /// Serials whose capability line was already consumed for this ticket+hash.
    pub fn consumed_serials(path: &str, ticket_id: &str, batch_hash: &str) -> BTreeSet<String> {
        Self::entries(path).unwrap_or_default().iter()
            .filter(|e| s(e, "kind") == "capability-consumed"
                && s(e, "ticket_id") == ticket_id && s(e, "batch_hash") == batch_hash)
            .map(|e| s(e, "serial")).collect()
    }
}

// ---------- tickets ----------
#[derive(Debug, Clone, PartialEq)]
pub enum TicketState { Approved, Rejected, Cancelled, Pending, Unknown, Expired, Revoked }
impl TicketState {
    pub fn parse(x: &str) -> TicketState {
        match x.to_ascii_lowercase().as_str() {
            "approved" | "approve" => TicketState::Approved,
            "rejected" | "reject" => TicketState::Rejected,
            "cancelled" | "canceled" | "withdrawn" => TicketState::Cancelled,
            "pending" | "requested" | "in_approval" | "new" => TicketState::Pending,
            "expired" => TicketState::Expired,
            "revoked" | "reopened" => TicketState::Revoked,
            _ => TicketState::Unknown, // fail closed
        }
    }
    pub fn name(&self) -> &'static str {
        match self { TicketState::Approved => "approved", TicketState::Rejected => "rejected",
            TicketState::Cancelled => "cancelled", TicketState::Pending => "pending",
            TicketState::Unknown => "unknown", TicketState::Expired => "expired",
            TicketState::Revoked => "revoked" }
    }
}

#[derive(Debug, Clone)]
pub struct Ticket {
    pub ticket_id: String, pub sys_id: String, pub instance: String,
    pub state: TicketState, pub raiser: String, pub approver: String,
    pub direction: String, pub batch_hash: String,
    pub line_hashes: BTreeMap<String, String>, // serial -> materiality hash
    pub expires_at_unix: i64, pub content_version: String,
}
impl Ticket {
    pub fn from_json(v: &Value) -> Ticket {
        let mut lines = BTreeMap::new();
        if let Some(o) = v.get("line_hashes").and_then(|x| x.as_object()) {
            for (k, val) in o { lines.insert(k.clone(), val.as_str().unwrap_or("").into()); }
        }
        Ticket { ticket_id: s(v, "ticket_id"), sys_id: s(v, "sys_id"),
            instance: s(v, "instance"), state: TicketState::parse(&s(v, "state")),
            raiser: s(v, "raiser"), approver: s(v, "approver"),
            direction: s(v, "direction"), batch_hash: s(v, "batch_hash"),
            line_hashes: lines,
            expires_at_unix: v.get("expires_at_unix").and_then(|x| x.as_i64()).unwrap_or(0),
            content_version: s(v, "content_version") }
    }
    pub fn to_json(&self) -> Value {
        json!({"ticket_id": self.ticket_id, "sys_id": self.sys_id, "instance": self.instance,
            "state": self.state.name(), "raiser": self.raiser, "approver": self.approver,
            "direction": self.direction, "batch_hash": self.batch_hash,
            "line_hashes": self.line_hashes, "expires_at_unix": self.expires_at_unix,
            "content_version": self.content_version})
    }
}

pub trait TicketProvider {
    fn get(&self, ticket_id: &str) -> Result<Ticket, String>;
    fn raise(&self, ticket: &Ticket, summary: &str) -> Result<Ticket, String>;
    fn label(&self) -> &'static str;
}

/// Fixture provider: lab only, clearly labelled. State lives in a JSON file
/// the operator controls; decide() simulates the ITSM approver (not live).
pub struct FixtureTickets { pub path: String }
impl FixtureTickets {
    fn load(&self) -> Value {
        std::fs::read_to_string(&self.path).ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| json!({"tickets": []}))
    }
    fn save(&self, v: &Value) -> Result<(), String> {
        std::fs::write(&self.path, serde_json::to_string_pretty(v).unwrap())
            .map_err(|e| e.to_string())
    }
    pub fn decide(&self, ticket_id: &str, approver: &str, state: &str) -> Result<Ticket, String> {
        let mut doc = self.load();
        let tickets = doc.get_mut("tickets").and_then(|t| t.as_array_mut())
            .ok_or("ticket file malformed")?;
        for t in tickets.iter_mut() {
            if s(t, "ticket_id") == ticket_id {
                if approver == s(t, "raiser") {
                    return Err("self-approval blocked: approver == raiser".into());
                }
                t["state"] = json!(state);
                t["approver"] = json!(approver);
                let out = Ticket::from_json(t);
                self.save(&doc)?;
                return Ok(out);
            }
        }
        Err(format!("ticket {ticket_id} not found (forged or wrong provider)"))
    }
}
impl TicketProvider for FixtureTickets {
    fn get(&self, ticket_id: &str) -> Result<Ticket, String> {
        for t in arr(&self.load(), "tickets") {
            if s(t, "ticket_id") == ticket_id { return Ok(Ticket::from_json(t)); }
        }
        Err(format!("ticket {ticket_id} not found (forged reference or never raised)"))
    }
    fn raise(&self, ticket: &Ticket, _summary: &str) -> Result<Ticket, String> {
        let mut doc = self.load();
        if arr(&doc, "tickets").iter().any(|t| s(t, "ticket_id") == ticket.ticket_id) {
            return Err(format!("ticket {} already exists; no duplicates", ticket.ticket_id));
        }
        doc["tickets"].as_array_mut().ok_or("ticket file malformed")?
            .push(ticket.to_json());
        self.save(&doc)?;
        Ok(ticket.clone())
    }
    fn label(&self) -> &'static str { "fixture-ticket-provider (lab, NOT live ITSM)" }
}

/// itsm-bridge HTTP provider: POST/GET /v1/instances/{instance}/change[/{id}]
/// with X-API-Key from env. Code path only in M2 — not live-verified here.
/// Approval hash/direction binding is carried in the change description and
/// re-read on get(); approver identity from approval_state/approver fields
/// when the vendor record exposes them, else empty -> gate fails closed.
pub struct ItsmBridgeTickets { pub base: String, pub instance: String, pub api_key: String }
impl TicketProvider for ItsmBridgeTickets {
    fn get(&self, ticket_id: &str) -> Result<Ticket, String> {
        let (status, _, body) = http_request(&self.base, "GET",
            &format!("/v1/instances/{}/change/{}", self.instance, url_encode(ticket_id)),
            None, &[("X-API-Key", &self.api_key)])?;
        if status != 200 { return Err(format!("itsm-bridge get ticket HTTP {status}")); }
        let rec = body.get("record").cloned().unwrap_or(body.clone());
        let desc = s(&rec, "description");
        let grab = |k: &str| desc.split_whitespace()
            .find_map(|w| w.strip_prefix(&format!("{k}="))).unwrap_or("").to_string();
        Ok(Ticket { ticket_id: ticket_id.into(),
            sys_id: s(&rec, "external_id"), instance: self.instance.clone(),
            state: TicketState::parse(&s(&rec, "approval_state")),
            raiser: grab("raiser"), approver: s(&rec, "approver"),
            direction: grab("direction"), batch_hash: grab("batch_hash"),
            line_hashes: BTreeMap::new(),
            expires_at_unix: grab("expires_at_unix").parse().unwrap_or(0),
            content_version: s(&rec, "updated_at") })
    }
    fn raise(&self, ticket: &Ticket, summary: &str) -> Result<Ticket, String> {
        let desc = format!("{} raiser={} direction={} batch_hash={} expires_at_unix={}",
            redact(summary), ticket.raiser, ticket.direction, ticket.batch_hash,
            ticket.expires_at_unix);
        let payload = json!({"record": {"title": format!("ForgeSoT populator baseline {}", ticket.ticket_id),
            "description": desc, "change_type": "normal"}, "dry_run": false});
        let (status, _, body) = http_request(&self.base, "POST",
            &format!("/v1/instances/{}/change", self.instance),
            Some(&payload), &[("X-API-Key", &self.api_key)])?;
        if !(200..300).contains(&status) {
            return Err(format!("itsm-bridge raise HTTP {status}: {}", redact(&body.to_string())));
        }
        let mut t = ticket.clone();
        t.sys_id = s(body.get("record").unwrap_or(&body), "external_id");
        Ok(t)
    }
    fn label(&self) -> &'static str { "itsm-bridge HTTP (not live-verified in M2)" }
}

// ---------- capability gate (adaptor-side; ForgeSoT has no such check) ----------
pub struct GateRequest {
    pub direction: String, pub batch_hash: String,
    pub line_hashes: BTreeMap<String, String>,
    pub raiser: String, pub apply_user: String, pub now_unix: i64,
    pub consumed: BTreeSet<String>,
}
/// Returns serials cleared to proceed (unconsumed lines). Every denial is a
/// distinct error; unknown anything fails closed.
pub fn verify_capability(ticket: &Ticket, req: &GateRequest) -> Result<Vec<String>, String> {
    if ticket.state != TicketState::Approved {
        return Err(format!("gate denied: ticket state {} (only approved proceeds; unknown fails closed)",
            ticket.state.name()));
    }
    if ticket.direction != req.direction {
        return Err(format!("gate denied: direction flip (ticket {}, requested {})",
            ticket.direction, req.direction));
    }
    if ticket.batch_hash != req.batch_hash {
        return Err("gate denied: batch materiality hash mismatch (evidence changed after approval)".into());
    }
    for (serial, hash) in &req.line_hashes {
        match ticket.line_hashes.get(serial) {
            Some(h) if h == hash => {}
            _ => return Err(format!("gate denied: line hash mismatch for {serial} (per-line void)")),
        }
    }
    if ticket.expires_at_unix > 0 && req.now_unix > ticket.expires_at_unix {
        return Err("gate denied: approval TTL expired (SoT-clock model)".into());
    }
    if ticket.raiser != req.raiser {
        return Err("gate denied: raiser mismatch vs ticket record".into());
    }
    if ticket.approver.is_empty() {
        return Err("gate denied: approver identity missing from ticket record".into());
    }
    if ticket.approver == ticket.raiser {
        return Err("gate denied: self-approval (approver == raiser)".into());
    }
    if req.apply_user.is_empty() || req.raiser.is_empty() {
        return Err("gate denied: per-user identity required (no shared/anonymous operator)".into());
    }
    let cleared: Vec<String> = req.line_hashes.keys()
        .filter(|serial| !req.consumed.contains(*serial)).cloned().collect();
    if cleared.is_empty() {
        return Err("gate denied: capability already consumed (single-use replay)".into());
    }
    Ok(cleared)
}

/// An identity that has actually been authenticated by the caller
/// (break-glass token hash matched against the users file, or a verified
/// OIDC session/Bearer JWT) — never a bare name typed into a request.
/// `auth_source` records how it was verified; anything else (including
/// "name-only") is rejected by `verify_direct_delete`, so a confirmer
/// name string alone can never authorize a delete.
#[derive(Debug, Clone, PartialEq)]
pub struct DirectDeleteParty {
    pub username: String,
    pub role: String,
    /// "break-glass" | "oidc-session" | "oidc-bearer"
    pub auth_source: String,
}
impl DirectDeleteParty {
    pub fn authenticated(username: &str, role: &str, auth_source: &str) -> Self {
        Self { username: username.into(), role: role.into(),
               auth_source: auth_source.into() }
    }
    fn check(&self, who: &str) -> Result<(), String> {
        if self.username.trim().is_empty() {
            return Err(format!("direct delete denied: {who} identity required"));
        }
        if !matches!(self.auth_source.as_str(),
                     "break-glass" | "oidc-session" | "oidc-bearer") {
            return Err(format!(
                "direct delete denied: {who} '{}' is not authenticated \
                 (auth_source '{}'); a name-only {who} is rejected — \
                 verified credentials/token/session required",
                self.username, self.auth_source));
        }
        if !matches!(self.role.as_str(), "admin" | "l3") {
            return Err(format!(
                "direct delete denied: {who} '{}' role {} cannot direct-delete \
                 (Admin/L3 only; adaptor neither)",
                self.username, self.role));
        }
        Ok(())
    }
}

/// Direct delete: second person final. Both parties must be authenticated
/// Admin/L3 users, confirmer != requester, reason required. A confirmer
/// supplied as a bare name string does not satisfy this — callers must
/// verify the confirmer's credentials/token/session server-side first
/// and pass the resulting identity.
pub fn verify_direct_delete(requester: &DirectDeleteParty,
                            confirmer: &DirectDeleteParty,
                            reason: &str) -> Result<(), String> {
    requester.check("requester")?;
    confirmer.check("confirmer")?;
    if confirmer.username == requester.username {
        return Err("direct delete denied: requester cannot confirm own delete \
                    (confirmer must be a distinct authenticated user)".into());
    }
    if reason.trim().is_empty() { return Err("direct delete denied: reason required".into()); }
    Ok(())
}

// ---------- minimal HTTP/1.1 client (lab http only; TLS is a prod gap) ----------
pub fn url_encode(x: &str) -> String {
    x.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}
fn parse_base(base: &str) -> Result<(String, u16), String> {
    let rest = base.strip_prefix("http://")
        .ok_or("only http:// lab URLs supported in M2 (TLS client is a prod gap)")?;
    let hostport = rest.trim_end_matches('/');
    match hostport.rsplit_once(':') {
        Some((h, p)) => Ok((h.into(), p.parse().map_err(|_| "bad port")?)),
        None => Ok((hostport.into(), 80)),
    }
}
/// Returns (status, headers lower-cased, json body). Token never logged.
pub fn http_request(base: &str, method: &str, path: &str, body: Option<&Value>,
                    headers: &[(&str, &str)]) -> Result<(u16, BTreeMap<String, String>, Value), String> {
    let (host, port) = parse_base(base)?;
    let mut stream = TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("connect {host}:{port}: {e}"))?;
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nhost: {host}:{port}\r\n\
        content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
        payload.len());
    for (k, v) in headers { req += &format!("{k}: {v}\r\n"); }
    req += "\r\n"; req += &payload;
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, mut body_text) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head.split_whitespace().nth(1)
        .and_then(|x| x.parse().ok()).ok_or("malformed HTTP response")?;
    let mut hdrs = BTreeMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let chunked;
    if hdrs.get("transfer-encoding").map(|v| v.contains("chunked")).unwrap_or(false) {
        chunked = decode_chunked(body_text);
        body_text = &chunked;
    }
    let json = if body_text.trim().is_empty() { json!({}) }
        else { serde_json::from_str(body_text).unwrap_or_else(|_| json!({"raw": redact(body_text)})) };
    Ok((status, hdrs, json))
}
fn decode_chunked(s: &str) -> String {
    let mut out = String::new(); let mut rest = s;
    loop {
        let Some((size_line, after)) = rest.split_once("\r\n") else { break };
        let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else { break };
        if size == 0 { break; }
        out.push_str(&after.chars().take(size).collect::<String>());
        let skip = after.char_indices().nth(size).map(|(i, _)| i).unwrap_or(after.len());
        rest = after[skip..].strip_prefix("\r\n").unwrap_or(&after[skip..]);
    }
    out
}
/// ForgeSoT clock model: HTTP Date header of the SoT server (authoritative
/// for TTL), parsed to unix. Falls back to local clock, labelled by caller.
pub fn parse_http_date(x: &str) -> Option<i64> {
    // "Sat, 19 Dec 2026 14:23:21 GMT"
    let parts: Vec<&str> = x.split_whitespace().collect();
    if parts.len() < 5 { return None; }
    let day: i64 = parts[1].parse().ok()?;
    let month = match parts[2] { "Jan"=>1,"Feb"=>2,"Mar"=>3,"Apr"=>4,"May"=>5,"Jun"=>6,
        "Jul"=>7,"Aug"=>8,"Sep"=>9,"Oct"=>10,"Nov"=>11,"Dec"=>12, _ => return None };
    let year: i64 = parts[3].parse().ok()?;
    let t: Vec<i64> = parts[4].split(':').filter_map(|p| p.parse().ok()).collect();
    if t.len() != 3 { return None; }
    // days from civil (Howard Hinnant algorithm)
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + t[0] * 3600 + t[1] * 60 + t[2])
}

// ---------- ForgeSoT client ----------
pub struct SotClient { pub base: String, pub token: String }
impl SotClient {
    pub fn request(&self, method: &str, path: &str, body: Option<&Value>,
                   extra: &[(&str, &str)]) -> Result<(u16, BTreeMap<String, String>, Value), String> {
        let auth = format!("Bearer {}", self.token);
        let mut h: Vec<(&str, &str)> = vec![("Authorization", &auth)];
        h.extend_from_slice(extra);
        http_request(&self.base, method, path, body, &h)
    }
    pub fn sot_now_unix(&self) -> (i64, &'static str) {
        if let Ok((200, hdrs, _)) = self.request("GET", "/api/v1/status", None, &[]) {
            if let Some(d) = hdrs.get("date") {
                if let Some(t) = parse_http_date(d) { return (t, "forgesot-http-date"); }
            }
        }
        (now_unix(), "local-clock-fallback")
    }
    pub fn list(&self, plural: &str, filters: &[(&str, &str)]) -> Result<Vec<Value>, String> {
        let q: Vec<String> = filters.iter()
            .map(|(k, v)| format!("{}={}", k, url_encode(v))).collect();
        let path = format!("/api/v1/{}?limit=1000{}", plural,
            if q.is_empty() { String::new() } else { format!("&{}", q.join("&")) });
        let (status, _, body) = self.request("GET", &path, None, &[])?;
        if status != 200 { return Err(format!("GET {plural} HTTP {status}: {}", redact(&body.to_string()))); }
        Ok(body.get("results").and_then(|r| r.as_array()).cloned().unwrap_or_default())
    }
    pub fn find_one(&self, plural: &str, filters: &[(&str, &str)]) -> Result<Option<Value>, String> {
        Ok(self.list(plural, filters)?.into_iter().next())
    }
    pub fn create(&self, plural: &str, body: &Value, idem: &str) -> Result<Value, String> {
        self.create_path(&format!("/api/v1/{plural}"), body, idem)
    }
    pub fn create_path(&self, path: &str, body: &Value, idem: &str) -> Result<Value, String> {
        let (status, _, resp) = self.request("POST", path, Some(body),
            &[("Idempotency-Key", idem)])?;
        if status != 201 {
            return Err(format!("POST {path} HTTP {status}: {}", redact(&resp.to_string())));
        }
        Ok(resp)
    }
    pub fn patch_if_match(&self, plural: &str, id: &str, body: &Value, version: i64)
        -> Result<Value, String> {
        let ifm = format!("\"{version}\"");
        let (status, _, resp) = self.request("PATCH", &format!("/api/v1/{plural}/{id}"),
            Some(body), &[("If-Match", &ifm)])?;
        if status != 200 {
            return Err(format!("PATCH {plural}/{id} HTTP {status}: {}", redact(&resp.to_string())));
        }
        Ok(resp)
    }
    pub fn get_one(&self, plural: &str, id: &str) -> Result<Option<Value>, String> {
        let (status, _, body) = self.request("GET", &format!("/api/v1/{plural}/{id}"), None, &[])?;
        match status { 200 => Ok(Some(body)), 404 => Ok(None),
            _ => Err(format!("GET {plural}/{id} HTTP {status}")) }
    }
    pub fn delete(&self, plural: &str, id: &str) -> Result<Value, String> {
        let (status, _, body) = self.request("DELETE", &format!("/api/v1/{plural}/{id}"), None, &[])?;
        if status != 200 {
            return Err(format!("DELETE {plural}/{id} HTTP {status}: {}", redact(&body.to_string())));
        }
        Ok(body)
    }
}

// ---------- desired state + materiality ----------
pub struct Desired {
    pub serials: Vec<String>,
    pub line_hashes: BTreeMap<String, String>,
    pub batch_hash: String,
    pub devices: Vec<Value>, // observed device objects, selected
    pub mapping_ids: BTreeMap<String, String>,
    pub existing: BTreeMap<String, Option<Value>>, // serial -> device row
}

/// Resolve mapping prerequisites (never invented) + existing devices, and
/// compute per-device materiality hashes binding direction + desired intent
/// projection + before-state (absent, or device id+version).
pub fn compute_desired(client: &SotClient, observed: &Value, mapping: &Value,
                       only_serials: Option<&[String]>)
    -> Result<Desired, String> {
    let mapping_version = s(mapping, "version");
    if mapping_version.is_empty() { return Err("mapping.version required".into()); }
    let mut ids = BTreeMap::new();
    for (key, plural, field) in [("location", "locations", "name"), ("role", "roles", "name"),
            ("namespace", "namespaces", "name"), ("vlan_group", "vlan-groups", "name")] {
        let want = s(mapping, key);
        if want.is_empty() { return Err(format!("mapping.{key} required, never invented")); }
        let mut row = client.find_one(plural, &[(field, &want)])?;
        if row.is_none() && plural != "namespaces" { // namespace has no slug field
            row = client.find_one(plural, &[("slug", &slugify(&want))])?;
        }
        let row = row
            .ok_or_else(|| format!("mapping {key} '{want}' not in ForgeSoT; seed it first (never invented)"))?;
        ids.insert(key.into(), s(&row, "id"));
    }
    let obs = observed.get("devices").and_then(|d| d.as_array())
        .ok_or("observed export missing devices[]")?;
    // manifest checks (P0 #10): presence + evidence hash + staleness model
    let manifest = observed.get("manifest").ok_or("observed manifest required for M2 sync")?;
    if s(manifest, "run_id").is_empty() { return Err("manifest.run_id required".into()); }
    let evidence = sha256_hex(canon_json(&json!({"devices": obs})).as_bytes());
    let claimed = s(manifest, "evidence_hash");
    if !claimed.is_empty() && claimed != evidence {
        return Err("manifest evidence_hash mismatch: export substituted/corrupt".into());
    }
    if let Ok(key) = std::env::var("POPULATOR_MANIFEST_KEY") {
        let expect = sha256_hex(format!("{key}:{evidence}").as_bytes());
        if s(manifest, "signature") != expect {
            return Err("manifest signature invalid (pinned signer key)".into());
        }
    }
    let mut seen = BTreeSet::new();
    let mut devices = vec![]; let mut existing = BTreeMap::new();
    let mut line_hashes = BTreeMap::new();
    for dev in obs {
        let serial = s(dev, "serial");
        if serial.is_empty() { return Err("device without serial: identity quarantine, sync refused".into()); }
        if !seen.insert(serial.clone()) {
            return Err(format!("duplicate serial {serial}: quarantine, sync refused"));
        }
        if let Some(only) = only_serials {
            if !only.contains(&serial) { continue; }
        }
        if dev.get("truncated").and_then(|x| x.as_bool()) == Some(true) {
            return Err(format!("device {serial} collection truncated: UNKNOWN, sync refused"));
        }
        if let Some(expected) = mapping.get("expected_host_keys")
            .and_then(|m| m.get(&serial)).and_then(|x| x.as_str()) {
            if s(dev, "host_key_fingerprint") != expected {
                return Err(format!("device {serial} host-key mismatch: identity quarantine"));
            }
        }
        let cur = client.find_one("devices", &[("serial", &serial)])?;
        if let Some(row) = &cur {
            if canon_hostname(&s(row, "name")) != canon_hostname(&s(dev, "hostname")) {
                return Err(format!("device {serial} hostname rebind pending: sync refused (human review)"));
            }
        }
        let before = match &cur {
            None => json!("absent"),
            Some(row) => json!({"id": s(row, "id"),
                "version": row.get("version").cloned().unwrap_or(json!(0))}),
        };
        let projection = json!({"serial": serial, "before": before,
            "desired": crate::intent_projection(dev), "mapping_ids": ids});
        line_hashes.insert(serial.clone(),
            materiality_hash("sync-to-sot", &projection, &mapping_version));
        existing.insert(serial, cur);
        devices.push(dev.clone());
    }
    if devices.is_empty() { return Err("no devices selected".into()); }
    if devices.len() > BATCH_CAP {
        return Err(format!("batch {} exceeds cap {BATCH_CAP} (enumerated list only)", devices.len()));
    }
    let batch_hash = materiality_hash("sync-to-sot",
        &json!(line_hashes), &mapping_version);
    Ok(Desired { serials: devices.iter().map(|d| s(d, "serial")).collect(),
        line_hashes, batch_hash, devices, mapping_ids: ids, existing })
}

// ---------- create-only executor ----------
pub struct SyncReport {
    pub created: BTreeMap<String, usize>, pub noop: usize,
    pub conflicts: Vec<String>, pub per_device: BTreeMap<String, String>,
}
struct Exec<'a> {
    client: &'a SotClient, journal: &'a mut Journal, ticket: &'a Ticket,
    mapping: &'a Value, ids: &'a BTreeMap<String, String>,
    created: BTreeMap<String, usize>, noop: usize, conflicts: Vec<String>,
}
impl Exec<'_> {
    fn lookup_or_create(&mut self, plural: &str, filters: &[(&str, &str)],
                        body: Value, serial: &str) -> Result<(Value, bool), String> {
        if let Some(row) = self.client.find_one(plural, filters)? {
            self.noop += 1;
            return Ok((row, false));
        }
        let idem = format!("pop-{}-{}-{}", &self.ticket.batch_hash[..12], plural,
            &sha256_hex(canon_json(&body).as_bytes())[..16]);
        let row = if plural == "devices" {
            // instantiate=false: adaptor creates observed interfaces itself;
            // template components would duplicate/conflict (contract finding).
            self.client.create_path("/api/v1/devices?instantiate=false", &body, &idem)?
        } else { self.client.create(plural, &body, &idem)? };
        *self.created.entry(plural.into()).or_default() += 1;
        self.journal.append("object-created", json!({"serial": serial, "entity": plural,
            "object_id": s(&row, "id"), "ticket_id": self.ticket.ticket_id,
            "before_image": Value::Null, "after": body,
            "provenance": "machine-accepted"}))?;
        Ok((row, true))
    }
    fn provenance(&mut self, object_type: &str, object_id: &str, field: &str, serial: &str) {
        let exists = self.client.list("field-provenances",
            &[("object_id", object_id), ("field_name", field)])
            .map(|r| !r.is_empty()).unwrap_or(false);
        if exists { return; }
        let body = json!({"object_type": object_type, "object_id": object_id,
            "field_name": field, "source": "forgesot-populator",
            "external_ref": format!("{}:{}:{}", self.ticket.ticket_id, object_id, field),
            "authority": "external"});
        match self.client.create("field-provenances", &body,
            &format!("pop-prov-{object_id}-{field}")) {
            Ok(_) => { *self.created.entry("field-provenances".into()).or_default() += 1; }
            Err(e) => self.conflicts.push(format!("{serial} provenance {field}: {e}")),
        }
    }
    fn device(&mut self, dev: &Value) -> Result<(), String> {
        let serial = s(dev, "serial");
        let mfr_name = { let m = s(dev, "manufacturer");
            if m.is_empty() { "Unknown".into() } else { m } };
        let (mfr, _) = self.lookup_or_create("manufacturers", &[("slug", &slugify(&mfr_name))],
            json!({"name": mfr_name, "slug": slugify(&mfr_name),
                   "source": "forgesot-populator", "external_ref": slugify(&mfr_name)}), &serial)?;
        let platform_name = { let p = s(dev, "platform");
            if p.is_empty() { "unknown".into() } else { p } };
        let (platform, _) = self.lookup_or_create("platforms", &[("slug", &slugify(&platform_name))],
            json!({"name": platform_name, "slug": slugify(&platform_name),
                   "manufacturer_id": s(&mfr, "id"),
                   "source": "forgesot-populator", "external_ref": slugify(&platform_name)}), &serial)?;
        let model = { let m = s(dev, "model");
            if m.is_empty() { format!("{platform_name}-generic") } else { m } };
        let (dtype, _) = self.lookup_or_create("device-types", &[("slug", &slugify(&model))],
            json!({"manufacturer_id": s(&mfr, "id"), "model": model,
                   "slug": slugify(&model),
                   "source": "forgesot-populator", "external_ref": slugify(&model)}), &serial)?;
        let mut dev_body = json!({"name": canon_hostname(&s(dev, "hostname")),
            "device_type_id": s(&dtype, "id"), "role_id": self.ids["role"],
            "platform_id": s(&platform, "id"), "location_id": self.ids["location"],
            "serial": serial, "source": "forgesot-populator", "external_ref": serial,
            "comments": format!("machine-accepted ticket {} approver {}",
                self.ticket.ticket_id, self.ticket.approver)});
        if !s(dev, "software").is_empty() {
            let (sw, _) = self.lookup_or_create("softwares",
                &[("software_version", &s(dev, "software")), ("platform_id", &s(&platform, "id"))],
                json!({"software_version": s(dev, "software"),
                       "platform_id": s(&platform, "id"),
                       "source": "forgesot-populator",
                       "external_ref": format!("{}-{}", slugify(&platform_name), s(dev, "software"))}),
                &serial)?;
            dev_body["software_id"] = json!(s(&sw, "id"));
        }
        let (device, _) = self.lookup_or_create("devices", &[("serial", &serial)],
            dev_body, &serial)?;
        let device_id = s(&device, "id");
        self.provenance("device", &device_id, "name", &serial);
        self.provenance("device", &device_id, "serial", &serial);

        // VLANs + VRFs first (interfaces reference them)
        let mut vlan_ids: BTreeMap<u64, String> = BTreeMap::new();
        for v in arr(dev, "vlans") {
            let Some(vid) = v.get("id").and_then(|x| x.as_u64()) else { continue };
            let (row, _) = self.lookup_or_create("vlans",
                &[("vid", &vid.to_string()), ("group_id", &self.ids["vlan_group"])],
                json!({"vid": vid, "name": redact(&s(v, "name")),
                       "group_id": self.ids["vlan_group"],
                       "source": "forgesot-populator",
                       "external_ref": format!("vlan-{vid}")}), &serial)?;
            if s(&row, "name") != redact(&s(v, "name")) {
                self.conflicts.push(format!("{serial} vlan {vid} name conflict (existing '{}'), not updated",
                    s(&row, "name")));
            }
            vlan_ids.insert(vid, s(&row, "id"));
        }
        let mut vrf_ids: BTreeMap<String, String> = BTreeMap::new();
        let mut ensure_vrf = |exec: &mut Self, name: &str| -> Result<String, String> {
            if let Some(id) = vrf_ids.get(name) { return Ok(id.clone()); }
            let (row, _) = exec.lookup_or_create("vrfs",
                &[("name", name), ("namespace_id", &exec.ids["namespace"])],
                json!({"name": name, "namespace_id": exec.ids["namespace"],
                       "source": "forgesot-populator", "external_ref": format!("vrf-{name}")}),
                &serial)?;
            vrf_ids.insert(name.into(), s(&row, "id"));
            Ok(s(&row, "id"))
        };

        let mut primary_ip_id: Option<String> = None;
        for iface in arr(dev, "interfaces") {
            let name = canon_interface(&s(iface, "name"));
            let vlans = canon_vlans(iface.get("vlans").unwrap_or(&Value::Null));
            for vid in &vlans {
                if !vlan_ids.contains_key(vid) {
                    let (row, _) = self.lookup_or_create("vlans",
                        &[("vid", &vid.to_string()), ("group_id", &self.ids["vlan_group"])],
                        json!({"vid": vid, "name": format!("vlan-{vid}"),
                               "group_id": self.ids["vlan_group"],
                               "source": "forgesot-populator",
                               "external_ref": format!("vlan-{vid}")}), &serial)?;
                    vlan_ids.insert(*vid, s(&row, "id"));
                }
            }
            let mode_raw = s(iface, "mode");
            let mode = match mode_raw.as_str() {
                "trunk" | "tagged" => "tagged", "tagged-all" => "tagged-all",
                _ => "access",
            };
            let mut body = json!({"device_id": device_id, "name": name, "mode": mode,
                "enabled": s(iface, "admin_status") != "down",
                "description": redact(&s(iface, "description")),
                "source": "forgesot-populator",
                "external_ref": format!("{serial}/{name}")});
            if let Some(mtu) = iface.get("mtu_configured").and_then(|x| x.as_u64()) {
                body["mtu"] = json!(mtu);
            }
            if !s(iface, "mac").is_empty() { body["mac_address"] = json!(s(iface, "mac")); }
            if mode == "access" {
                if let Some(vid) = vlans.iter().next() {
                    body["untagged_vlan_id"] = json!(vlan_ids[vid]);
                }
            } else if !vlans.is_empty() {
                body["tagged_vlan_ids"] = json!(vlans.iter()
                    .map(|vid| vlan_ids[vid].clone()).collect::<Vec<_>>());
            }
            if !s(iface, "vrf").is_empty() {
                let vrf_id = ensure_vrf(self, &s(iface, "vrf"))?;
                body["vrf_id"] = json!(vrf_id);
            }
            let existing = self.client.find_one("interfaces",
                &[("device_id", &device_id), ("name", &name)])?;
            let iface_row = match existing {
                Some(row) => {
                    if s(&row, "mode") != mode {
                        self.conflicts.push(format!(
                            "{serial} interface {name} mode conflict existing={} desired={mode}, not updated",
                            s(&row, "mode")));
                    }
                    self.noop += 1; row
                }
                None => self.lookup_or_create("interfaces",
                    &[("device_id", &device_id), ("name", &name)], body, &serial)?.0,
            };
            let iface_id = s(&iface_row, "id");
            for ip in arr(iface, "ips") {
                if !matches!(s(ip, "kind").as_str(), "static" | "") {
                    continue; // virtual/derived never intent (semantics matrix)
                }
                let addr = s(ip, "address");
                if addr.is_empty() { continue; }
                if self.mapping.get("derive_prefixes").and_then(|x| x.as_bool()) == Some(true) {
                    if let Some(net) = network_of(&addr) {
                        let _ = self.lookup_or_create("prefixes",
                            &[("prefix", &net), ("namespace_id", &self.ids["namespace"])],
                            json!({"prefix": net, "namespace_id": self.ids["namespace"],
                                   "source": "forgesot-populator",
                                   "external_ref": format!("prefix-{net}")}), &serial)?;
                    }
                }
                let mut ip_body = json!({"address": addr,
                    "namespace_id": self.ids["namespace"],
                    "source": "forgesot-populator", "external_ref": addr});
                if !s(iface, "vrf").is_empty() {
                    ip_body["vrf_id"] = json!(ensure_vrf(self, &s(iface, "vrf"))?);
                }
                let (ip_row, _) = self.lookup_or_create("ip-addresses",
                    &[("address", &addr), ("namespace_id", &self.ids["namespace"])],
                    ip_body, &serial)?;
                let ip_id = s(&ip_row, "id");
                let assigns = self.client.list("ip-assignments",
                    &[("ip_address_id", &ip_id)])?;
                if assigns.iter().any(|a| s(a, "interface_id") == iface_id) {
                    self.noop += 1;
                } else if !assigns.is_empty() {
                    self.conflicts.push(format!(
                        "{serial} ip {addr} assigned elsewhere: re-parenting, not moved"));
                    continue;
                } else {
                    let is_primary = addr.split('/').next() == Some(s(dev, "mgmt_ip").as_str());
                    self.lookup_or_create("ip-assignments",
                        &[("ip_address_id", &ip_id), ("interface_id", &iface_id)],
                        json!({"ip_address_id": ip_id, "interface_id": iface_id,
                               "is_primary": is_primary}), &serial)?;
                }
                if addr.split('/').next() == Some(s(dev, "mgmt_ip").as_str()) {
                    primary_ip_id = Some(ip_id);
                }
            }
        }
        // Primary IP sequence (contract finding): device -> interface -> ip ->
        // assignment -> PATCH primary_ip4_id with If-Match. Create-only: set
        // only when unset; different existing primary = conflict, no update.
        if let Some(ip_id) = primary_ip_id {
            let cur = self.client.get_one("devices", &device_id)?
                .ok_or("device vanished during sync")?;
            match cur.get("primary_ip4_id").and_then(|x| x.as_str()) {
                Some(existing) if existing == ip_id => { self.noop += 1; }
                Some(existing) => self.conflicts.push(format!(
                    "{serial} primary_ip4 already {existing}, desired {ip_id}: not updated")),
                None => {
                    let version = cur.get("version").and_then(|x| x.as_i64()).unwrap_or(1);
                    self.client.patch_if_match("devices", &device_id,
                        &json!({"primary_ip4_id": ip_id}), version)?;
                    *self.created.entry("device-primary-ip-patch".into()).or_default() += 1;
                    self.journal.append("object-updated-primary-ip", json!({
                        "serial": serial, "entity": "devices", "object_id": device_id,
                        "ticket_id": self.ticket.ticket_id,
                        "before_image": {"primary_ip4_id": Value::Null, "version": version},
                        "after": {"primary_ip4_id": ip_id}}))?;
                }
            }
        }
        Ok(())
    }
}
fn network_of(cidr: &str) -> Option<String> {
    let (ip, plen) = cidr.split_once('/')?;
    let plen: u32 = plen.parse().ok()?;
    let octets: Vec<u32> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
    if octets.len() != 4 || plen > 32 { return None; }
    let addr = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    let mask = if plen == 0 { 0 } else { u32::MAX << (32 - plen) };
    let net = addr & mask;
    Some(format!("{}.{}.{}.{}/{}", net >> 24, (net >> 16) & 255, (net >> 8) & 255, net & 255, plen))
}

/// Full gated sync. Gate first (no writes on denial, denial journaled),
/// then per-device create-only; capability consumed per completed device.
pub fn run_sync(client: &SotClient, provider: &dyn TicketProvider, ticket_id: &str,
                observed: &Value, mapping: &Value, only_serials: Option<&[String]>,
                raiser: &str, apply_user: &str, journal_path: &str,
                now_override: Option<i64>) -> Result<SyncReport, String> {
    let mut journal = Journal::open(journal_path)?;
    let desired = compute_desired(client, observed, mapping, only_serials)?;
    let ticket = provider.get(ticket_id).map_err(|e| {
        let _ = journal.append("gate-denied", json!({"ticket_id": ticket_id,
            "reason": redact(&e), "apply_user": apply_user}));
        e
    })?;
    let (sot_now, clock_src) = client.sot_now_unix();
    let now = now_override.unwrap_or(sot_now);
    let consumed = Journal::consumed_serials(journal_path, ticket_id, &desired.batch_hash);
    let req = GateRequest { direction: "sync-to-sot".into(),
        batch_hash: desired.batch_hash.clone(), line_hashes: desired.line_hashes.clone(),
        raiser: raiser.into(), apply_user: apply_user.into(), now_unix: now, consumed };
    let cleared = verify_capability(&ticket, &req).map_err(|e| {
        let _ = journal.append("gate-denied", json!({"ticket_id": ticket_id,
            "reason": e, "apply_user": apply_user, "clock": clock_src}));
        e
    })?;
    journal.append("gate-approved", json!({"ticket_id": ticket_id,
        "approver": ticket.approver, "raiser": raiser, "apply_user": apply_user,
        "batch_hash": desired.batch_hash, "cleared_serials": cleared,
        "provider": provider.label(), "clock": clock_src,
        "gate_location": "adaptor-side (ForgeSoT has no capability verification)"}))?;
    let mut exec = Exec { client, journal: &mut journal, ticket: &ticket,
        mapping, ids: &desired.mapping_ids, created: BTreeMap::new(),
        noop: 0, conflicts: vec![] };
    let mut per_device = BTreeMap::new();
    for dev in &desired.devices {
        let serial = s(dev, "serial");
        if !cleared.contains(&serial) {
            per_device.insert(serial, "already-consumed-skipped".into());
            continue;
        }
        match exec.device(dev) {
            Ok(()) => {
                exec.journal.append("capability-consumed", json!({
                    "ticket_id": ticket_id, "batch_hash": desired.batch_hash,
                    "serial": serial}))?;
                per_device.insert(serial, "synced".into());
            }
            Err(e) => {
                let _ = exec.journal.append("device-sync-failed", json!({
                    "ticket_id": ticket_id, "serial": serial, "error": redact(&e)}));
                per_device.insert(serial, format!("failed: {e}"));
            }
        }
    }
    let report = SyncReport { created: exec.created.clone(), noop: exec.noop,
        conflicts: exec.conflicts.clone(), per_device };
    journal.append("sync-complete", json!({"ticket_id": ticket_id,
        "created": report.created, "noop": report.noop,
        "conflicts": report.conflicts, "per_device": report.per_device}))?;
    Ok(report)
}

/// Direct delete with authenticated second-person gate + before-image
/// journal (all paths). Both identities (username, role, auth source)
/// are recorded in the journal entry.
pub fn direct_delete(client: &SotClient, plural: &str, id: &str,
                     requester: &DirectDeleteParty, confirmer: &DirectDeleteParty,
                     reason: &str, journal_path: &str)
    -> Result<Value, String> {
    verify_direct_delete(requester, confirmer, reason)?;
    let before = client.get_one(plural, id)?
        .ok_or_else(|| format!("{plural}/{id} not found"))?;
    let mut journal = Journal::open(journal_path)?;
    let result = client.delete(plural, id);
    journal.append("direct-delete", json!({"entity": plural, "object_id": id,
        "requester": requester.username, "requester_role": requester.role,
        "requester_auth_source": requester.auth_source,
        "confirmer": confirmer.username, "confirmer_role": confirmer.role,
        "confirmer_auth_source": confirmer.auth_source,
        "reason": redact(reason),
        "before_image": before, "provenance": "direct, no ticket",
        "result": if result.is_ok() { "deleted" } else { "failed" }}))?;
    result
}

/// Conditional restore of a direct-deleted object: only if still absent.
pub fn restore_deleted(client: &SotClient, journal_path: &str, seq: u64)
    -> Result<Value, String> {
    let entries = Journal::entries(journal_path)?;
    let entry = entries.iter().find(|e| e.get("seq").and_then(|x| x.as_u64()) == Some(seq)
        && s(e, "kind") == "direct-delete")
        .ok_or_else(|| format!("journal seq {seq} is not a direct-delete"))?;
    let plural = s(entry, "entity");
    let id = s(entry, "object_id");
    if client.get_one(&plural, &id)?.is_some() {
        return Err("restore refused: object exists again (conditional restore)".into());
    }
    let mut body = entry.get("before_image").cloned().unwrap_or(json!({}));
    if let Value::Object(m) = &mut body {
        for k in ["id", "created", "updated", "version"] { m.remove(k); }
        m.retain(|_, v| !v.is_null());
    }
    let row = client.create(&plural, &body, &format!("pop-restore-{seq}"))?;
    let mut journal = Journal::open(journal_path)?;
    journal.append("restore", json!({"entity": plural, "restored_from_seq": seq,
        "new_object_id": s(&row, "id")}))?;
    Ok(row)
}
