//! M4: GUI + operations. One binary `serve` / `serve --no-ui`, std-only HTTP
//! (no new deps), GUI is a pure API client, full API + OpenAPI. Auth/RBAC is
//! enforced server-side on every route (GUI hiding is never the control).
//! Roles FINAL (plan v3.1): Admin/SoT Owner AND L3 Engineer direct
//! write/delete (delete second-person); L2/L1/Operator approval-only;
//! Viewer read-only; adaptor service account neither direct write nor delete.
//! Actions wire to real M1-M3 core state files (plan, cycle, ticket raise,
//! snooze, handoff payload, journal). Live molecule-new / itsm-bridge /
//! ForgeSoT write / ForgeCTM delivery are NOT connected in M4 lab and are
//! labelled fixture/not-configured everywhere; no button bypasses ticket
//! approval, human direction, or ForgeCTM SoD.

use crate::m2::{now_unix, s, verify_direct_delete, DirectDeleteParty,
                FixtureTickets, Journal};
use crate::m3::{build_handoff, item_raise_ticket, item_sync_check, load_state,
                mark_rejected, run_cycle, snooze};
use crate::oidc::{self, OidcConfig, OidcState};
use crate::{build_plan, redact, sha256_hex};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq)]
pub struct User { pub username: String, pub role: String, pub token_sha256: String,
    /// "break-glass" (local users file) | "oidc-session" | "oidc-bearer"
    pub auth_source: String }

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub bind: String, pub ui: bool,
    pub state_path: String, pub snapshot_dir: String,
    pub ticket_file: String, pub journal_path: String,
    pub observed_path: String, pub intended_path: String, pub mapping_path: String,
    pub schedule_path: String,
    pub users: Vec<User>,
    /// M6 SSO: None = break-glass token login only.
    pub oidc: Option<OidcConfig>,
    pub oidc_state: std::sync::Arc<OidcState>,
}

/// Local break-glass admin name after the SSO collision migration.
/// Molecule's OIDC user may legitimately be `admin` (preferred_username
/// `admin`, role `admin`); that shadow user keeps the name `admin`, so
/// the local users-file account must not share it — audit attribution,
/// no-self-approval and direct-delete second-person checks all compare
/// usernames, and two different people must never compare equal.
pub const BREAKGLASS_ADMIN_USERNAME: &str = "breakglass-admin";

/// Load the local break-glass users file.
///
/// SSO admin collision migration: a local account with username `admin`
/// AND role `admin` (only that exact pair) is renamed to
/// `breakglass-admin`, preserving its `token_sha256`, role and every
/// other JSON field (unknown top-level and per-user fields included;
/// only the `username` value changes). The same token keeps working;
/// `/api/me` then reports `breakglass-admin` / `admin` / `break-glass`,
/// while a Molecule OIDC `admin` is a separate shadow user reporting
/// `admin` / `admin` / `oidc-session` or `oidc-bearer`.
///
/// The rename always applies in memory. Persisting it back to the users
/// file is best-effort: a read-only secret mount must not break serve,
/// so a failed write warns and continues (the migration simply
/// re-applies on every start until the file is updated). Already
/// migrated files are untouched (idempotent, no rewrite).
///
/// If `breakglass-admin` already exists as a different account (or
/// there are several local `admin`/`admin` accounts), loading fails
/// loudly and the file is left byte-identical: accounts are never
/// merged or dropped to make the rename fit — resolve it manually.
pub fn load_users(path: &str) -> Result<Vec<User>, String> {
    load_users_inner(path, |p, text| {
        std::fs::write(p, text).map_err(|e| e.to_string())
    })
}

fn load_users_inner(path: &str,
                    persist: impl FnOnce(&str, &str) -> Result<(), String>)
                    -> Result<Vec<User>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("users {path}: {e}"))?;
    let mut doc: Value = serde_json::from_str(&text)
        .map_err(|e| format!("users malformed: {e}"))?;
    let arr = doc.get("users").and_then(|x| x.as_array())
        .ok_or("users file needs {\"users\":[...]}")?;
    let mut out = vec![];
    let mut migrate: Vec<usize> = vec![];
    let mut breakglass_exists = false;
    for (i, u) in arr.iter().enumerate() {
        let (username, role, hash) = (s(u, "username"), s(u, "role"), s(u, "token_sha256"));
        if username.is_empty() || hash.len() != 64
            || !matches!(role.as_str(), "admin"|"l3"|"l2"|"l1"|"operator"|"viewer"|"adaptor") {
            return Err(format!("bad user entry {username}/{role} (role or token_sha256)"));
        }
        if username == BREAKGLASS_ADMIN_USERNAME { breakglass_exists = true; }
        if username == "admin" && role == "admin" { migrate.push(i); }
        out.push(User { username, role, token_sha256: hash.to_lowercase(),
            auth_source: "break-glass".into() });
    }
    if out.is_empty() { return Err("users file empty; refusing unauthenticated serve".into()); }
    if migrate.len() > 1 {
        return Err(format!(
            "users file has {} local 'admin' accounts with role admin; refusing \
             to start rather than merge or drop accounts to migrate them to \
             '{BREAKGLASS_ADMIN_USERNAME}' — keep one, rename/remove the rest \
             manually in {path}", migrate.len()));
    }
    if let Some(&idx) = migrate.first() {
        if breakglass_exists {
            return Err(format!(
                "users file has both a local 'admin' account (role admin) and a \
                 '{BREAKGLASS_ADMIN_USERNAME}' account; refusing to start rather \
                 than merge or drop either account — the local admin must become \
                 '{BREAKGLASS_ADMIN_USERNAME}' so Molecule OIDC 'admin' stays a \
                 separate user, so rename/remove one manually in {path}"));
        }
        out[idx].username = BREAKGLASS_ADMIN_USERNAME.into();
        // Mutate only the username value in the parsed document, so the
        // token hash, role and any unknown fields survive the rewrite.
        if let Some(entry) = doc.get_mut("users")
            .and_then(|x| x.as_array_mut())
            .and_then(|a| a.get_mut(idx))
            .and_then(|e| e.as_object_mut())
        {
            entry.insert("username".into(), json!(BREAKGLASS_ADMIN_USERNAME));
        }
        let rendered = serde_json::to_string_pretty(&doc).unwrap() + "\n";
        match persist(path, &rendered) {
            Ok(()) => eprintln!(
                "users: migrated local break-glass 'admin' (role admin) to \
                 '{BREAKGLASS_ADMIN_USERNAME}' in {path} (token hash and role \
                 unchanged; Molecule OIDC 'admin' is a separate shadow user)"),
            Err(e) => eprintln!(
                "warning: users: migrated local break-glass 'admin' (role admin) \
                 to '{BREAKGLASS_ADMIN_USERNAME}' in memory only; could not \
                 persist to {path}: {e} (read-only secret mount?); serve \
                 continues and the migration re-applies on every start until \
                 the users file is updated"),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod load_users_tests {
    use super::*;

    /// Read-only secret mount: persisting the migration fails, loading
    /// still succeeds with the rename applied in memory, the file on
    /// disk is untouched, and re-loading re-applies the same rename.
    /// (A chmod-based test would not fail when tests run as root, so
    /// the persist step is injected failing instead.)
    #[test]
    fn migration_continues_when_users_file_not_writable() {
        let path = std::env::temp_dir()
            .join(format!("pop-load-users-readonly-{}.json", std::process::id()));
        let path = path.to_string_lossy().into_owned();
        let doc = json!({"users": [{"username": "admin", "role": "admin",
            "token_sha256": sha256_hex(b"tok-local-admin"),
            "note": "keep me"}]});
        std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        for _ in 0..2 {
            let users = load_users_inner(&path, |_, _| {
                Err("Read-only file system (os error 30)".to_string())
            }).expect("read-only users file must not break serve");
            assert_eq!(users.len(), 1);
            assert_eq!(users[0].username, BREAKGLASS_ADMIN_USERNAME);
            assert_eq!(users[0].role, "admin");
            assert_eq!(users[0].token_sha256, sha256_hex(b"tok-local-admin"));
            assert_eq!(users[0].auth_source, "break-glass");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), before,
                "failed persist leaves the file untouched");
        }
        let _ = std::fs::remove_file(&path);
    }
}

/// Permission matrix, server-side. action: read|run|cycle|schedule|raise|
/// snooze|handoff|baseline|decide|direct-write|direct-delete
pub fn permitted(role: &str, action: &str) -> bool {
    match action {
        "read" => matches!(role, "admin"|"l3"|"l2"|"l1"|"operator"|"viewer"|"adaptor"),
        "run"|"cycle"|"raise"|"snooze"|"handoff"|"baseline" =>
            matches!(role, "admin"|"l3"|"l2"|"l1"|"operator"),
        "schedule"|"decide" => matches!(role, "admin"|"l3"),
        "direct-write"|"direct-delete" => matches!(role, "admin"|"l3"),
        _ => false,
    }
}

/// Auth order: break-glass local token, OIDC Bearer JWT, OIDC session
/// cookie. Role matrix + approve gates are identical for every source;
/// viewer stays read-only and Admin/L3 gates are unchanged. The local
/// admin account is `breakglass-admin` (see load_users migration), so
/// an OIDC shadow user named `admin` is a different account here, never
/// merged with the local one.
/// Break-glass token -> local user (SHA-256 hash match against the users
/// file). Used for the actor, the direct-delete confirmer, and the CLI
/// direct-delete parties: identity always comes from a verified token,
/// never from a name supplied in the request.
pub fn user_for_token(users: &[User], token: &str) -> Option<User> {
    if token.trim().is_empty() { return None; }
    let hash = sha256_hex(token.trim().as_bytes());
    users.iter().find(|u| u.token_sha256 == hash).cloned()
}

/// Verify a presented credential server-side: break-glass token, or OIDC
/// Bearer JWT (verified + shadow-synced, same as actor auth). Returns
/// the authenticated identity; a bare username never authenticates.
fn authenticate_token(cfg: &ServeConfig, token: &str) -> Option<User> {
    let token = token.trim();
    if token.is_empty() { return None; }
    if let Some(u) = user_for_token(&cfg.users, token) { return Some(u); }
    if let Some(oidc_cfg) = &cfg.oidc {
        if token.matches('.').count() == 2 {
            if let Ok(claims) = oidc::verify_jwt(&cfg.oidc_state, oidc_cfg, token, None) {
                if let Some(shadow) = cfg.oidc_state.sync_shadow(&claims) {
                    return Some(User { username: shadow.username, role: shadow.role,
                        token_sha256: String::new(), auth_source: "oidc-bearer".into() });
                }
            }
        }
    }
    None
}

/// Verify a presented OIDC session token (the second person's own SSO
/// session) server-side.
fn authenticate_session(cfg: &ServeConfig, session: &str) -> Option<User> {
    // Accept the raw session token or the full `pop_session=...` pair.
    let session = session.trim();
    let session = session.strip_prefix(oidc::SESSION_COOKIE)
        .and_then(|rest| rest.strip_prefix('=')).unwrap_or(session);
    cfg.oidc_state.session_user(session).map(|shadow| User {
        username: shadow.username, role: shadow.role,
        token_sha256: String::new(), auth_source: "oidc-session".into() })
}

fn authenticate(cfg: &ServeConfig, headers: &[(String, String)]) -> Option<User> {
    let auth_header = headers.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str()).unwrap_or("");
    if let Some(token) = auth_header.strip_prefix("Bearer ").map(|x| x.trim()) {
        if let Some(u) = authenticate_token(cfg, token) { return Some(u); }
    }
    let session = oidc::cookie_value(headers, oidc::SESSION_COOKIE);
    authenticate_session(cfg, &session)
}

fn read_json(path: &str) -> Result<Value, String> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_str(&t).map_err(|e| format!("{path} malformed: {e}"))
}
fn items_vec(state: &Value) -> Vec<Value> {
    state.get("items").and_then(|x| x.as_object())
        .map(|m| m.values().cloned().collect()).unwrap_or_default()
}
fn tickets_vec(cfg: &ServeConfig) -> Vec<Value> {
    read_json(&cfg.ticket_file).ok()
        .and_then(|d| d.get("tickets").and_then(|t| t.as_array()).cloned())
        .unwrap_or_default()
}
fn schedule_doc(cfg: &ServeConfig) -> Value {
    read_json(&cfg.schedule_path).unwrap_or_else(|_| json!({
        "enabled": false, "interval_secs": 3600, "scope": "diff-conflict-only",
        "auto_apply": false, "auto_ticket": false, "auto_baseline": false,
        "auto_run": false,
        "note": "scheduled cycles refresh Diff/Conflicts only (read/plan); Run is manual only"}))
}

/// Schedule config validation: any attempt to schedule run/apply/ticket/
/// baseline is refused, not silently ignored.
pub fn validate_schedule(body: &Value) -> Result<Value, String> {
    for k in ["auto_apply", "auto_ticket", "auto_baseline", "auto_run",
              "apply", "raise_tickets", "baseline", "run"] {
        if body.get(k).and_then(|x| x.as_bool()) == Some(true) {
            return Err(format!("schedule refused: {k}=true — scheduled cycles are \
                diff/conflict read/plan only; Run/apply/ticket/baseline are manual + human"));
        }
    }
    let interval = body.get("interval_secs").and_then(|x| x.as_u64()).unwrap_or(3600);
    if !(60..=86400).contains(&interval) {
        return Err("interval_secs must be 60..=86400".into());
    }
    Ok(json!({"enabled": body.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false),
        "interval_secs": interval, "scope": "diff-conflict-only",
        "auto_apply": false, "auto_ticket": false, "auto_baseline": false,
        "auto_run": false, "updated_unix": now_unix(),
        "note": "scheduled cycles refresh Diff/Conflicts only (read/plan); Run is manual only"}))
}

/// Baseline enumerated list only, D1 cap 20, no selectors.
pub fn validate_baseline(body: &Value) -> Result<Vec<String>, String> {
    let serials: Vec<String> = body.get("serials").and_then(|x| x.as_array())
        .ok_or("serials enumerated list required")?
        .iter().filter_map(|x| x.as_str().map(|y| y.trim().to_string()))
        .filter(|x| !x.is_empty()).collect();
    if serials.is_empty() { return Err("baseline refused: empty enumerated list".into()); }
    if serials.len() > crate::BATCH_CAP {
        return Err(format!("baseline refused: {} devices > D1 cap 20", serials.len()));
    }
    if serials.iter().any(|x| x.contains('*') || x.eq_ignore_ascii_case("all")) {
        return Err("baseline refused: selectors/whole-network banned, enumerate serials".into());
    }
    Ok(serials)
}

pub fn governance(state: &Value, journal: &[Value], tickets: &[Value]) -> Value {
    let items = items_vec(state);
    let audit = state.get("audit").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let count_audit = |kind: &str| audit.iter().filter(|a| s(a, "kind") == kind).count();
    // Authorized-but-not-performed direct deletes (SoT write not
    // configured in lab) are journaled for audit but are not resolutions
    // via the direct path, so they do not count as governance erosion.
    let direct = journal.iter().filter(|j| s(j, "kind").starts_with("direct-")
            && s(j, "result") != "not-performed-sot-not-configured").count()
        + items.iter().filter(|i| s(i, "state") == "flagged-direct-write").count();
    let approved = tickets.iter().filter(|t| s(t, "state") == "approved").count();
    let denom = direct + approved;
    let pct_direct = if denom == 0 { 0.0 } else { 100.0 * direct as f64 / denom as f64 };
    let now = now_unix();
    json!({
        "direct_write_or_delete_count": direct,
        "ticket_approved_count": approved,
        "pct_resolved_via_direct": (pct_direct * 10.0).round() / 10.0,
        "emergency_unreconciled": items.iter()
            .filter(|i| s(i, "class") == "emergency-unreconciled")
            .map(|i| json!({"dedup_key": i["dedup_key"], "age_cycles": i["age_cycles"],
                "state": i["state"], "retro_ticket_mandatory": true,
                "note": "retro ticket <=72h mandatory regardless of reconciliation path"}))
            .collect::<Vec<_>>(),
        "snoozed": items.iter().filter(|i| s(i, "state") == "snoozed").count(),
        "snooze_events": count_audit("item-snoozed"),
        "snooze_expiries": count_audit("snooze-expired"),
        "stale_approvals": tickets.iter()
            .filter(|t| s(t, "state") == "pending"
                && t.get("expires_at_unix").and_then(|x| x.as_i64()).unwrap_or(i64::MAX) < now)
            .map(|t| json!({"ticket_id": t["ticket_id"], "state": "pending-past-expiry",
                "note": "stale approval: sync gate fails closed on expiry"}))
            .collect::<Vec<_>>(),
        "pending_tickets": tickets.iter().filter(|t| s(t, "state") == "pending").count(),
        "rejected_locked": items.iter().filter(|i| s(i, "state") == "rejected-locked").count(),
        "rejected_reraise_events": audit.iter()
            .filter(|a| s(a, "kind") == "ticket-raised-explicit").count(),
        "approval_voided": items.iter()
            .filter(|i| i.get("approval_voided").and_then(|x| x.as_bool()) == Some(true)).count(),
        "flagged_direct_write_closures": items.iter()
            .filter(|i| s(i, "state") == "flagged-direct-write").count(),
        "flap_escalated": items.iter()
            .filter(|i| s(i, "state") == "escalated-flapping").count(),
        "note": "governance erosion: rising %direct / emergency age / snooze / stale \
                 approvals means approval path is being bypassed or stalling",
    })
}

fn status_doc(cfg: &ServeConfig, user: &User) -> Value {
    let state = load_state(&cfg.state_path);
    let items = items_vec(&state);
    let mut by_class: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_state: BTreeMap<String, usize> = BTreeMap::new();
    for i in &items {
        *by_class.entry(s(i, "class")).or_default() += 1;
        *by_state.entry(s(i, "state")).or_default() += 1;
    }
    json!({
        "service": "forgesot-populator", "milestone": "M4",
        "user": user.username, "role": user.role,
        "cycle": state.get("cycle").cloned().unwrap_or(json!(0)),
        "items_total": items.len(), "items_by_class": by_class, "items_by_state": by_state,
        "tickets_total": tickets_vec(cfg).len(),
        "cable_proposals": state.get("cable_proposals").and_then(|x| x.as_array())
            .map(|a| a.len()).unwrap_or(0),
        "schedule": schedule_doc(cfg),
        "adapters": {
            "molecule_new": {"state": "fixture-file", "connected": false,
                "note": "observed export from configured fixture file; live molecule-new not connected"},
            "forgesot": {"state": "not-configured", "connected": false,
                "note": "intended from fixture file; M2 lab sync is CLI path, GUI never writes SoT directly"},
            "itsm_bridge": {"state": "fixture-ticket-file", "connected": false,
                "note": "fixture ticket provider (lab, NOT live ITSM)"},
            "forgectm": {"state": "not-configured", "connected": false,
                "note": "handoff payload built locally; delivery/advisory via M3 CLI lab; no drift intake route in ForgeCTM"},
            "scheduler": {"state": if schedule_doc(cfg)["enabled"] == json!(true) {
                "enabled-diff-conflict-only" } else { "disabled" },
                "note": "read/plan only, never apply/baseline/ticket/run"},
        },
        "sso": match &cfg.oidc {
            Some(o) => json!({"configured": true, "provider": "molecule-oidc",
                "issuer": o.issuer, "client_id": o.client_id,
                "login": "/auth/oidc/login", "break_glass_token_login": true}),
            None => json!({"configured": false,
                "note": "SSO not configured (MOLECULE_OIDC_* unset); break-glass token login only"}),
        },
        "rules": ["Run manual only", "Diff/Conflicts scheduled read/plan only",
            "tickets never auto-raised", "direction human per item",
            "adaptor never pushes device", "direct Admin+L3, delete second-person"],
    })
}

pub fn openapi_doc() -> Value {
    let routes: Vec<(&str, &str, &str)> = vec![
        ("get", "/api/health", "public health"),
        ("get", "/api/openapi.json", "this document"),
        ("get", "/api/me", "authenticated user + role + permissions"),
        ("get", "/api/status", "dashboard status + adapter health"),
        ("get", "/api/items", "all tracked diff/conflict items"),
        ("get", "/api/diff", "diff items"),
        ("get", "/api/conflicts", "undocumented/conflict/reparenting/emergency"),
        ("get", "/api/queues", "Adaptor Sync vs ForgeCTM Push queues (human direction)"),
        ("get", "/api/cables", "cable proposals (proposal-first)"),
        ("get", "/api/tickets", "fixture tickets (lab, not live ITSM)"),
        ("get", "/api/journal", "before-image journal + hash-chain verify"),
        ("get", "/api/governance", "governance-erosion dashboard data"),
        ("get", "/api/schedule", "schedule config (diff/conflict only)"),
        ("post", "/api/schedule", "set schedule; auto run/apply/ticket/baseline refused"),
        ("post", "/api/run", "manual Run trigger: plan only, never scheduled"),
        ("post", "/api/cycle", "one scheduled-cycle function: read/plan only, zero external writes"),
        ("post", "/api/items/raise-ticket", "Approve & Raise Ticket (explicit confirm:true)"),
        ("post", "/api/items/snooze", "snooze with reason; security items refused"),
        ("post", "/api/items/mark-rejected", "rejected-locked + cooldown"),
        ("post", "/api/items/sync-check", "sync unlock check via M2 capability gate"),
        ("post", "/api/tickets/decide", "fixture approver decision (lab only, no self-approval)"),
        ("post", "/api/ctm-handoff", "human-confirmed ForgeCTM handoff payload, never auto-queued"),
        ("post", "/api/baseline/plan", "baseline plan, enumerated serials cap 20"),
        ("post", "/api/direct-write", "Admin+L3 only, reason required; SoT write not configured in M4 lab"),
        ("post", "/api/direct-delete", "Admin+L3 + authenticated distinct Admin/L3 confirmer (confirmer_token break-glass/OIDC JWT, X-Confirmer-Authorization header, or confirmer_session; name-only confirmer rejected); SoT write not configured in M4 lab"),
        ("get", "/auth/oidc/login", "M6 SSO: redirect to Molecule OIDC (state/nonce/PKCE S256)"),
        ("get", "/auth/oidc/callback", "M6 SSO: code exchange, id_token JWKS verify, session cookie"),
        ("get", "/auth/oidc/logout", "M6 SSO: clear session, redirect to provider end-session if advertised"),
        ("post", "/auth/logout", "clear local session cookie (break-glass token cleared client-side)"),
    ];
    let mut paths = serde_json::Map::new();
    for (method, path, summary) in routes {
        paths.entry(path.to_string()).or_insert_with(|| json!({}))
            [method] = json!({"summary": summary,
                "responses": {"200": {"description": "ok"},
                    "401": {"description": "unauthenticated"},
                    "403": {"description": "role not permitted (server-side)"}}});
    }
    json!({"openapi": "3.0.3",
        "info": {"title": "ForgeSoT Populator Adaptor API", "version": "0.6.0",
            "description": "M4 GUI+operations + M6 Molecule OIDC SSO relying party. \
                Break-glass Bearer token, OIDC Bearer JWT, or OIDC session cookie; \
                server-side RBAC identical for all. Fixture adapters labelled; \
                no auto ticket/apply/push."},
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearer": []}], "paths": paths})
}

pub struct Resp { pub status: u16, pub ctype: &'static str, pub body: String,
    pub headers: Vec<(String, String)> }
fn jresp(status: u16, v: Value) -> Resp {
    Resp { status, ctype: "application/json", body: serde_json::to_string(&v).unwrap(),
        headers: vec![] }
}
fn redirect(location: String, cookies: Vec<String>) -> Resp {
    let mut headers = vec![("Location".to_string(), location)];
    headers.extend(cookies.into_iter().map(|c| ("Set-Cookie".to_string(), c)));
    Resp { status: 302, ctype: "text/plain", body: String::new(), headers }
}
fn err(status: u16, msg: impl Into<String>) -> Resp {
    jresp(status, json!({"error": redact(&msg.into())}))
}
fn need(user: &User, action: &str) -> Result<(), Resp> {
    if permitted(&user.role, action) { Ok(()) }
    else { Err(err(403, format!("forbidden: role {} cannot {action} (server-side RBAC)",
        user.role))) }
}

pub fn route(cfg: &ServeConfig, method: &str, path: &str, auth: &str, body: &Value) -> Resp {
    let headers = vec![("authorization".to_string(), auth.to_string())];
    route_req(cfg, method, path, &headers, body)
}

pub fn route_req(cfg: &ServeConfig, method: &str, path: &str,
                 headers: &[(String, String)], body: &Value) -> Resp {
    let path_only = path.split('?').next().unwrap_or(path);
    let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
    if method == "GET" && path_only == "/api/health" {
        return jresp(200, json!({"status": "ok", "service": "forgesot-populator",
            "milestone": "M4", "ui": cfg.ui}));
    }
    if method == "GET" && path_only == "/api/openapi.json" {
        return jresp(200, openapi_doc());
    }
    if method == "GET" && (path_only == "/" || path_only == "/index.html") {
        if !cfg.ui { return err(404, "GUI disabled (--no-ui); API only"); }
        return Resp { status: 200, ctype: "text/html; charset=utf-8",
            body: GUI_HTML.into(), headers: vec![] };
    }
    // M6 SSO routes (public entry points; callback verifies everything).
    if method == "GET" && path_only == "/auth/oidc/login" {
        let Some(oidc_cfg) = &cfg.oidc else {
            return err(503, "SSO not configured (MOLECULE_OIDC_* unset); \
                break-glass token login remains available");
        };
        return match oidc::begin_login(&cfg.oidc_state, oidc_cfg) {
            Ok(r) => redirect(r.location, vec![oidc::state_cookie_header(&r.state)]),
            Err(e) => err(502, e),
        };
    }
    if method == "GET" && path_only == "/auth/oidc/callback" {
        let Some(oidc_cfg) = &cfg.oidc else {
            return err(503, "SSO not configured; break-glass token login remains available");
        };
        let state_cookie = oidc::cookie_value(headers, oidc::STATE_COOKIE);
        return match oidc::handle_callback(&cfg.oidc_state, oidc_cfg, query, &state_cookie) {
            Ok(ok) => redirect("/".into(), vec![
                oidc::session_cookie_header(&ok.session_token),
                oidc::clear_cookie_header(oidc::STATE_COOKIE, "/auth")]),
            Err(e) => err(401, e),
        };
    }
    if (method == "POST" && path_only == "/auth/logout")
        || (method == "GET" && path_only == "/auth/oidc/logout") {
        let session = oidc::cookie_value(headers, oidc::SESSION_COOKIE);
        cfg.oidc_state.end_session(&session);
        let clear = vec![oidc::clear_cookie_header(oidc::SESSION_COOKIE, "/")];
        if method == "GET" {
            if let Some(oidc_cfg) = &cfg.oidc {
                if let Some(url) = oidc::end_session_url(&cfg.oidc_state, oidc_cfg) {
                    return redirect(url, clear);
                }
            }
            return redirect("/".into(), clear);
        }
        let mut resp = jresp(200, json!({"logged_out": true,
            "note": "session cleared server-side; break-glass token is client-held, discard it"}));
        resp.headers = clear.into_iter().map(|c| ("Set-Cookie".to_string(), c)).collect();
        return resp;
    }
    let user = match authenticate(cfg, headers) {
        Some(u) => u, None => return err(401,
            "unauthenticated: break-glass Bearer token, OIDC Bearer JWT, or SSO session required"),
    };
    let state = load_state(&cfg.state_path);
    let items = items_vec(&state);
    match (method, path_only) {
        ("GET", "/api/me") => {
            let perms: Vec<&str> = ["read","run","cycle","schedule","raise",
                "snooze","handoff","baseline","decide","direct-write","direct-delete"]
                .into_iter().filter(|a| permitted(&user.role, a)).collect();
            jresp(200, json!({"username": user.username, "role": user.role,
                "auth_source": user.auth_source, "permissions": perms}))
        }
        ("GET", "/api/status") => jresp(200, status_doc(cfg, &user)),
        ("GET", "/api/items") => jresp(200, json!({"items": items,
            "note": "detected items; no ticket exists until Approve & Raise Ticket"})),
        ("GET", "/api/diff") => jresp(200, json!({"items": items.iter()
            .filter(|i| matches!(s(i,"class").as_str(),
                "documented-not-observed"|"undocumented"|"conflict"|"baseline-create"))
            .cloned().collect::<Vec<_>>(),
            "label": "documented, not observed = neutral drift label; adaptor never decides who is wrong"})),
        ("GET", "/api/conflicts") => jresp(200, json!({"items": items.iter()
            .filter(|i| matches!(s(i,"class").as_str(),
                "undocumented"|"conflict"|"reparenting"|"emergency-unreconciled"
                |"quarantine"|"identity-rebind"))
            .cloned().collect::<Vec<_>>(),
            "note": "sync locked until itsm-bridge ticket approved (fixture in lab)"})),
        ("GET", "/api/queues") => jresp(200, json!({
            "adaptor_sync": items.iter().filter(|i| s(i,"direction") == "sync-to-sot")
                .cloned().collect::<Vec<_>>(),
            "forgectm_push": items.iter().filter(|i| s(i,"direction") == "push-to-device")
                .cloned().collect::<Vec<_>>(),
            "human_review": items.iter()
                .filter(|i| !matches!(s(i,"direction").as_str(), "sync-to-sot"|"push-to-device"))
                .cloned().collect::<Vec<_>>(),
            "note": "direction is human choice per item; push is suggestion, never auto-queued; adaptor never pushes"})),
        ("GET", "/api/cables") => jresp(200, json!({
            "proposals": state.get("cable_proposals").cloned().unwrap_or(json!([])),
            "note": "proposal-first; unknown/stale/one-sided parked; never auto-created"})),
        ("GET", "/api/tickets") => jresp(200, json!({"tickets": tickets_vec(cfg),
            "provider": "fixture-ticket-provider (lab, NOT live ITSM)"})),
        ("GET", "/api/journal") => {
            let entries = Journal::entries(&cfg.journal_path).unwrap_or_default();
            let verify = Journal::verify(&cfg.journal_path)
                .map(|n| json!({"ok": true, "entries": n}))
                .unwrap_or_else(|e| json!({"ok": false, "error": e}));
            jresp(200, json!({"entries": entries, "verify": verify,
                "note": "append-only hash-chained before-image journal, all mutation paths"}))
        }
        ("GET", "/api/governance") => {
            let journal = Journal::entries(&cfg.journal_path).unwrap_or_default();
            jresp(200, governance(&state, &journal, &tickets_vec(cfg)))
        }
        ("GET", "/api/schedule") => jresp(200, schedule_doc(cfg)),
        ("POST", "/api/schedule") => {
            if let Err(r) = need(&user, "schedule") { return r; }
            match validate_schedule(body) {
                Ok(mut doc) => {
                    doc["updated_by"] = json!(user.username);
                    match std::fs::write(&cfg.schedule_path,
                        serde_json::to_string_pretty(&doc).unwrap()) {
                        Ok(()) => jresp(200, doc),
                        Err(e) => err(500, e.to_string()),
                    }
                }
                Err(e) => err(400, e),
            }
        }
        ("POST", "/api/run") => {
            if let Err(r) = need(&user, "run") { return r; }
            // Manual trigger only. Plan-only: no ticket, no apply, no push.
            let (obs, int, map) = match (read_json(&cfg.observed_path),
                read_json(&cfg.intended_path), read_json(&cfg.mapping_path)) {
                (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                _ => return err(500, "configured fixture files unreadable"),
            };
            match build_plan(&obs, &int, &map) {
                Ok(plan) => jresp(200, json!({"trigger": "manual", "by": user.username,
                    "scheduled": false, "plan": serde_json::to_value(&plan).unwrap(),
                    "zero_write": plan.zero_write,
                    "note": "manual Run = plan only; nothing applied, no ticket raised"})),
                Err(e) => err(400, e),
            }
        }
        ("POST", "/api/cycle") => {
            if let Err(r) = need(&user, "cycle") { return r; }
            let before_tickets = tickets_vec(cfg).len();
            let (obs, int, map) = match (read_json(&cfg.observed_path),
                read_json(&cfg.intended_path), read_json(&cfg.mapping_path)) {
                (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                _ => return err(500, "configured fixture files unreadable"),
            };
            match run_cycle(&cfg.state_path, &cfg.snapshot_dir, &obs, &int, &map) {
                Ok(r) => jresp(200, json!({"cycle": r.cycle, "plan_id": r.plan.plan_id,
                    "new_items": r.new_items, "aged_items": r.aged_items,
                    "counts": r.counts, "snapshot": r.snapshot_path,
                    "tickets_before": before_tickets,
                    "tickets_after": tickets_vec(cfg).len(),
                    "zero_write": {"forgesot_writes": 0, "tickets_raised": 0,
                        "ctm_executions": 0, "device_ssh": 0},
                    "note": "scheduled-cycle function: read/plan only"})),
                Err(e) => err(409, e),
            }
        }
        ("POST", "/api/items/raise-ticket") => {
            if let Err(r) = need(&user, "raise") { return r; }
            if body.get("confirm").and_then(|x| x.as_bool()) != Some(true) {
                return err(400, "explicit confirm:true required — Approve & Raise Ticket \
                    is a human click, never automatic");
            }
            match item_raise_ticket(&cfg.state_path, &cfg.ticket_file,
                &s(body, "key"), &s(body, "ticket_id"), &user.username,
                &s(body, "justification"), Some(&cfg.journal_path)) {
                Ok(t) => jresp(201, json!({"ticket_id": t.ticket_id, "state": "pending",
                    "raiser": user.username, "sync_locked": true,
                    "provider": "fixture-ticket-provider (lab, NOT live ITSM)",
                    "note": "step 1 done; ITSM approval is step 2"})),
                Err(e) => err(409, e),
            }
        }
        ("POST", "/api/items/snooze") => {
            if let Err(r) = need(&user, "snooze") { return r; }
            match snooze(&cfg.state_path, &s(body, "key"), &user.username,
                &s(body, "reason"),
                body.get("cycles").and_then(|x| x.as_u64()).unwrap_or(3)) {
                Ok(item) => jresp(200, json!({"item": item})),
                Err(e) => err(409, e),
            }
        }
        ("POST", "/api/items/mark-rejected") => {
            if let Err(r) = need(&user, "raise") { return r; }
            match mark_rejected(&cfg.state_path, &s(body, "key"), &user.username,
                body.get("cooldown_cycles").and_then(|x| x.as_u64()).unwrap_or(3)) {
                Ok(item) => jresp(200, json!({"item": item,
                    "note": "sync stays locked; re-raise needs cooldown + justification"})),
                Err(e) => err(409, e),
            }
        }
        ("POST", "/api/items/sync-check") => {
            if let Err(r) = need(&user, "raise") { return r; }
            let key = s(body, "key");
            let item = items.iter().find(|i| s(i, "dedup_key") == key);
            let ticket_id = item.map(|i| s(i, "ticket_id")).unwrap_or_default();
            let raiser = tickets_vec(cfg).iter()
                .find(|t| s(t, "ticket_id") == ticket_id)
                .map(|t| s(t, "raiser")).unwrap_or_default();
            match item_sync_check(&cfg.state_path, &cfg.ticket_file, &key,
                &raiser, &user.username) {
                Ok(msg) => jresp(200, json!({"unlocked": true, "message": msg,
                    "note": "gate check only; create-only sync itself is M2 lab CLI path"})),
                Err(e) => err(403, e),
            }
        }
        ("POST", "/api/tickets/decide") => {
            if let Err(r) = need(&user, "decide") { return r; }
            let provider = FixtureTickets { path: cfg.ticket_file.clone() };
            match provider.decide(&s(body, "ticket_id"), &user.username, &s(body, "state")) {
                Ok(t) => {
                    let _ = Journal::open(&cfg.journal_path).and_then(|mut j|
                        j.append("ticket-decided-fixture", json!({"ticket_id": t.ticket_id,
                            "approver": user.username, "state": t.state.name(),
                            "via": "m4-gui-api"})));
                    jresp(200, json!({"ticket_id": t.ticket_id, "state": t.state.name(),
                        "approver": user.username,
                        "note": "fixture decision simulating ITSM approver; not live ITSM"}))
                }
                Err(e) => err(409, e),
            }
        }
        ("POST", "/api/ctm-handoff") => {
            if let Err(r) = need(&user, "handoff") { return r; }
            if body.get("confirm").and_then(|x| x.as_bool()) != Some(true) {
                return err(400, "explicit confirm:true required — handoff is human-confirmed, never auto-queued");
            }
            let keys: Vec<String> = body.get("keys").and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|y| y.to_string())).collect())
                .unwrap_or_default();
            match build_handoff(&cfg.state_path, &keys, &user.username, &json!({})) {
                Ok(payload) => jresp(200, json!({"handoff": payload, "delivered": false,
                    "note": "payload only in M4 lab (ForgeCTM not configured); \
                             push plan + SoD approval remain ForgeCTM operator actions"})),
                Err(e) => err(409, e),
            }
        }
        ("POST", "/api/baseline/plan") => {
            if let Err(r) = need(&user, "baseline") { return r; }
            let serials = match validate_baseline(body) {
                Ok(v) => v, Err(e) => return err(400, e) };
            let (obs, int, map) = match (read_json(&cfg.observed_path),
                read_json(&cfg.intended_path), read_json(&cfg.mapping_path)) {
                (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                _ => return err(500, "configured fixture files unreadable"),
            };
            match build_plan(&obs, &int, &map) {
                Ok(plan) => {
                    let lines: Vec<Value> = plan.items.iter()
                        .filter(|i| serials.contains(&i.device_serial))
                        .map(|i| json!({"serial": i.device_serial, "class": i.class,
                            "object": i.object, "materiality_hash": i.materiality_hash,
                            "approval_required": i.approval_required}))
                        .collect();
                    jresp(200, json!({"serials": serials, "cap": crate::BATCH_CAP,
                        "per_device_atomic": true, "lines": lines,
                        "plan_id": plan.plan_id,
                        "note": "baseline plan only; write needs manual trigger + ticket approval (M2 path)"}))
                }
                Err(e) => err(400, e),
            }
        }
        ("POST", "/api/direct-write") => {
            if let Err(r) = need(&user, "direct-write") { return r; }
            if s(body, "reason").trim().is_empty() {
                return err(400, "direct write refused: reason required (audited)");
            }
            err(503, "direct write authorized for Admin/L3 but ForgeSoT write is not \
                configured in M4 lab; no write performed (use ForgeSoT API, journalled there)")
        }
        ("POST", "/api/direct-delete") => {
            if let Err(r) = need(&user, "direct-delete") { return r; }
            // Second person must AUTHENTICATE, not just be named: the
            // confirmer presents their own credential — break-glass
            // token or OIDC JWT in `confirmer_token` (or the
            // X-Confirmer-Authorization: Bearer header), or their own
            // SSO session in `confirmer_session` — verified server-side
            // exactly like actor auth. A name-only `confirmer` string
            // (even a real Admin/L3 username) is rejected.
            let header_token = headers.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-confirmer-authorization"))
                .map(|(_, v)| v.strip_prefix("Bearer ").unwrap_or(v).trim().to_string())
                .unwrap_or_default();
            let body_token = s(body, "confirmer_token");
            let confirmer = if !header_token.is_empty() {
                authenticate_token(cfg, &header_token)
            } else if !body_token.trim().is_empty() {
                authenticate_token(cfg, &body_token)
            } else if !s(body, "confirmer_session").trim().is_empty() {
                authenticate_session(cfg, &s(body, "confirmer_session"))
            } else { None };
            let Some(confirmer) = confirmer else {
                return err(403, "direct delete refused: confirmer must authenticate \
                    with their own credentials (confirmer_token break-glass/OIDC JWT, \
                    X-Confirmer-Authorization header, or confirmer_session); \
                    a name-only confirmer is rejected");
            };
            // If a confirmer name is also supplied it must be the person
            // who actually authenticated — never a different identity.
            let claimed = s(body, "confirmer");
            if !claimed.is_empty() && claimed != confirmer.username {
                return err(403, "direct delete refused: confirmer name does not \
                    match the authenticated confirmer identity");
            }
            let actor = DirectDeleteParty::authenticated(
                &user.username, &user.role, &user.auth_source);
            let second = DirectDeleteParty::authenticated(
                &confirmer.username, &confirmer.role, &confirmer.auth_source);
            if let Err(e) = verify_direct_delete(&actor, &second, &s(body, "reason")) {
                let status = if s(body, "reason").trim().is_empty() { 400 } else { 403 };
                return err(status, e.replace("direct delete denied", "direct delete refused"));
            }
            // Record BOTH authenticated identities in the journal/audit
            // before answering, even though the lab performs no delete.
            let entry = match Journal::open(&cfg.journal_path).and_then(|mut j|
                j.append("direct-delete", json!({
                    "entity": s(body, "entity"), "object_id": s(body, "id"),
                    "requester": user.username, "requester_role": user.role,
                    "requester_auth_source": user.auth_source,
                    "confirmer": confirmer.username, "confirmer_role": confirmer.role,
                    "confirmer_auth_source": confirmer.auth_source,
                    "reason": redact(&s(body, "reason")),
                    "provenance": "direct, no ticket",
                    "result": "not-performed-sot-not-configured"}))) {
                Ok(e) => e,
                Err(e) => return err(500, format!(
                    "direct delete refused: journal/audit write failed: {e}")),
            };
            jresp(503, json!({
                "error": "direct delete authorized (authenticated second-person ok) \
                    but ForgeSoT write is not configured in M4 lab; no delete performed",
                "requester": user.username, "requester_role": user.role,
                "requester_auth_source": user.auth_source,
                "confirmer": confirmer.username, "confirmer_role": confirmer.role,
                "confirmer_auth_source": confirmer.auth_source,
                "journal_seq": entry["seq"]}))
        }
        _ => err(404, format!("no route {method} {path_only}")),
    }
}

pub fn serve(cfg: ServeConfig) -> Result<(), String> {
    let listener = TcpListener::bind(&cfg.bind)
        .map_err(|e| format!("bind {}: {e}", cfg.bind))?;
    println!("forgesot-populator serving on http://{} (ui={}, api=/api, openapi=/api/openapi.json, sso={})",
        cfg.bind, cfg.ui,
        cfg.oidc.as_ref().map(|o| format!("molecule-oidc issuer={} client_id={}",
            o.issuer, o.client_id))
            .unwrap_or_else(|| "not configured (break-glass only)".into()));
    let cfg = Arc::new(cfg);
    for stream in listener.incoming() {
        let cfg = Arc::clone(&cfg);
        match stream {
            Ok(mut sock) => {
                std::thread::spawn(move || {
                    let mut buf = vec![0u8; 65536];
                    let mut n = 0usize;
                    // read headers, then body per Content-Length
                    loop {
                        match sock.read(&mut buf[n..]) {
                            Ok(0) => break,
                            Ok(m) => {
                                n += m;
                                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                                if let Some(pos) = text.find("\r\n\r\n") {
                                    let clen: usize = text[..pos].lines()
                                        .find_map(|l| l.to_lowercase()
                                            .strip_prefix("content-length:")
                                            .and_then(|v| v.trim().parse().ok()))
                                        .unwrap_or(0);
                                    if n >= pos + 4 + clen { break; }
                                }
                                if n >= buf.len() { break; }
                            }
                            Err(_) => break,
                        }
                    }
                    let text = String::from_utf8_lossy(&buf[..n]).to_string();
                    let mut parts = text.splitn(2, "\r\n\r\n");
                    let head = parts.next().unwrap_or("");
                    let body_text = parts.next().unwrap_or("");
                    let mut first = head.split_whitespace();
                    let method = first.next().unwrap_or("GET").to_string();
                    let path = first.next().unwrap_or("/").to_string();
                    let headers: Vec<(String, String)> = head.lines().skip(1)
                        .filter_map(|l| l.split_once(':')
                            .map(|(k, v)| (k.trim().to_ascii_lowercase(),
                                           v.trim().to_string())))
                        .collect();
                    let body: Value = serde_json::from_str(body_text).unwrap_or(json!({}));
                    let resp = route_req(&cfg, &method, &path, &headers, &body);
                    let reason = match resp.status { 200=>"OK",201=>"Created",
                        302=>"Found",400=>"Bad Request",401=>"Unauthorized",
                        403=>"Forbidden",404=>"Not Found",409=>"Conflict",
                        500=>"Internal Server Error",502=>"Bad Gateway",
                        503=>"Service Unavailable", _=>"OK" };
                    let mut out = format!("HTTP/1.1 {} {}\r\nContent-Type: {}\r\n\
                        Content-Length: {}\r\nConnection: close\r\n",
                        resp.status, reason, resp.ctype, resp.body.len());
                    for (k, v) in &resp.headers { out += &format!("{k}: {v}\r\n"); }
                    out += "\r\n";
                    out += &resp.body;
                    let _ = sock.write_all(out.as_bytes());
                });
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}

pub const GUI_HTML: &str = r##"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ForgeSoT Populator — M4</title>
<style>body{font-family:system-ui,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
header{padding:14px 20px;background:#1e293b;display:flex;gap:12px;flex-wrap:wrap;align-items:center}
h1{font-size:18px;margin:0}.badge{background:#334155;border-radius:10px;padding:2px 9px;font-size:12px}
.warn{background:#7c2d12}.ok{background:#14532d}nav{display:flex;gap:6px;flex-wrap:wrap;padding:10px 20px}
button{background:#2563eb;color:#fff;border:0;border-radius:6px;padding:7px 13px;cursor:pointer}
button.ghost{background:#334155}button.danger{background:#b91c1c}button:disabled{opacity:.45}
main{padding:0 20px 30px}section{display:none}section.on{display:block}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{border:1px solid #334155;padding:5px 8px;text-align:left}
.card{background:#1e293b;border-radius:8px;padding:12px;margin:10px 0}pre{white-space:pre-wrap;font-size:12px}
input,select{background:#0f172a;color:#e2e8f0;border:1px solid #475569;border-radius:6px;padding:6px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px}.big{font-size:26px}</style>
</head><body>
<header><h1>ForgeSoT Populator</h1><span class="badge">M4 GUI + operations</span>
<span class="badge warn">LAB — fixture adapters, NOT live molecule-new / ITSM / ForgeSoT write</span>
<span id="who" class="badge">not signed in</span>
<input id="token" type="password" placeholder="Break-glass token" size="26">
<button data-action="login">Sign in</button>
<a href="/auth/oidc/login"><button type="button">Login with Molecule</button></a>
<button class="ghost" data-action="logout">Logout</button></header>
<nav id="tabs"></nav><main id="main"></main>
<script>
const SCREENS=["Dashboard","Manual Run","Schedule","Diff","Conflicts & Tickets","Apply Queues","Baseline","Cables","Journal / Audit","Governance"];
let cur="Dashboard";
const tok=()=>sessionStorage.getItem("pop_token")||"";
async function api(m,p,b){const h={"Content-Type":"application/json"};if(tok())h["Authorization"]="Bearer "+tok();
 const r=await fetch(p,{method:m,headers:h,body:b?JSON.stringify(b):undefined});
 const d=await r.json().catch(()=>({})); if(!r.ok) throw new Error(r.status+" "+(d.error||"")); return d;}
const esc=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function table(rows,cols){if(!rows.length)return "<p>None.</p>";return "<table><tr>"+cols.map(c=>"<th>"+esc(c)+"</th>").join("")+"</tr>"+
 rows.map(r=>"<tr>"+cols.map(c=>"<td>"+esc(r[c])+"</td>").join("")+"</tr>").join("")+"</table>";}
function show(name){cur=name;document.querySelectorAll("#tabs button").forEach(b=>b.className=b.textContent===name?"":"ghost");render();}
document.getElementById("tabs").innerHTML=SCREENS.map(s=>`<button class="ghost" data-action="tab" data-screen="${esc(s)}">${esc(s)}</button>`).join("");
document.addEventListener("click",e=>{const b=e.target.closest("[data-action]");if(!b)return;
 const a=b.dataset.action;
 if(a==="tab")show(b.dataset.screen);
 else if(a==="login")login();
 else if(a==="logout")logout();
 else if(a==="run")act(()=>api("POST","/api/run",{}));
 else if(a==="cycle")act(()=>api("POST","/api/cycle",{}));
 else if(a==="schedule-save")act(()=>api("POST","/api/schedule",{interval_secs:+document.getElementById("iv").value,enabled:document.getElementById("en").checked}));
 else if(a==="raise")raiseT(b.dataset.key);
 else if(a==="sync-check")act(()=>api("POST","/api/items/sync-check",{key:b.dataset.key}));
 else if(a==="snooze")snoozeI(b.dataset.key);
 else if(a==="handoff")handoff();
 else if(a==="baseline-plan")act(()=>api("POST","/api/baseline/plan",{serials:document.getElementById("serials").value.split(",").map(x=>x.trim()).filter(Boolean)}));});
async function login(){sessionStorage.setItem("pop_token",document.getElementById("token").value.trim());render();}
async function logout(){sessionStorage.removeItem("pop_token");
 try{await fetch("/auth/logout",{method:"POST"});}catch(e){} render();}
async function act(fn){try{const d=await fn();alert(JSON.stringify(d,null,1).slice(0,1200));render();}
 catch(e){alert("Refused / error: "+e.message);}}
async function render(){const m=document.getElementById("main");
 try{const me=await api("GET","/api/me");
  document.getElementById("who").textContent=me.username+" · "+me.role+" · "+me.permissions.join(",");
  if(cur==="Dashboard"){const s=await api("GET","/api/status");
   m.innerHTML=`<div class="grid"><div class="card">Cycle<div class="big">${esc(s.cycle)}</div></div>
   <div class="card">Items<div class="big">${esc(s.items_total)}</div>${esc(JSON.stringify(s.items_by_class))}</div>
   <div class="card">Tickets (fixture)<div class="big">${esc(s.tickets_total)}</div></div>
   <div class="card">Cable proposals<div class="big">${esc(s.cable_proposals)}</div></div></div>
   <div class="card"><h3>Adapter health</h3>${table(Object.entries(s.adapters).map(([k,v])=>({adapter:k,state:v.state,note:v.note})),["adapter","state","note"])}</div>
   <div class="card"><h3>Rules</h3>${s.rules.map(r=>"<div>• "+esc(r)+"</div>").join("")}</div>`;}
  else if(cur==="Manual Run"){m.innerHTML=`<div class="card"><h3>Manual Run trigger</h3>
   <p>Run is <b>manual only, never scheduled</b>. Plan only — nothing applied, no ticket raised.</p>
   <button data-action="run">Run plan now</button>
   <button class="ghost" data-action="cycle">Run one diff/conflict cycle (read/plan only)</button></div>`;}
  else if(cur==="Schedule"){const s=await api("GET","/api/schedule");
   m.innerHTML=`<div class="card"><h3>Schedule — Diff/Conflicts only</h3><pre>${esc(JSON.stringify(s,null,1))}</pre>
   <label>Interval secs <input id="iv" type="number" value="${esc(s.interval_secs)}"></label>
   <label><input id="en" type="checkbox" ${s.enabled?"checked":""}> enabled</label>
   <button data-action="schedule-save">Save (Admin/L3)</button>
   <p>Scheduled cycles never run/apply/baseline/raise tickets — server refuses such config.</p></div>`;}
  else if(cur==="Diff"){const d=await api("GET","/api/diff");
   m.innerHTML=`<div class="card"><h3>Diff</h3><p>${esc(d.label)}</p>${table(d.items,["serial","object","class","direction","state","age_cycles","detail"])}</div>`;}
  else if(cur==="Conflicts & Tickets"){const c=await api("GET","/api/conflicts");const t=await api("GET","/api/tickets");
   m.innerHTML=`<div class="card"><h3>Conflicts — sync locked till ticket approved</h3><p>${esc(c.note)}</p>
   ${c.items.map(i=>`<div class="card"><b>${esc(i.serial)} ${esc(i.object)}</b> ${esc(i.class)} · ${esc(i.state)} · ticket ${esc(i.ticket_id||"none — detected, awaiting your decision")}<br>
   <button data-action="raise" data-key="${esc(i.dedup_key)}">Approve &amp; Raise Ticket</button>
   <button class="ghost" data-action="sync-check" data-key="${esc(i.dedup_key)}">Sync unlock check</button>
   <button class="ghost" data-action="snooze" data-key="${esc(i.dedup_key)}">Snooze</button></div>`).join("")||"<p>None.</p>"}</div>
   <div class="card"><h3>Tickets (${esc(t.provider)})</h3>${table(t.tickets,["ticket_id","state","raiser","approver","direction"])}</div>`;}
  else if(cur==="Apply Queues"){const q=await api("GET","/api/queues");
   m.innerHTML=`<div class="card"><h3>Adaptor Sync → ForgeSoT</h3>${table(q.adaptor_sync,["serial","object","class","state","ticket_id"])}</div>
   <div class="card"><h3>ForgeCTM Push → device (human-confirmed only)</h3>${table(q.forgectm_push,["serial","object","class","state","age_cycles"])}
   <button data-action="handoff">Confirm selected drift handoff to ForgeCTM</button><p>${esc(q.note)}</p></div>`;}
  else if(cur==="Baseline"){m.innerHTML=`<div class="card"><h3>Baseline — enumerated serials, cap 20</h3>
   <p>No selectors, no whole-network. Plan only here; write needs ticket approval (M2 path).</p>
   <input id="serials" size="50" placeholder="SN002,SN003">
   <button data-action="baseline-plan">Baseline plan</button></div>`;}
  else if(cur==="Cables"){const c=await api("GET","/api/cables");
   m.innerHTML=`<div class="card"><h3>Cable proposals</h3><p>${esc(c.note)}</p>${table(c.proposals,["pair","protocol","state","warning","approval_required"])}</div>`;}
  else if(cur==="Journal / Audit"){const j=await api("GET","/api/journal");
   m.innerHTML=`<div class="card"><h3>Journal / audit</h3><p>Hash chain: ${esc(JSON.stringify(j.verify))} · ${esc(j.note)}</p>
   ${table(j.entries.slice(-40),["seq","kind","ticket_id","raiser","approver"])}</div>`;}
  else if(cur==="Governance"){const g=await api("GET","/api/governance");
   m.innerHTML=`<div class="grid"><div class="card">% direct<div class="big">${esc(g.pct_resolved_via_direct)}%</div>
   direct ${esc(g.direct_write_or_delete_count)} vs ticket-approved ${esc(g.ticket_approved_count)}</div>
   <div class="card">Emergency unreconciled<div class="big">${esc(g.emergency_unreconciled.length)}</div></div>
   <div class="card">Snoozed / events<div class="big">${esc(g.snoozed)} / ${esc(g.snooze_events)}</div>expiries ${esc(g.snooze_expiries)}</div>
   <div class="card">Stale approvals<div class="big">${esc(g.stale_approvals.length)}</div>pending ${esc(g.pending_tickets)}</div>
   <div class="card">Rejected-locked<div class="big">${esc(g.rejected_locked)}</div>voided ${esc(g.approval_voided)} · flap ${esc(g.flap_escalated)}</div></div>
   <div class="card"><pre>${esc(JSON.stringify(g,null,1))}</pre></div>`;}
 }catch(e){m.innerHTML=`<div class="card"><h3>Sign in required</h3><p>${esc(e.message)}</p>
  <p>Use <b>Login with Molecule</b> (SSO) above, or paste a break-glass token. The local admin token signs in as <b>breakglass-admin</b>; Molecule SSO <b>admin</b> is a separate user. Roles: Admin/L3 direct, L2/L1/Operator approval-only, Viewer read-only, adaptor neither. Enforcement is server-side.</p></div>`;}}
function raiseT(key){const id=prompt("Ticket ID (explicit human raise; ITSM approval is step 2):","CHG-");
 if(id&&confirm("Approve & Raise Ticket "+id+" for:\n"+key))act(()=>api("POST","/api/items/raise-ticket",{key,ticket_id:id,confirm:true}));}
function snoozeI(key){const r=prompt("Snooze reason (audited; security items refused):");
 if(r)act(()=>api("POST","/api/items/snooze",{key,reason:r,cycles:3}));}
async function handoff(){const q=await api("GET","/api/queues");
 const keys=q.forgectm_push.filter(i=>i.class==="documented-not-observed").map(i=>i.dedup_key);
 if(!keys.length)return alert("No documented-not-observed items.");
 if(confirm("Human-confirm ForgeCTM handoff for "+keys.length+" drift item(s)?\nNever auto-queued; ForgeCTM SoD approval still required."))
  act(()=>api("POST","/api/ctm-handoff",{keys,confirm:true}));}
show("Dashboard");
</script></body></html>"##;
