//! M6 SSO relying-party tests against a fake Molecule OIDC provider
//! (local ES256 IdP: discovery + JWKS + token endpoint). No real secrets:
//! the signing key and client value below are test-only fixtures.
use forgesot_populator::m4::*;
use forgesot_populator::oidc::*;
use forgesot_populator::sha256_hex;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

fn signing_key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}
fn jwks_doc() -> Value {
    let point = signing_key().verifying_key().to_encoded_point(false);
    json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "test-key-1",
        "use": "sig", "alg": "ES256",
        "x": b64url_encode(point.x().unwrap()),
        "y": b64url_encode(point.y().unwrap())}]})
}
fn mint(claims: &Value) -> String {
    mint_alg(claims, "ES256")
}
fn mint_alg(claims: &Value, alg: &str) -> String {
    let header = b64url_encode(json!({"alg": alg, "kid": "test-key-1", "typ": "JWT"})
        .to_string().as_bytes());
    let payload = b64url_encode(claims.to_string().as_bytes());
    let input = format!("{header}.{payload}");
    let sig: Signature = signing_key().sign(input.as_bytes());
    format!("{input}.{}", b64url_encode(&sig.to_bytes()))
}
fn now() -> i64 { forgesot_populator::m2::now_unix() }
fn claims(issuer: &str, roles: &[&str]) -> Value {
    claims_as(issuer, "sso-asha", "user-42", roles)
}
fn claims_as(issuer: &str, username: &str, sub: &str, roles: &[&str]) -> Value {
    json!({"iss": issuer, "aud": "forgesot-populator", "sub": sub,
        "preferred_username": username, "roles": roles,
        "iat": now(), "exp": now() + 3600})
}

#[derive(Clone)]
struct FakeState {
    nonce: String, roles: Vec<String>, aud: String, exp_offset: i64,
    iss_override: String, client_value: String, verifier_seen: String,
    username: String, sub: String,
}
fn start_fake() -> (String, Arc<Mutex<FakeState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let state = Arc::new(Mutex::new(FakeState {
        nonce: String::new(), roles: vec!["operator".into()],
        aud: "forgesot-populator".into(), exp_offset: 3600,
        iss_override: String::new(),
        client_value: ["fake", "client", "value"].join("-"),
        verifier_seen: String::new(),
        username: "sso-asha".into(), sub: "user-42".into(),
    }));
    let (b, st) = (base.clone(), Arc::clone(&state));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { continue };
            let mut buf = vec![0u8; 16384];
            let mut n = 0;
            loop {
                match sock.read(&mut buf[n..]) {
                    Ok(0) | Err(_) => break,
                    Ok(m) => {
                        n += m;
                        let text = String::from_utf8_lossy(&buf[..n]).to_string();
                        if let Some(pos) = text.find("\r\n\r\n") {
                            let clen: usize = text[..pos].lines()
                                .find_map(|l| l.to_lowercase().strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse().ok())).unwrap_or(0);
                            if n >= pos + 4 + clen { break; }
                        }
                        if n >= buf.len() { break; }
                    }
                }
            }
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            let doc = if path.starts_with("/.well-known/") {
                json!({"issuer": b, "authorization_endpoint": format!("{b}/authorize"),
                    "token_endpoint": format!("{b}/token"),
                    "jwks_uri": format!("{b}/jwks"),
                    "end_session_endpoint": format!("{b}/logout")})
            } else if path.starts_with("/jwks") {
                jwks_doc()
            } else if path.starts_with("/token") {
                let form = parse_query(&body);
                let mut s = st.lock().unwrap();
                s.verifier_seen = form.get("code_verifier").cloned().unwrap_or_default();
                assert_eq!(form.get("grant_type").map(|x| x.as_str()),
                    Some("authorization_code"));
                assert_eq!(form.get("client_id").map(|x| x.as_str()),
                    Some("forgesot-populator"));
                assert_eq!(form.get("client_secret"), Some(&s.client_value),
                    "client value must be sent to token endpoint only");
                assert!(!s.verifier_seen.is_empty(), "PKCE verifier required");
                let iss = if s.iss_override.is_empty() { b.clone() }
                    else { s.iss_override.clone() };
                let mut c = claims_as(&iss, &s.username.clone(), &s.sub.clone(), &[]);
                c["roles"] = json!(s.roles);
                c["aud"] = json!(s.aud);
                c["exp"] = json!(now() + s.exp_offset);
                c["nonce"] = json!(s.nonce);
                json!({"id_token": mint(&c), "token_type": "Bearer", "expires_in": 3600})
            } else {
                json!({"error": "not found"})
            };
            let payload = doc.to_string();
            let _ = sock.write_all(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(), payload).as_bytes());
        }
    });
    (base, state)
}

fn cfg(issuer: Option<&str>) -> ServeConfig {
    let mk = |u: &str, r: &str| User { username: u.into(), role: r.into(),
        token_sha256: sha256_hex(format!("tok-{u}").as_bytes()),
        auth_source: "break-glass".into() };
    ServeConfig { bind: "127.0.0.1:0".into(), ui: true,
        state_path: "evidence/m3-state.json".into(),
        snapshot_dir: "/tmp/pop-m6-test-snap".into(),
        ticket_file: "evidence/m3-tickets.json".into(),
        // temp journal: direct-delete route journals both identities;
        // tests must not append to the repo evidence journal
        journal_path: std::env::temp_dir()
            .join(format!("pop-m6-journal-{}.jsonl", std::process::id()))
            .to_string_lossy().into_owned(),
        observed_path: "fixtures/m3-observed.json".into(),
        intended_path: "fixtures/m3-intended.json".into(),
        mapping_path: "fixtures/mapping.json".into(),
        schedule_path: "/tmp/pop-m6-test-schedule.json".into(),
        users: vec![mk("admin-a", "admin"), mk("view-vic", "viewer")],
        oidc: issuer.map(|i| OidcConfig { issuer: i.into(),
            client_id: "forgesot-populator".into(),
            client_secret: ["fake", "client", "value"].join("-"),
            redirect_uri: "http://127.0.0.1:8642/auth/oidc/callback".into() }),
        oidc_state: Arc::new(OidcState::new()) }
}
fn hdr(resp: &Resp, name: &str) -> Vec<String> {
    resp.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone()).collect()
}
fn cookie_pair(resp: &Resp, name: &str) -> String {
    hdr(resp, "set-cookie").into_iter()
        .find(|c| c.starts_with(&format!("{name}=")))
        .map(|c| c.split(';').next().unwrap().to_string()).unwrap_or_default()
}
/// Full login dance; returns (session cookie pair, callback response).
fn login(c: &ServeConfig, fake: &Arc<Mutex<FakeState>>) -> (String, Resp) {
    let r = route_req(c, "GET", "/auth/oidc/login", &[], &json!({}));
    assert_eq!(r.status, 302, "login redirect: {}", r.body);
    let location = hdr(&r, "location").pop().unwrap();
    assert!(location.contains("code_challenge_method=S256"), "{location}");
    assert!(location.contains("response_type=code"), "{location}");
    let q = parse_query(location.split_once('?').unwrap().1);
    let (state, nonce) = (q["state"].clone(), q["nonce"].clone());
    assert!(!state.is_empty() && !nonce.is_empty() && !q["code_challenge"].is_empty());
    fake.lock().unwrap().nonce = nonce;
    let state_cookie = cookie_pair(&r, STATE_COOKIE);
    assert_eq!(state_cookie, format!("{STATE_COOKIE}={state}"));
    let cb = route_req(c, "GET",
        &format!("/auth/oidc/callback?code=fake-code&state={state}"),
        &[("cookie".into(), state_cookie)], &json!({}));
    (cookie_pair(&cb, SESSION_COOKIE), cb)
}
fn me(c: &ServeConfig, headers: &[(String, String)]) -> (u16, Value) {
    let r = route_req(c, "GET", "/api/me", headers, &json!({}));
    (r.status, serde_json::from_str(&r.body).unwrap())
}
fn bearer(t: &str) -> Vec<(String, String)> {
    vec![("authorization".into(), format!("Bearer {t}"))]
}
fn cookie_h(pair: &str) -> Vec<(String, String)> {
    vec![("cookie".into(), pair.to_string())]
}

#[test]
fn role_mapping_matrix() {
    assert_eq!(map_roles(&json!({"roles": ["viewer", "admin"]})).unwrap(), "admin");
    assert_eq!(map_roles(&json!({"roles": ["l2"]})).unwrap(), "l2");
    assert_eq!(map_roles(&json!({"roles": ["l1", "viewer"]})).unwrap(), "l1");
    assert_eq!(map_roles(&json!({"role": "operator"})).unwrap(), "operator");
    assert_eq!(map_roles(&json!({"roles": ["forgesot-populator:l3"]})).unwrap(), "l3");
    assert_eq!(map_roles(&json!({"roles": ["adaptor"]})), None,
        "adaptor never via OIDC");
    assert_eq!(map_roles(&json!({"roles": ["superuser"]})), None);
    assert_eq!(map_roles(&json!({})), None);
    // l1/l2 approval-only in the existing matrix
    for r in ["l1", "l2"] {
        assert!(permitted(r, "raise") && permitted(r, "run"));
        assert!(!permitted(r, "direct-write") && !permitted(r, "decide"));
    }
}

#[test]
fn oidc_login_session_and_gates() {
    let (base, fake) = start_fake();
    let c = cfg(Some(&base));
    fake.lock().unwrap().roles = vec!["operator".into()];
    let (session, cb) = login(&c, &fake);
    assert_eq!(cb.status, 302, "{}", cb.body);
    assert!(!session.is_empty());
    assert!(!fake.lock().unwrap().verifier_seen.is_empty(), "PKCE verifier exchanged");
    let (status, me_doc) = me(&c, &cookie_h(&session));
    assert_eq!(status, 200);
    assert_eq!(me_doc["username"], "sso-asha");
    assert_eq!(me_doc["role"], "operator");
    assert_eq!(me_doc["auth_source"], "oidc-session");
    // approve gates unchanged: operator cannot decide or direct-write
    for path in ["/api/tickets/decide", "/api/direct-write"] {
        let r = route_req(&c, "POST", path, &cookie_h(&session),
            &json!({"ticket_id": "T1", "state": "approved", "reason": "x"}));
        assert_eq!(r.status, 403, "{path}: {}", r.body);
    }
    // raise still needs explicit confirm
    let r = route_req(&c, "POST", "/api/items/raise-ticket", &cookie_h(&session),
        &json!({"key": "k", "ticket_id": "T1"}));
    assert_eq!(r.status, 400, "{}", r.body);
    // logout kills the session server-side
    let r = route_req(&c, "POST", "/auth/logout", &cookie_h(&session), &json!({}));
    assert_eq!(r.status, 200);
    assert_eq!(me(&c, &cookie_h(&session)).0, 401);
}

#[test]
fn oidc_viewer_read_only_and_admin_gate() {
    let (base, fake) = start_fake();
    let c = cfg(Some(&base));
    // viewer via Bearer JWT: read ok, run refused
    let viewer = mint(&claims(&base, &["viewer"]));
    assert_eq!(me(&c, &bearer(&viewer)).1["role"], "viewer");
    assert_eq!(me(&c, &bearer(&viewer)).1["auth_source"], "oidc-bearer");
    let r = route_req(&c, "POST", "/api/run", &bearer(&viewer), &json!({}));
    assert_eq!(r.status, 403, "viewer read-only: {}", r.body);
    // l2 bearer: approval-only (run ok, decide/direct refused)
    let l2 = mint(&claims(&base, &["l2"]));
    let r = route_req(&c, "POST", "/api/run", &bearer(&l2), &json!({}));
    assert_eq!(r.status, 200, "l2 run: {}", r.body);
    let r = route_req(&c, "POST", "/api/direct-write", &bearer(&l2),
        &json!({"reason": "x"}));
    assert_eq!(r.status, 403);
    // admin session: direct-write passes RBAC (503 not-configured, no write)
    fake.lock().unwrap().roles = vec!["admin".into()];
    let (session, _) = login(&c, &fake);
    let r = route_req(&c, "POST", "/api/direct-write", &cookie_h(&session),
        &json!({"reason": "lab check"}));
    assert_eq!(r.status, 503, "admin gate unchanged: {}", r.body);
}

#[test]
fn oidc_rejects_expired_wrong_aud_iss_nonce_alg_tamper() {
    let (base, fake) = start_fake();
    let c = cfg(Some(&base));
    // expired id_token
    fake.lock().unwrap().exp_offset = -3600;
    assert_eq!(login(&c, &fake).1.status, 401);
    fake.lock().unwrap().exp_offset = 3600;
    // wrong aud
    fake.lock().unwrap().aud = "some-other-client".into();
    assert_eq!(login(&c, &fake).1.status, 401);
    fake.lock().unwrap().aud = "forgesot-populator".into();
    // wrong iss
    fake.lock().unwrap().iss_override = "http://127.0.0.1:9/evil".into();
    assert_eq!(login(&c, &fake).1.status, 401);
    fake.lock().unwrap().iss_override = String::new();
    // nonce mismatch: provider mints a different nonce than login sent
    let r = route_req(&c, "GET", "/auth/oidc/login", &[], &json!({}));
    let location = hdr(&r, "location").pop().unwrap();
    let q = parse_query(location.split_once('?').unwrap().1);
    fake.lock().unwrap().nonce = "attacker-nonce".into();
    let cb = route_req(&c, "GET",
        &format!("/auth/oidc/callback?code=x&state={}", q["state"]),
        &cookie_h(&cookie_pair(&r, STATE_COOKIE)), &json!({}));
    assert_eq!(cb.status, 401, "nonce: {}", cb.body);
    // bearer: expired / wrong aud / alg confusion / tampered payload
    let mut expired = claims(&base, &["admin"]);
    expired["exp"] = json!(now() - 3600);
    assert_eq!(me(&c, &bearer(&mint(&expired))).0, 401);
    let mut wrong_aud = claims(&base, &["admin"]);
    wrong_aud["aud"] = json!("other");
    assert_eq!(me(&c, &bearer(&mint(&wrong_aud))).0, 401);
    assert_eq!(me(&c, &bearer(&mint_alg(&claims(&base, &["admin"]), "none"))).0, 401);
    assert_eq!(me(&c, &bearer(&mint_alg(&claims(&base, &["admin"]), "HS256"))).0, 401);
    let good = mint(&claims(&base, &["viewer"]));
    let mut parts: Vec<&str> = good.split('.').collect();
    let forged_payload = b64url_encode(claims(&base, &["admin"]).to_string().as_bytes());
    parts[1] = &forged_payload;
    assert_eq!(me(&c, &bearer(&parts.join("."))).0, 401, "tampered payload");
    // no recognized role = no access
    assert_eq!(me(&c, &bearer(&mint(&claims(&base, &["adaptor"])))).0, 401);
}

#[test]
fn oidc_state_single_use_and_cookie_bound() {
    let (base, fake) = start_fake();
    let c = cfg(Some(&base));
    let r = route_req(&c, "GET", "/auth/oidc/login", &[], &json!({}));
    let location = hdr(&r, "location").pop().unwrap();
    let q = parse_query(location.split_once('?').unwrap().1);
    fake.lock().unwrap().nonce = q["nonce"].clone();
    // wrong state cookie
    let cb = route_req(&c, "GET",
        &format!("/auth/oidc/callback?code=x&state={}", q["state"]),
        &cookie_h(&format!("{STATE_COOKIE}=wrong")), &json!({}));
    assert_eq!(cb.status, 401);
    // unknown state
    let cb = route_req(&c, "GET", "/auth/oidc/callback?code=x&state=nope",
        &cookie_h(&format!("{STATE_COOKIE}=nope")), &json!({}));
    assert_eq!(cb.status, 401);
    // good callback, then replay of the same state must fail
    let state_cookie = cookie_pair(&r, STATE_COOKIE);
    let url = format!("/auth/oidc/callback?code=x&state={}", q["state"]);
    assert_eq!(route_req(&c, "GET", &url, &cookie_h(&state_cookie), &json!({})).status, 302);
    assert_eq!(route_req(&c, "GET", &url, &cookie_h(&state_cookie), &json!({})).status, 401,
        "state replay refused");
}

#[test]
fn oidc_downgrade_syncs_to_live_session() {
    let (base, fake) = start_fake();
    let c = cfg(Some(&base));
    fake.lock().unwrap().roles = vec!["admin".into()];
    let (session, _) = login(&c, &fake);
    assert_eq!(me(&c, &cookie_h(&session)).1["role"], "admin");
    // same sub later presents a viewer Bearer token: shadow downgrades,
    // existing session immediately loses admin.
    let viewer = mint(&claims(&base, &["viewer"]));
    assert_eq!(me(&c, &bearer(&viewer)).1["role"], "viewer");
    assert_eq!(me(&c, &cookie_h(&session)).1["role"], "viewer",
        "downgrade sync to live session");
    let r = route_req(&c, "POST", "/api/direct-write", &cookie_h(&session),
        &json!({"reason": "x"}));
    assert_eq!(r.status, 403);
    // role removed entirely: session revoked
    let none = mint(&claims(&base, &[]));
    assert_eq!(me(&c, &bearer(&none)).0, 401);
    assert_eq!(me(&c, &cookie_h(&session)).0, 401, "revoked shadow kills session");
}

#[test]
fn break_glass_preserved_with_and_without_sso() {
    let (base, _fake) = start_fake();
    let with_sso = cfg(Some(&base));
    let (status, doc) = me(&with_sso, &bearer("tok-admin-a"));
    assert_eq!(status, 200);
    assert_eq!(doc["role"], "admin");
    assert_eq!(doc["auth_source"], "break-glass");
    let without = cfg(None);
    assert_eq!(me(&without, &bearer("tok-admin-a")).0, 200);
    let r = route_req(&without, "GET", "/auth/oidc/login", &[], &json!({}));
    assert_eq!(r.status, 503, "SSO off labelled, break-glass remains");
    assert_eq!(me(&without, &bearer("tok-wrong")).0, 401);
    // partial env config fails closed; empty = disabled; client_id default
    let partial = OidcConfig::from_map(|k| match k {
        "MOLECULE_OIDC_ISSUER" => Some("http://127.0.0.1:30880".into()),
        _ => None,
    });
    assert!(matches!(partial, Some(Err(_))), "partial config refused");
    assert!(OidcConfig::from_map(|_| None).is_none());
    let full = OidcConfig::from_map(|k| match k {
        "MOLECULE_OIDC_ISSUER" => Some("http://127.0.0.1:30880/".into()),
        "MOLECULE_OIDC_CLIENT_SECRET" => Some(["x", "y"].join("-")),
        "MOLECULE_OIDC_REDIRECT_URI" =>
            Some("http://127.0.0.1:8642/auth/oidc/callback".into()),
        _ => None,
    }).unwrap().unwrap();
    assert_eq!(full.client_id, "forgesot-populator");
    assert_eq!(full.issuer, "http://127.0.0.1:30880");
    assert!(!format!("{full:?}").contains("x-y"), "secret never in Debug");
}

fn temp_users_file(name: &str, doc: &Value) -> String {
    let path = std::env::temp_dir()
        .join(format!("pop-m6-{name}-{}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_string_pretty(doc).unwrap()).unwrap();
    path.to_string_lossy().into_owned()
}

#[test]
fn load_users_migrates_local_admin_and_persists_preserving_fields() {
    let hash = sha256_hex(b"tok-local-admin");
    let stored_hash = hash.to_uppercase();
    let path = temp_users_file("migrate", &json!({
        "version": 1, "owner_note": "keep top level",
        "users": [
            {"username": "admin", "role": "admin", "token_sha256": stored_hash,
             "display_name": "Local break glass", "limits": {"max": 3},
             "tags": ["ops"]},
            {"username": "view-vic", "role": "viewer",
             "token_sha256": sha256_hex(b"tok-view-vic"), "note": "keep me"},
        ]}));
    let users = load_users(&path).unwrap();
    assert_eq!(users.len(), 2);
    assert_eq!(users[0].username, "breakglass-admin");
    assert_eq!(users[0].role, "admin");
    assert_eq!(users[0].token_sha256, hash, "same token keeps working");
    assert_eq!(users[0].auth_source, "break-glass");
    assert_eq!(users[1].username, "view-vic");
    // Persisted: only the username value changed; hash (exact stored
    // string), role and unknown fields at both levels survive.
    let persisted: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(persisted["version"], 1);
    assert_eq!(persisted["owner_note"], "keep top level");
    assert_eq!(persisted["users"][0]["username"], "breakglass-admin");
    assert_eq!(persisted["users"][0]["role"], "admin");
    assert_eq!(persisted["users"][0]["token_sha256"], stored_hash);
    assert_eq!(persisted["users"][0]["display_name"], "Local break glass");
    assert_eq!(persisted["users"][0]["limits"], json!({"max": 3}));
    assert_eq!(persisted["users"][0]["tags"], json!(["ops"]));
    assert_eq!(persisted["users"][1]["username"], "view-vic");
    assert_eq!(persisted["users"][1]["note"], "keep me");
    // Idempotent: reloading the migrated file changes nothing on disk.
    let after_first = std::fs::read_to_string(&path).unwrap();
    let again = load_users(&path).unwrap();
    assert_eq!(again[0].username, "breakglass-admin");
    assert_eq!(again[0].token_sha256, hash);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), after_first,
        "already migrated file is not rewritten");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn load_users_renames_only_admin_username_with_admin_role() {
    // admin/viewer stays, other-name/admin stays, an existing
    // breakglass-admin on its own is already migrated: no rename, no
    // conflict, file untouched.
    let path = temp_users_file("only", &json!({"users": [
        {"username": "admin", "role": "viewer",
         "token_sha256": sha256_hex(b"tok-admin-viewer")},
        {"username": "lead-priya", "role": "admin",
         "token_sha256": sha256_hex(b"tok-lead-priya")},
        {"username": "breakglass-admin", "role": "admin",
         "token_sha256": sha256_hex(b"tok-local-admin")},
    ]}));
    let before = std::fs::read_to_string(&path).unwrap();
    let users = load_users(&path).unwrap();
    let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
    assert_eq!(names, ["admin", "lead-priya", "breakglass-admin"]);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before,
        "no migration needed = no rewrite");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn load_users_conflict_with_existing_breakglass_admin_fails_loudly() {
    let path = temp_users_file("conflict", &json!({"users": [
        {"username": "admin", "role": "admin",
         "token_sha256": sha256_hex(b"tok-local-admin"), "note": "old local"},
        {"username": "breakglass-admin", "role": "admin",
         "token_sha256": sha256_hex(b"tok-other-account"), "note": "different"},
    ]}));
    let before = std::fs::read_to_string(&path).unwrap();
    let err = load_users(&path).unwrap_err();
    assert!(err.contains("'admin'") && err.contains("breakglass-admin"), "{err}");
    assert!(err.contains("refusing") && err.contains("merge or drop"), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before,
        "conflict leaves both accounts untouched, never merged/dropped");
    let _ = std::fs::remove_file(&path);
    // Two local admin/admin accounts are likewise refused, not merged.
    let path = temp_users_file("conflict2", &json!({"users": [
        {"username": "admin", "role": "admin",
         "token_sha256": sha256_hex(b"tok-local-admin")},
        {"username": "admin", "role": "admin",
         "token_sha256": sha256_hex(b"tok-second-admin")},
    ]}));
    let before = std::fs::read_to_string(&path).unwrap();
    assert!(load_users(&path).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn oidc_admin_and_local_breakglass_admin_are_separate_accounts() {
    let (base, fake) = start_fake();
    let path = temp_users_file("separate", &json!({"users": [
        {"username": "admin", "role": "admin",
         "token_sha256": sha256_hex(b"tok-local-admin")},
        {"username": "view-vic", "role": "viewer",
         "token_sha256": sha256_hex(b"tok-view-vic")},
    ]}));
    let mut c = cfg(Some(&base));
    c.users = load_users(&path).unwrap();
    assert!(c.users.iter().all(|u| u.username != "admin"),
        "no local account keeps the name admin");
    // Local token: same token as before, new name.
    let (status, doc) = me(&c, &bearer("tok-local-admin"));
    assert_eq!(status, 200);
    assert_eq!(doc["username"], "breakglass-admin");
    assert_eq!(doc["role"], "admin");
    assert_eq!(doc["auth_source"], "break-glass");
    // Molecule OIDC admin (preferred_username admin): shadow admin,
    // via login session and via Bearer JWT.
    {
        let mut f = fake.lock().unwrap();
        f.username = "admin".into();
        f.sub = "molecule-admin".into();
        f.roles = vec!["admin".into()];
    }
    let (session, cb) = login(&c, &fake);
    assert_eq!(cb.status, 302, "{}", cb.body);
    let (status, doc) = me(&c, &cookie_h(&session));
    assert_eq!(status, 200);
    assert_eq!(doc["username"], "admin");
    assert_eq!(doc["role"], "admin");
    assert_eq!(doc["auth_source"], "oidc-session");
    let jwt = mint(&claims_as(&base, "admin", "molecule-admin", &["admin"]));
    let (status, doc) = me(&c, &bearer(&jwt));
    assert_eq!(status, 200);
    assert_eq!(doc["username"], "admin");
    assert_eq!(doc["role"], "admin");
    assert_eq!(doc["auth_source"], "oidc-bearer");
    // Shadow login did not touch the local account, and vice versa.
    assert_eq!(me(&c, &bearer("tok-local-admin")).1["username"],
        "breakglass-admin");
    assert_eq!(c.oidc_state.shadow_by_username("admin").unwrap().role, "admin");
    assert!(c.oidc_state.shadow_by_username("breakglass-admin").is_none());
    // Second-person delete: the two admins confirm each other WITH
    // CREDENTIALS (503 = authorized, SoT write not configured in lab),
    // neither confirms itself (403), and a name-only confirmer is
    // rejected (403) — the collision fix + authenticated confirmer.
    for (headers, body, want) in [
        // OIDC admin actor, break-glass confirmer token
        (cookie_h(&session),
         json!({"confirmer": "breakglass-admin",
                "confirmer_token": "tok-local-admin", "reason": "lab check"}), 503),
        // break-glass actor, OIDC JWT confirmer token
        (bearer("tok-local-admin"),
         json!({"confirmer": "admin", "confirmer_token": jwt,
                "reason": "lab check"}), 503),
        // break-glass actor, OIDC session confirmer
        (bearer("tok-local-admin"),
         json!({"confirmer": "admin", "confirmer_session": session,
                "reason": "lab check"}), 503),
        // self-confirm with own credential
        (cookie_h(&session),
         json!({"confirmer": "admin", "confirmer_token": jwt,
                "reason": "lab check"}), 403),
        (bearer("tok-local-admin"),
         json!({"confirmer": "breakglass-admin",
                "confirmer_token": "tok-local-admin", "reason": "lab check"}), 403),
        // name-only confirmer: real Admin username, no credential
        (cookie_h(&session),
         json!({"confirmer": "breakglass-admin", "reason": "lab check"}), 403),
        (bearer("tok-local-admin"),
         json!({"confirmer": "admin", "reason": "lab check"}), 403),
    ] {
        let r = route_req(&c, "POST", "/api/direct-delete", &headers, &body);
        assert_eq!(r.status, want, "body {body}: {}", r.body);
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn gui_and_openapi_show_molecule_login() {
    assert!(GUI_HTML.contains("Login with Molecule"));
    assert!(GUI_HTML.contains("/auth/oidc/login"));
    assert!(GUI_HTML.contains("breakglass-admin"),
        "GUI explains local admin signs in as breakglass-admin");
    let doc = openapi_doc();
    for p in ["/auth/oidc/login", "/auth/oidc/callback", "/auth/logout"] {
        assert!(doc["paths"].as_object().unwrap().contains_key(p), "{p}");
    }
}
