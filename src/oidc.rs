//! M6: SSO relying party — Molecule is the OIDC provider (ES256), this
//! adaptor is a relying party only. Authorization-code flow with PKCE
//! (S256), state + nonce, id_token verified against the provider JWKS
//! (iss/aud/exp/nbf/iat with 60s skew, nonce on id_token), server-side
//! session cookie, shadow users with role downgrade sync, and API Bearer
//! OIDC tokens verified the same way. Local break-glass token users
//! (M4 users file) work with or without SSO; the one rename is the SSO
//! admin collision migration in `m4::load_users`: a local `admin`
//! account with role `admin` becomes `breakglass-admin` (same token
//! hash/role), so a Molecule OIDC user with preferred_username `admin`
//! is a separate shadow `admin`, never the same account.
//!
//! Contract (env, secret by reference only, never logged):
//!   MOLECULE_OIDC_ISSUER, MOLECULE_OIDC_CLIENT_ID (default
//!   "forgesot-populator"), MOLECULE_OIDC_CLIENT_SECRET,
//!   MOLECULE_OIDC_REDIRECT_URI.
//! Roles claim (`roles` array, or `role` string) maps onto the FINAL M4
//! matrix: admin/l3 direct (delete second-person), l2/l1/operator
//! approval-only, viewer read-only. `adaptor` is never granted via OIDC
//! (service account stays local). No recognized role = no access.
//!
//! Honest gaps: http:// issuer only (no TLS client in this binary yet,
//! same gap as M2/M3 — lab/LAN only until TLS lands); discovery/JWKS/
//! token endpoints are fetched from the issuer document; roles are read
//! from the id_token / access token claims (no userinfo call).

use crate::m2::{now_unix, s};
use crate::{redact, sha256_hex};
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::Duration;

pub const CLOCK_SKEW_SECS: i64 = 60;
pub const PENDING_TTL_SECS: i64 = 600;
pub const SESSION_TTL_SECS: i64 = 8 * 3600;
pub const JWKS_TTL_SECS: i64 = 300;
pub const SESSION_COOKIE: &str = "pop_session";
pub const STATE_COOKIE: &str = "pop_oidc_state";

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
}
impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

impl OidcConfig {
    /// None = SSO not configured (break-glass only). Some(Err) = partial
    /// config: fail closed at startup, never silently disable SSO.
    pub fn from_env() -> Option<Result<Self, String>> {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Self::from_map(|k| get(k))
    }
    pub fn from_map(get: impl Fn(&str) -> Option<String>) -> Option<Result<Self, String>> {
        let issuer = get("MOLECULE_OIDC_ISSUER");
        let secret = get("MOLECULE_OIDC_CLIENT_SECRET");
        let redirect = get("MOLECULE_OIDC_REDIRECT_URI");
        let client_id = get("MOLECULE_OIDC_CLIENT_ID");
        if issuer.is_none() && secret.is_none() && redirect.is_none() && client_id.is_none() {
            return None;
        }
        let mut missing = vec![];
        if issuer.is_none() { missing.push("MOLECULE_OIDC_ISSUER"); }
        if secret.is_none() { missing.push("MOLECULE_OIDC_CLIENT_SECRET"); }
        if redirect.is_none() { missing.push("MOLECULE_OIDC_REDIRECT_URI"); }
        if !missing.is_empty() {
            return Some(Err(format!(
                "partial OIDC config, missing {} (refusing to start; \
                 unset all MOLECULE_OIDC_* for break-glass only)", missing.join(", "))));
        }
        let issuer = issuer.unwrap().trim().trim_end_matches('/').to_string();
        if issuer.starts_with("https://") {
            return Some(Err("MOLECULE_OIDC_ISSUER https:// not supported yet: \
                no TLS client in this binary (lab/LAN http issuer only, TLS is a prod gap)".into()));
        }
        if !issuer.starts_with("http://") {
            return Some(Err("MOLECULE_OIDC_ISSUER must be an http:// URL".into()));
        }
        Some(Ok(Self {
            issuer,
            client_id: client_id.unwrap_or_else(|| "forgesot-populator".into()),
            client_secret: secret.unwrap(),
            redirect_uri: redirect.unwrap().trim().to_string(),
        }))
    }
}

// ---------- encoding helpers (no new deps beyond p256) ----------

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
pub fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.len();
        let mut v = [0u8; 3];
        v[..n].copy_from_slice(chunk);
        let x = ((v[0] as u32) << 16) | ((v[1] as u32) << 8) | v[2] as u32;
        out.push(B64[(x >> 18) as usize & 63] as char);
        out.push(B64[(x >> 12) as usize & 63] as char);
        if n > 1 { out.push(B64[(x >> 6) as usize & 63] as char); }
        if n > 2 { out.push(B64[x as usize & 63] as char); }
    }
    out
}
pub fn b64url_decode(text: &str) -> Result<Vec<u8>, String> {
    let t = text.trim_end_matches('=');
    let mut out = Vec::with_capacity(t.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in t.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err("bad base64url".into()),
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}
pub fn url_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' =>
                out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
pub fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let h = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(h, 16) {
                    Ok(v) => { out.push(v); i += 3; }
                    Err(_) => { out.push(bytes[i]); i += 1; }
                }
            }
            b'+' => { out.push(b' '); i += 1; }
            b => { out.push(b); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}
pub fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&').filter(|p| !p.is_empty()).filter_map(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        Some((url_decode(k), url_decode(v)))
    }).collect()
}
fn random_token() -> String {
    let mut buf = [0u8; 32];
    match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)) {
        Ok(()) => {}
        Err(_) => {
            // Fallback only if urandom is unavailable: hash of time+pid+counter.
            use std::sync::atomic::{AtomicU64, Ordering};
            static CTR: AtomicU64 = AtomicU64::new(0);
            let seed = format!("{}-{}-{}", now_unix(), std::process::id(),
                CTR.fetch_add(1, Ordering::Relaxed));
            buf.copy_from_slice(&Sha256::digest(seed.as_bytes()));
        }
    }
    b64url_encode(&buf)
}
pub fn pkce_challenge(verifier: &str) -> String {
    b64url_encode(&Sha256::digest(verifier.as_bytes()))
}

// ---------- role mapping ----------

/// Highest recognized role wins. Accepts bare roles and
/// "forgesot-populator:<role>" / "populator:<role>". `adaptor` is never
/// granted via OIDC. None = no access (fail closed).
pub fn map_roles(claims: &Value) -> Option<String> {
    let mut names: Vec<String> = vec![];
    if let Some(arr) = claims.get("roles").and_then(|x| x.as_array()) {
        names.extend(arr.iter().filter_map(|x| x.as_str().map(|y| y.to_string())));
    }
    if let Some(r) = claims.get("role").and_then(|x| x.as_str()) {
        names.push(r.to_string());
    }
    if let Some(arr) = claims.get("groups").and_then(|x| x.as_array()) {
        names.extend(arr.iter().filter_map(|x| x.as_str().map(|y| y.to_string())));
    }
    let norm = |n: &str| -> String {
        let n = n.trim().to_ascii_lowercase();
        for prefix in ["forgesot-populator:", "populator:"] {
            if let Some(rest) = n.strip_prefix(prefix) { return rest.to_string(); }
        }
        n
    };
    let have: Vec<String> = names.iter().map(|n| norm(n)).collect();
    for role in ["admin", "l3", "l2", "l1", "operator", "viewer"] {
        if have.iter().any(|h| h == role) { return Some(role.to_string()); }
    }
    None
}

pub fn claim_username(claims: &Value) -> String {
    for k in ["preferred_username", "email", "name", "sub"] {
        let v = s(claims, k);
        if !v.trim().is_empty() { return v.trim().to_string(); }
    }
    String::new()
}

// ---------- provider HTTP (http only, lab/LAN; TLS = prod gap) ----------

fn http_call(url: &str, method: &str, body: Option<&str>,
             content_type: Option<&str>) -> Result<(u16, Value), String> {
    let rest = url.strip_prefix("http://")
        .ok_or_else(|| "OIDC endpoint must be http:// (TLS client is a prod gap)".to_string())?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?),
        None => (hostport.to_string(), 80),
    };
    let mut stream = TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("connect OIDC provider {host}:{port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let payload = body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nhost: {host}:{port}\r\n\
        accept: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
        payload.len());
    if let Some(ct) = content_type { req += &format!("content-type: {ct}\r\n"); }
    req += "\r\n";
    req += payload;
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream.take(262_144).read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, mut body_text) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head.split_whitespace().nth(1)
        .and_then(|x| x.parse().ok()).ok_or("malformed OIDC provider response")?;
    let chunked;
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        chunked = decode_chunked(body_text);
        body_text = &chunked;
    }
    let doc = if body_text.trim().is_empty() { json!({}) }
        else { serde_json::from_str(body_text)
            .unwrap_or_else(|_| json!({"raw": redact(body_text)})) };
    Ok((status, doc))
}
fn decode_chunked(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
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

// ---------- state: pending logins, sessions, shadow users, JWKS cache ----------

struct Pending { nonce: String, verifier: String, expires: i64 }
#[derive(Clone, Debug)]
pub struct ShadowUser {
    pub sub: String, pub username: String, pub role: String, pub updated_unix: i64,
}
struct Session { sub: String, expires: i64 }

#[derive(Default)]
pub struct OidcState {
    pending: Mutex<HashMap<String, Pending>>,
    sessions: Mutex<HashMap<String, Session>>, // key = sha256(session token)
    shadow: Mutex<HashMap<String, ShadowUser>>, // key = sub
    jwks: Mutex<Option<(i64, Value)>>,          // (fetched_unix, document)
    discovery: Mutex<Option<Value>>,
}

impl std::fmt::Debug for OidcState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OidcState(<sessions/shadow/jwks not printed>)")
    }
}
impl OidcState {
    pub fn new() -> Self { Self::default() }

    fn discovery(&self, cfg: &OidcConfig) -> Result<Value, String> {
        if let Some(doc) = self.discovery.lock().unwrap().clone() { return Ok(doc); }
        let url = format!("{}/.well-known/openid-configuration", cfg.issuer);
        let (status, doc) = http_call(&url, "GET", None, None)?;
        if status != 200 {
            return Err(format!("OIDC discovery HTTP {status} from issuer"));
        }
        let doc_issuer = s(&doc, "issuer").trim_end_matches('/').to_string();
        if doc_issuer != cfg.issuer {
            return Err("OIDC discovery issuer mismatch (fail closed)".into());
        }
        for k in ["authorization_endpoint", "token_endpoint", "jwks_uri"] {
            if s(&doc, k).is_empty() {
                return Err(format!("OIDC discovery missing {k}"));
            }
        }
        *self.discovery.lock().unwrap() = Some(doc.clone());
        Ok(doc)
    }

    fn jwks(&self, cfg: &OidcConfig, force: bool) -> Result<Value, String> {
        let now = now_unix();
        if !force {
            if let Some((fetched, doc)) = self.jwks.lock().unwrap().clone() {
                if now - fetched < JWKS_TTL_SECS { return Ok(doc); }
            }
        }
        let disco = self.discovery(cfg)?;
        let (status, doc) = http_call(&s(&disco, "jwks_uri"), "GET", None, None)?;
        if status != 200 { return Err(format!("OIDC JWKS HTTP {status}")); }
        *self.jwks.lock().unwrap() = Some((now, doc.clone()));
        Ok(doc)
    }

    /// Upsert shadow user from verified claims. Downgrade sync: the shadow
    /// role is authoritative for existing sessions, so a later login/Bearer
    /// with a lower (or no) role immediately lowers live sessions.
    pub fn sync_shadow(&self, claims: &Value) -> Option<ShadowUser> {
        let sub = s(claims, "sub");
        if sub.is_empty() { return None; }
        let role = map_roles(claims).unwrap_or_else(|| "revoked".to_string());
        let user = ShadowUser { sub: sub.clone(), username: claim_username(claims),
            role, updated_unix: now_unix() };
        self.shadow.lock().unwrap().insert(sub, user.clone());
        if user.role == "revoked" { None } else { Some(user) }
    }
    pub fn shadow_user(&self, sub: &str) -> Option<ShadowUser> {
        self.shadow.lock().unwrap().get(sub).cloned()
    }
    pub fn shadow_by_username(&self, username: &str) -> Option<ShadowUser> {
        self.shadow.lock().unwrap().values()
            .find(|u| u.username == username && u.role != "revoked").cloned()
    }

    fn create_session(&self, sub: &str) -> String {
        let token = random_token();
        let mut sessions = self.sessions.lock().unwrap();
        let now = now_unix();
        sessions.retain(|_, v| v.expires > now);
        sessions.insert(sha256_hex(token.as_bytes()),
            Session { sub: sub.to_string(), expires: now + SESSION_TTL_SECS });
        token
    }
    /// Session cookie -> shadow user (current role, downgrade-synced).
    pub fn session_user(&self, token: &str) -> Option<ShadowUser> {
        if token.is_empty() { return None; }
        let key = sha256_hex(token.as_bytes());
        let sub = {
            let mut sessions = self.sessions.lock().unwrap();
            match sessions.get(&key) {
                Some(sess) if sess.expires > now_unix() => sess.sub.clone(),
                Some(_) => { sessions.remove(&key); return None; }
                None => return None,
            }
        };
        self.shadow_user(&sub).filter(|u| u.role != "revoked")
    }
    pub fn end_session(&self, token: &str) {
        if !token.is_empty() {
            self.sessions.lock().unwrap().remove(&sha256_hex(token.as_bytes()));
        }
    }
}

// ---------- JWT verification (ES256 only) ----------

fn verifying_key(jwks: &Value, kid: &str) -> Option<VerifyingKey> {
    let keys = jwks.get("keys").and_then(|x| x.as_array())?;
    for k in keys {
        if s(k, "kid") != kid { continue; }
        if s(k, "kty") != "EC" || s(k, "crv") != "P-256" { return None; }
        let x = b64url_decode(&s(k, "x")).ok()?;
        let y = b64url_decode(&s(k, "y")).ok()?;
        if x.len() != 32 || y.len() != 32 { return None; }
        let point = p256::EncodedPoint::from_affine_coordinates(
            x.as_slice().into(), y.as_slice().into(), false);
        return VerifyingKey::from_encoded_point(&point).ok();
    }
    None
}

/// Verify signature + standard claims. `expected_nonce`: Some for id_token
/// (callback), None for API Bearer access tokens. Returns claims.
pub fn verify_jwt(state: &OidcState, cfg: &OidcConfig, token: &str,
                  expected_nonce: Option<&str>) -> Result<Value, String> {
    verify_jwt_at(state, cfg, token, expected_nonce, now_unix())
}
pub fn verify_jwt_at(state: &OidcState, cfg: &OidcConfig, token: &str,
                     expected_nonce: Option<&str>, now: i64) -> Result<Value, String> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 { return Err("not a JWT".into()); }
    let header: Value = serde_json::from_slice(&b64url_decode(parts[0])?)
        .map_err(|_| "bad JWT header")?;
    if s(&header, "alg") != "ES256" {
        return Err(format!("JWT alg {} refused (ES256 only)", s(&header, "alg")));
    }
    let kid = s(&header, "kid");
    if kid.is_empty() { return Err("JWT kid required".into()); }
    let sig_bytes = b64url_decode(parts[2])?;
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|_| "bad ES256 signature encoding")?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let mut jwks = state.jwks(cfg, false)?;
    let mut key = verifying_key(&jwks, &kid);
    if key.is_none() {
        // Unknown kid: one forced JWKS refresh (key rotation), then fail.
        jwks = state.jwks(cfg, true)?;
        key = verifying_key(&jwks, &kid);
    }
    let key = key.ok_or("JWT kid not in provider JWKS")?;
    use p256::ecdsa::signature::Verifier;
    key.verify(signing_input.as_bytes(), &signature)
        .map_err(|_| "JWT signature verification failed")?;
    let claims: Value = serde_json::from_slice(&b64url_decode(parts[1])?)
        .map_err(|_| "bad JWT claims")?;
    let iss = s(&claims, "iss").trim_end_matches('/').to_string();
    if iss != cfg.issuer { return Err("JWT iss mismatch".into()); }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == &cfg.client_id,
        Some(Value::Array(arr)) => arr.iter().any(|a| a.as_str() == Some(&cfg.client_id)),
        _ => false,
    };
    if !aud_ok { return Err("JWT aud mismatch".into()); }
    if let Some(azp) = claims.get("azp").and_then(|x| x.as_str()) {
        if azp != cfg.client_id { return Err("JWT azp mismatch".into()); }
    }
    let exp = claims.get("exp").and_then(|x| x.as_i64())
        .ok_or("JWT exp required")?;
    if now > exp + CLOCK_SKEW_SECS { return Err("JWT expired".into()); }
    if let Some(nbf) = claims.get("nbf").and_then(|x| x.as_i64()) {
        if now + CLOCK_SKEW_SECS < nbf { return Err("JWT not yet valid (nbf)".into()); }
    }
    if let Some(iat) = claims.get("iat").and_then(|x| x.as_i64()) {
        if iat > now + CLOCK_SKEW_SECS { return Err("JWT iat in future".into()); }
    }
    if s(&claims, "sub").is_empty() { return Err("JWT sub required".into()); }
    if let Some(nonce) = expected_nonce {
        if s(&claims, "nonce") != nonce { return Err("id_token nonce mismatch".into()); }
    }
    Ok(claims)
}

// ---------- login / callback / logout ----------

pub struct LoginRedirect { pub location: String, pub state: String }
pub fn begin_login(state: &OidcState, cfg: &OidcConfig) -> Result<LoginRedirect, String> {
    let disco = state.discovery(cfg)?;
    let (st, nonce, verifier) = (random_token(), random_token(), random_token());
    {
        let mut pending = state.pending.lock().unwrap();
        let now = now_unix();
        pending.retain(|_, p| p.expires > now);
        if pending.len() > 1000 { return Err("too many pending OIDC logins".into()); }
        pending.insert(st.clone(), Pending { nonce: nonce.clone(),
            verifier: verifier.clone(), expires: now + PENDING_TTL_SECS });
    }
    let location = format!("{}?response_type=code&client_id={}&redirect_uri={}\
        &scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        s(&disco, "authorization_endpoint"), url_encode(&cfg.client_id),
        url_encode(&cfg.redirect_uri), url_encode("openid profile"),
        url_encode(&st), url_encode(&nonce), pkce_challenge(&verifier));
    Ok(LoginRedirect { location, state: st })
}

pub struct CallbackOk { pub session_token: String, pub user: ShadowUser }
/// state is single-use and must match the state cookie set at login.
pub fn handle_callback(state: &OidcState, cfg: &OidcConfig, query: &str,
                       state_cookie: &str) -> Result<CallbackOk, String> {
    let params = parse_query(query);
    if let Some(e) = params.get("error") {
        return Err(format!("OIDC provider returned error: {}", redact(e)));
    }
    let code = params.get("code").cloned().unwrap_or_default();
    let st = params.get("state").cloned().unwrap_or_default();
    if code.is_empty() || st.is_empty() { return Err("callback needs code + state".into()); }
    if state_cookie.is_empty() || state_cookie != st {
        return Err("OIDC state cookie mismatch (possible CSRF; login refused)".into());
    }
    let pending = state.pending.lock().unwrap().remove(&st)
        .ok_or("OIDC state unknown or already used (login refused)")?;
    if pending.expires <= now_unix() { return Err("OIDC login state expired".into()); }
    let disco = state.discovery(cfg)?;
    let form = format!("grant_type=authorization_code&code={}&redirect_uri={}\
        &client_id={}&client_secret={}&code_verifier={}",
        url_encode(&code), url_encode(&cfg.redirect_uri), url_encode(&cfg.client_id),
        url_encode(&cfg.client_secret), url_encode(&pending.verifier));
    let (status, doc) = http_call(&s(&disco, "token_endpoint"), "POST",
        Some(&form), Some("application/x-www-form-urlencoded"))?;
    if status != 200 {
        return Err(format!("OIDC token exchange HTTP {status}: {}",
            redact(&s(&doc, "error"))));
    }
    let id_token = s(&doc, "id_token");
    if id_token.is_empty() { return Err("OIDC token response missing id_token".into()); }
    let claims = verify_jwt(state, cfg, &id_token, Some(&pending.nonce))?;
    let user = state.sync_shadow(&claims)
        .ok_or("OIDC user has no recognized populator role (admin/l3/l2/l1/operator/viewer); access refused")?;
    let session_token = state.create_session(&user.sub);
    Ok(CallbackOk { session_token, user })
}

pub fn end_session_url(state: &OidcState, cfg: &OidcConfig) -> Option<String> {
    let disco = state.discovery(cfg).ok()?;
    let ep = s(&disco, "end_session_endpoint");
    if ep.is_empty() { None } else { Some(ep) }
}

pub fn cookie_value(headers: &[(String, String)], name: &str) -> String {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            for pair in v.split(';') {
                if let Some((n, val)) = pair.trim().split_once('=') {
                    if n.trim() == name { return val.trim().to_string(); }
                }
            }
        }
    }
    String::new()
}
pub fn session_cookie_header(token: &str) -> String {
    format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SECS}")
}
pub fn state_cookie_header(state: &str) -> String {
    format!("{STATE_COOKIE}={state}; HttpOnly; SameSite=Lax; Path=/auth; Max-Age={PENDING_TTL_SECS}")
}
pub fn clear_cookie_header(name: &str, path: &str) -> String {
    format!("{name}=; HttpOnly; SameSite=Lax; Path={path}; Max-Age=0")
}
