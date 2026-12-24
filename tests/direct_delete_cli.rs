//! CLI direct-delete regression: the confirmer (and requester) must
//! authenticate with tokens from env/stdin against the users file.
//! A name-only confirmer must delete nothing — verified against a fake
//! ForgeSoT that records every request it receives.
use forgesot_populator::m2::Journal;
use forgesot_populator::sha256_hex;
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

fn fake_sot() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { continue };
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = text.lines().next().unwrap_or("").to_string();
            seen2.lock().unwrap().push(first.clone());
            let body = if first.starts_with("DELETE") {
                json!({"deleted": true}).to_string()
            } else {
                json!({"id": "v1", "name": "lab-vlan"}).to_string()
            };
            let _ = sock.write_all(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body).as_bytes());
        }
    });
    (format!("http://{addr}"), seen)
}

struct Fixture { dir: std::path::PathBuf, users: String, journal: String,
                 base: String, seen: Arc<Mutex<Vec<String>>> }
fn fixture() -> Fixture {
    let dir = std::env::temp_dir()
        .join(format!("pop-dd-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mk = |u: &str, r: &str| json!({"username": u, "role": r,
        "token_sha256": sha256_hex(format!("tok-{u}").as_bytes())});
    let users = dir.join("users.json");
    std::fs::write(&users, json!({"users": [
        mk("priya", "l3"), mk("raj", "admin"),
        mk("vic", "viewer"), mk("svc-adaptor", "adaptor")]}).to_string()).unwrap();
    let journal = dir.join("journal.jsonl");
    let _ = std::fs::remove_file(&journal);
    let (base, seen) = fake_sot();
    Fixture { users: users.to_string_lossy().into_owned(),
              journal: journal.to_string_lossy().into_owned(),
              dir, base, seen }
}
impl Fixture {
    fn run(&self, extra: &[&str], envs: &[(&str, &str)], stdin: Option<&str>)
        -> (bool, String, String) {
        self.run_as("raj", extra, envs, stdin)
    }
    fn run_as(&self, confirmer: &str, extra: &[&str],
              envs: &[(&str, &str)], stdin: Option<&str>)
        -> (bool, String, String) {
        let mut args = vec!["direct-delete", "--sot-url", &self.base,
            "--entity", "vlans", "--id", "v1",
            "--requester", "priya", "--confirmer", confirmer,
            "--reason", "cleanup", "--journal", &self.journal];
        args.extend_from_slice(extra);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_forgesot-populator"));
        cmd.args(&args).env_clear()
            .env("POPULATOR_SOT_TOKEN", "fake-sot-token")
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped()).stderr(Stdio::piped());
        for (k, v) in envs { cmd.env(k, v); }
        let mut child = cmd.spawn().unwrap();
        if let Some(text) = stdin {
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        (out.status.success(),
         String::from_utf8_lossy(&out.stdout).into_owned(),
         String::from_utf8_lossy(&out.stderr).into_owned())
    }
    fn deletes(&self) -> usize {
        self.seen.lock().unwrap().iter()
            .filter(|r| r.starts_with("DELETE")).count()
    }
}

#[test]
fn cli_direct_delete_requires_authenticated_distinct_admin_confirmer() {
    let f = fixture();
    let both = [("POPULATOR_REQUESTER_TOKEN", "tok-priya"),
                ("POPULATOR_CONFIRMER_TOKEN", "tok-raj")];

    // name-only: no --users, no tokens -> refused, nothing sent to SoT
    let (ok, _, err) = f.run(&[], &[], None);
    assert!(!ok && err.contains("name-only"), "{err}");
    assert!(f.seen.lock().unwrap().is_empty(), "no SoT call on refusal");

    // users file but confirmer token env missing -> refused
    let (ok, _, err) = f.run(&["--users", &f.users],
        &[("POPULATOR_REQUESTER_TOKEN", "tok-priya")], None);
    assert!(!ok && err.contains("confirmer must authenticate"), "{err}");
    assert_eq!(f.deletes(), 0);

    // confirmer token on argv -> banned even with valid env tokens
    let (ok, _, err) = f.run(&["--users", &f.users, "--confirmer-token", "tok-raj"],
        &both, None);
    assert!(!ok && err.contains("argv is banned"), "{err}");
    assert_eq!(f.deletes(), 0);

    // wrong confirmer token -> refused
    let (ok, _, err) = f.run(&["--users", &f.users],
        &[("POPULATOR_REQUESTER_TOKEN", "tok-priya"),
          ("POPULATOR_CONFIRMER_TOKEN", "tok-wrong")], None);
    assert!(!ok && err.contains("does not authenticate"), "{err}");
    assert_eq!(f.deletes(), 0);

    // same person confirming own delete (own valid token) -> refused
    let (ok, _, err) = f.run_as("priya", &["--users", &f.users],
        &[("POPULATOR_REQUESTER_TOKEN", "tok-priya"),
          ("POPULATOR_CONFIRMER_TOKEN", "tok-priya")], None);
    assert!(!ok && err.contains("cannot confirm own delete"), "{err}");
    assert_eq!(f.deletes(), 0);

    // non-Admin/L3 confirmer with valid credential -> refused
    // (viewer and adaptor: adaptor neither direct write nor delete)
    for (name, tok) in [("vic", "tok-vic"), ("svc-adaptor", "tok-svc-adaptor")] {
        let (ok, _, err) = f.run_as(name, &["--users", &f.users],
            &[("POPULATOR_REQUESTER_TOKEN", "tok-priya"),
              ("POPULATOR_CONFIRMER_TOKEN", tok)], None);
        assert!(!ok && err.contains("Admin/L3 only"), "{name}: {err}");
        assert_eq!(f.deletes(), 0);
    }

    // confirmer token belongs to someone else than claimed -> refused
    let (ok, _, err) = f.run(&["--users", &f.users],
        &[("POPULATOR_REQUESTER_TOKEN", "tok-priya"),
          ("POPULATOR_CONFIRMER_TOKEN", "tok-vic")], None);
    assert!(!ok && err.contains("not the claimed"), "{err}");
    assert_eq!(f.deletes(), 0);

    // valid distinct authenticated Admin confirmer via env -> deletes,
    // journal records BOTH identities with roles + auth source
    let (ok, out, err) = f.run(&["--users", &f.users], &both, None);
    assert!(ok, "stdout={out} stderr={err}");
    assert!(out.contains("deleted"), "{out}");
    assert_eq!(f.deletes(), 1);
    let entries = Journal::entries(&f.journal).unwrap();
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e["kind"], "direct-delete");
    assert_eq!(e["requester"], "priya");
    assert_eq!(e["requester_role"], "l3");
    assert_eq!(e["requester_auth_source"], "break-glass");
    assert_eq!(e["confirmer"], "raj");
    assert_eq!(e["confirmer_role"], "admin");
    assert_eq!(e["confirmer_auth_source"], "break-glass");
    assert_eq!(e["result"], "deleted");
    assert_eq!(Journal::verify(&f.journal).unwrap(), 1);

    // confirmer token via stdin also works
    let (ok, out, err) = f.run(
        &["--users", &f.users, "--confirmer-token-stdin"],
        &[("POPULATOR_REQUESTER_TOKEN", "tok-priya")],
        Some("tok-raj\n"));
    assert!(ok, "stdout={out} stderr={err}");
    assert_eq!(f.deletes(), 2);
    assert_eq!(Journal::verify(&f.journal).unwrap(), 2);
    let _ = std::fs::remove_dir_all(&f.dir);
}
