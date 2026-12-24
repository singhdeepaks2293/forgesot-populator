use forgesot_populator::m2::*;
use forgesot_populator::m3::*;
use forgesot_populator::m4::{load_users, serve, user_for_token, ServeConfig};
use forgesot_populator::oidc::{OidcConfig, OidcState};
use forgesot_populator::{build_plan, human_report, semantics_matrix};
use serde_json::json;
use std::process::ExitCode;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
fn req(args: &[String], name: &str) -> Result<String, String> {
    arg(args, name).ok_or_else(|| format!("{name} required"))
}
fn read_json(path: &str) -> Result<serde_json::Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{path}: malformed JSON: {e}"))
}
fn serials(args: &[String]) -> Option<Vec<String>> {
    arg(args, "--serials").map(|x| x.split(',').map(|s| s.trim().to_string()).collect())
}
/// Direct-delete party token: env or stdin ONLY, never argv (argv is
/// world-readable via ps / shell history). `--<who>-token-env NAME`
/// names the env var (default POPULATOR_<WHO>_TOKEN);
/// `--<who>-token-stdin` reads one line from stdin (requester line
/// first when both parties use stdin).
fn party_token(args: &[String], who: &str,
               stdin_lines: &mut Option<std::vec::IntoIter<String>>)
    -> Result<String, String> {
    if arg(args, &format!("--{who}-token")).is_some() {
        return Err(format!(
            "direct delete refused: --{who}-token on argv is banned; pass the \
             {who} token via env (POPULATOR_{}_TOKEN / --{who}-token-env NAME) \
             or --{who}-token-stdin", who.to_uppercase()));
    }
    if args.iter().any(|a| a == &format!("--{who}-token-stdin")) {
        if stdin_lines.is_none() {
            use std::io::Read;
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text)
                .map_err(|e| format!("read {who} token from stdin: {e}"))?;
            *stdin_lines = Some(text.lines().map(|l| l.trim().to_string())
                .collect::<Vec<_>>().into_iter());
        }
        return stdin_lines.as_mut().unwrap().next()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| format!(
                "direct delete refused: no {who} token line on stdin"));
    }
    let env_name = arg(args, &format!("--{who}-token-env"))
        .unwrap_or_else(|| format!("POPULATOR_{}_TOKEN", who.to_uppercase()));
    std::env::var(&env_name).ok().filter(|t| !t.trim().is_empty())
        .ok_or_else(|| format!(
            "direct delete refused: {who} must authenticate — token env \
             {env_name} not set (or use --{who}-token-stdin); a name-only \
             {who} is rejected"))
}

/// Authenticate one direct-delete party against the break-glass users
/// file: the token must hash-match a user AND that user must be the
/// claimed name. Role/distinctness are enforced by verify_direct_delete.
fn direct_delete_party(args: &[String], users: &[forgesot_populator::m4::User],
                       who: &str,
                       stdin_lines: &mut Option<std::vec::IntoIter<String>>)
    -> Result<DirectDeleteParty, String> {
    let claimed = req(args, &format!("--{who}"))?;
    let token = party_token(args, who, stdin_lines)?;
    let user = user_for_token(users, &token).ok_or_else(|| format!(
        "direct delete refused: {who} token does not authenticate any user \
         in the --users file"))?;
    if user.username != claimed {
        return Err(format!(
            "direct delete refused: {who} token belongs to '{}', not the \
             claimed --{who} '{claimed}'", user.username));
    }
    Ok(DirectDeleteParty::authenticated(&user.username, &user.role,
                                        &user.auth_source))
}
fn client(args: &[String]) -> Result<SotClient, String> {
    let env_name = arg(args, "--token-env").unwrap_or_else(|| "POPULATOR_SOT_TOKEN".into());
    let token = std::env::var(&env_name)
        .map_err(|_| format!("token env {env_name} not set (secret by reference only)"))?;
    Ok(SotClient { base: req(args, "--sot-url")?, token })
}
fn provider(args: &[String]) -> Result<Box<dyn TicketProvider>, String> {
    match arg(args, "--ticket-provider").as_deref() {
        Some("itsm-bridge") => {
            let key_env = arg(args, "--itsm-key-env").unwrap_or_else(|| "ITSM_BRIDGE_API_KEY".into());
            Ok(Box::new(ItsmBridgeTickets {
                base: req(args, "--itsm-url")?, instance: req(args, "--itsm-instance")?,
                api_key: std::env::var(&key_env)
                    .map_err(|_| format!("itsm key env {key_env} not set"))? }))
        }
        _ => Ok(Box::new(FixtureTickets { path: req(args, "--ticket-file")? })),
    }
}

fn run(args: &[String]) -> Result<String, String> {
    match args.get(1).map(|s| s.as_str()) {
        Some("semantics") => Ok(serde_json::to_string_pretty(&semantics_matrix()).unwrap()),
        Some("plan") => {
            let observed = read_json(&req(args, "--observed")?)?;
            let intended = read_json(&req(args, "--intended")?)?;
            let mapping = read_json(&req(args, "--mapping")?)?;
            let plan = build_plan(&observed, &intended, &mapping)?;
            if let Some(out) = arg(args, "--out") {
                std::fs::write(&out, serde_json::to_string_pretty(&plan).unwrap())
                    .map_err(|e| format!("{out}: {e}"))?;
            }
            if let Some(rep) = arg(args, "--report") {
                std::fs::write(&rep, human_report(&plan))
                    .map_err(|e| format!("{rep}: {e}"))?;
            }
            Ok(human_report(&plan))
        }
        // Explicit user action only — tickets are NEVER auto-raised.
        Some("raise-ticket") => {
            let observed = read_json(&req(args, "--observed")?)?;
            let mapping = read_json(&req(args, "--mapping")?)?;
            let c = client(args)?;
            let only = serials(args);
            let desired = compute_desired(&c, &observed, &mapping, only.as_deref())?;
            let (sot_now, _) = c.sot_now_unix();
            let ttl: i64 = arg(args, "--ttl-secs").and_then(|x| x.parse().ok()).unwrap_or(86400);
            let ticket = Ticket {
                ticket_id: req(args, "--ticket-id")?,
                sys_id: String::new(), instance: "lab-fixture".into(),
                state: TicketState::Pending, raiser: req(args, "--raiser")?,
                approver: String::new(), direction: "sync-to-sot".into(),
                batch_hash: desired.batch_hash.clone(),
                line_hashes: desired.line_hashes.clone(),
                expires_at_unix: sot_now + ttl, content_version: "1".into(),
            };
            let p = provider(args)?;
            let raised = p.raise(&ticket, &format!(
                "baseline sync devices {:?}", desired.serials))?;
            if let Some(j) = arg(args, "--journal") {
                Journal::open(&j)?.append("ticket-raised", json!({
                    "ticket_id": raised.ticket_id, "raiser": raised.raiser,
                    "batch_hash": raised.batch_hash, "serials": desired.serials,
                    "provider": p.label()}))?;
            }
            Ok(format!("ticket {} raised via {} (pending approval; sync locked)\n\
                batch_hash {}\nserials {:?}\n",
                raised.ticket_id, p.label(), raised.batch_hash, desired.serials))
        }
        // Fixture provider only: simulates ITSM approver decision (lab).
        Some("ticket-decide") => {
            let p = FixtureTickets { path: req(args, "--ticket-file")? };
            let t = p.decide(&req(args, "--ticket-id")?, &req(args, "--approver")?,
                             &req(args, "--state")?)?;
            if let Some(j) = arg(args, "--journal") {
                Journal::open(&j)?.append("ticket-decided-fixture", json!({
                    "ticket_id": t.ticket_id, "approver": t.approver,
                    "state": t.state.name()}))?;
            }
            Ok(format!("ticket {} state {} approver {} (fixture decision, not live ITSM)\n",
                t.ticket_id, t.state.name(), t.approver))
        }
        Some("sync") => {
            let observed = read_json(&req(args, "--observed")?)?;
            let mapping = read_json(&req(args, "--mapping")?)?;
            let c = client(args)?;
            let p = provider(args)?;
            let only = serials(args);
            let report = run_sync(&c, p.as_ref(), &req(args, "--ticket-id")?,
                &observed, &mapping, only.as_deref(), &req(args, "--raiser")?,
                &req(args, "--apply-user")?, &req(args, "--journal")?,
                arg(args, "--now-unix").and_then(|x| x.parse().ok()))?;
            Ok(format!("sync complete (create-only, lab)\ncreated: {:?}\nnoop: {}\n\
                conflicts: {:?}\nper_device: {:?}\n",
                report.created, report.noop, report.conflicts, report.per_device))
        }
        Some("direct-delete") => {
            // Both parties authenticate against the break-glass users
            // file with tokens from env/stdin (never argv) BEFORE any
            // SoT call: a name-only requester/confirmer deletes nothing.
            let users = load_users(&req(args, "--users").map_err(|_| {
                "direct delete refused: --users users.json required so the \
                 requester and confirmer can authenticate (name-only \
                 identities are rejected)".to_string()
            })?)?;
            let mut stdin_lines = None;
            let requester = direct_delete_party(args, &users, "requester",
                                                &mut stdin_lines)?;
            let confirmer = direct_delete_party(args, &users, "confirmer",
                                                &mut stdin_lines)?;
            let c = client(args)?;
            let out = direct_delete(&c, &req(args, "--entity")?, &req(args, "--id")?,
                &requester, &confirmer,
                &req(args, "--reason")?, &req(args, "--journal")?)?;
            Ok(format!("deleted: {} (requester {} [{}], confirmer {} [{}], journalled)\n",
                out, requester.username, requester.role,
                confirmer.username, confirmer.role))
        }
        Some("restore") => {
            let c = client(args)?;
            let seq: u64 = req(args, "--seq")?.parse().map_err(|_| "bad --seq")?;
            let out = restore_deleted(&c, &req(args, "--journal")?, seq)?;
            Ok(format!("restored as new object: {}\n", out["id"]))
        }
        Some("journal-verify") => {
            let n = Journal::verify(&req(args, "--journal")?)?;
            Ok(format!("journal ok: {n} entries, hash chain intact\n"))
        }
        // M3 scheduled cycle: read/plan only, never apply/baseline/ticket.
        Some("cycle") => {
            let observed = read_json(&req(args, "--observed")?)?;
            let intended = if let Some(url) = arg(args, "--sot-url") {
                let env_name = arg(args, "--token-env")
                    .unwrap_or_else(|| "POPULATOR_SOT_TOKEN".into());
                let token = std::env::var(&env_name)
                    .map_err(|_| format!("token env {env_name} not set"))?;
                fetch_intended(&SotClient { base: url, token })?
            } else { read_json(&req(args, "--intended")?)? };
            let mapping = read_json(&req(args, "--mapping")?)?;
            let r = run_cycle(&req(args, "--state")?,
                &arg(args, "--snapshot-dir").unwrap_or_else(|| "snapshots".into()),
                &observed, &intended, &mapping)?;
            Ok(cycle_report(&r))
        }
        Some("schedule") => {
            let interval: u64 = arg(args, "--interval-secs")
                .and_then(|x| x.parse().ok()).unwrap_or(3600);
            let cycles: u64 = arg(args, "--cycles")
                .and_then(|x| x.parse().ok()).unwrap_or(1);
            let mut out = String::new();
            for i in 0..cycles {
                if i > 0 { std::thread::sleep(std::time::Duration::from_secs(interval)); }
                let observed = read_json(&req(args, "--observed")?)?;
                let intended = read_json(&req(args, "--intended")?)?;
                let mapping = read_json(&req(args, "--mapping")?)?;
                let r = run_cycle(&req(args, "--state")?,
                    &arg(args, "--snapshot-dir").unwrap_or_else(|| "snapshots".into()),
                    &observed, &intended, &mapping)?;
                out += &cycle_report(&r);
            }
            Ok(out)
        }
        Some("snooze") => {
            let item = snooze(&req(args, "--state")?, &req(args, "--key")?,
                &req(args, "--by")?, &req(args, "--reason")?,
                arg(args, "--cycles").and_then(|x| x.parse().ok()).unwrap_or(3))?;
            Ok(format!("snoozed until cycle {}\n", item["snooze_until_cycle"]))
        }
        Some("mark-rejected") => {
            mark_rejected(&req(args, "--state")?, &req(args, "--key")?,
                &req(args, "--by")?,
                arg(args, "--cooldown-cycles").and_then(|x| x.parse().ok()).unwrap_or(3))?;
            Ok("rejected-locked; sync stays locked, re-raise needs cooldown + justification\n".into())
        }
        Some("item-raise-ticket") => {
            let t = item_raise_ticket(&req(args, "--state")?, &req(args, "--ticket-file")?,
                &req(args, "--key")?, &req(args, "--ticket-id")?, &req(args, "--raiser")?,
                &arg(args, "--justification").unwrap_or_default(),
                arg(args, "--journal").as_deref())?;
            Ok(format!("ticket {} raised explicitly (pending; sync locked)\n", t.ticket_id))
        }
        Some("item-sync-check") => {
            let msg = item_sync_check(&req(args, "--state")?, &req(args, "--ticket-file")?,
                &req(args, "--key")?, &req(args, "--raiser")?, &req(args, "--apply-user")?)?;
            Ok(format!("{msg}\n"))
        }
        Some("ctm-handoff") => {
            let keys: Vec<String> = req(args, "--keys")?
                .split(';').map(|x| x.trim().to_string()).collect();
            let provenance = match arg(args, "--provenance") {
                Some(p) => read_json(&p)?, None => json!({}),
            };
            let payload = build_handoff(&req(args, "--state")?, &keys,
                &req(args, "--confirmer")?, &provenance)?;
            if let Some(out) = arg(args, "--out") {
                std::fs::write(&out, serde_json::to_string_pretty(&payload).unwrap())
                    .map_err(|e| format!("{out}: {e}"))?;
            }
            if let Some(url) = arg(args, "--ctm-url") {
                let env_name = arg(args, "--ctm-token-env")
                    .unwrap_or_else(|| "FORGECTM_TOKEN".into());
                let token = std::env::var(&env_name)
                    .map_err(|_| format!("ctm token env {env_name} not set"))?;
                let device_id: i64 = req(args, "--ctm-device-id")?
                    .parse().map_err(|_| "bad --ctm-device-id")?;
                let delivered = deliver_handoff(&url, &token, &payload, device_id)?;
                return Ok(format!("handoff delivered (advisory only, no push/approval bypass)\n{}\n",
                    serde_json::to_string_pretty(&delivered).unwrap()));
            }
            Ok(format!("handoff payload built (not delivered, never auto-queued)\n{}\n",
                serde_json::to_string_pretty(&payload).unwrap()))
        }
        Some("cables") => {
            let observed = read_json(&req(args, "--observed")?)?;
            let intended = read_json(&req(args, "--intended")?)?;
            let proposals = cable_proposals(&observed, &intended, 0, 10, 3600);
            Ok(format!("{}\n", serde_json::to_string_pretty(&proposals).unwrap()))
        }
        Some("serve") => {
            let cfg = ServeConfig {
                bind: arg(args, "--bind").unwrap_or_else(|| "127.0.0.1:8642".into()),
                ui: !args.iter().any(|a| a == "--no-ui"),
                state_path: arg(args, "--state").unwrap_or_else(|| "evidence/m3-state.json".into()),
                snapshot_dir: arg(args, "--snapshot-dir").unwrap_or_else(|| "evidence/m3-snapshots".into()),
                ticket_file: arg(args, "--ticket-file").unwrap_or_else(|| "evidence/m3-tickets.json".into()),
                journal_path: arg(args, "--journal").unwrap_or_else(|| "evidence/journal.jsonl".into()),
                observed_path: arg(args, "--observed").unwrap_or_else(|| "fixtures/m3-observed.json".into()),
                intended_path: arg(args, "--intended").unwrap_or_else(|| "fixtures/m3-intended.json".into()),
                mapping_path: arg(args, "--mapping").unwrap_or_else(|| "fixtures/mapping.json".into()),
                schedule_path: arg(args, "--schedule-file").unwrap_or_else(|| "evidence/m4-schedule.json".into()),
                users: load_users(&req(args, "--users")?)?,
                // M6 SSO: MOLECULE_OIDC_* env; partial config fails closed.
                oidc: match OidcConfig::from_env() {
                    Some(Ok(c)) => Some(c),
                    Some(Err(e)) => return Err(e),
                    None => None,
                },
                oidc_state: std::sync::Arc::new(OidcState::new()),
            };
            serve(cfg)?;
            Ok(String::new())
        }
        _ => Err("forgesot-populator (M1 plan + M2 lab sync + M3 schedule/handoff + M4 GUI/ops + M6 OIDC SSO)\nusage:\n  \
            plan --observed F --intended F --mapping F [--out F] [--report F]\n  \
            semantics\n  \
            raise-ticket --observed F --mapping F --sot-url URL [--token-env E] \
            --ticket-file F --ticket-id ID --raiser USER [--serials a,b] [--journal F]\n  \
            ticket-decide --ticket-file F --ticket-id ID --approver USER --state approved [--journal F]\n  \
            sync --observed F --mapping F --sot-url URL [--token-env E] \
            --ticket-file F --ticket-id ID --raiser USER --apply-user USER --journal F [--serials a,b]\n  \
            direct-delete --sot-url URL --entity devices --id ID --users users.json --requester U --confirmer U --reason R --journal F (requester+confirmer tokens via POPULATOR_REQUESTER_TOKEN/POPULATOR_CONFIRMER_TOKEN env or --requester-token-stdin/--confirmer-token-stdin, never argv; both authenticated distinct Admin/L3)\n  \
            restore --sot-url URL --journal F --seq N\n  \
            journal-verify --journal F\n  serve [--no-ui] [--bind 127.0.0.1:8642] --users users.json [--state F] [--ticket-file F] [--journal F]".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match run(&args) {
        Ok(out) => { print!("{out}"); ExitCode::SUCCESS }
        Err(e) => { eprintln!("error: {e}"); ExitCode::FAILURE }
    }
}
