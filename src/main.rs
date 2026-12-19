use forgesot_populator::{build_plan, human_report, semantics_matrix};
use std::process::ExitCode;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
fn read_json(path: &str) -> Result<serde_json::Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{path}: malformed JSON: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("semantics") => {
            println!("{}", serde_json::to_string_pretty(&semantics_matrix()).unwrap());
            ExitCode::SUCCESS
        }
        Some("plan") => {
            // Parse everything BEFORE opening any output: malformed input writes nothing.
            let run = (|| -> Result<String, String> {
                let observed = read_json(&arg(&args, "--observed").ok_or("--observed required")?)?;
                let intended = read_json(&arg(&args, "--intended").ok_or("--intended required")?)?;
                let mapping = read_json(&arg(&args, "--mapping").ok_or("--mapping required")?)?;
                let plan = build_plan(&observed, &intended, &mapping)?;
                if let Some(out) = arg(&args, "--out") {
                    std::fs::write(&out, serde_json::to_string_pretty(&plan).unwrap())
                        .map_err(|e| format!("{out}: {e}"))?;
                }
                if let Some(rep) = arg(&args, "--report") {
                    std::fs::write(&rep, human_report(&plan))
                        .map_err(|e| format!("{rep}: {e}"))?;
                }
                Ok(human_report(&plan))
            })();
            match run {
                Ok(report) => { print!("{report}"); ExitCode::SUCCESS }
                Err(e) => { eprintln!("error: {e}"); ExitCode::FAILURE }
            }
        }
        _ => {
            eprintln!("forgesot-populator M1 (plan-only fixture, zero writes)\n\
                usage:\n  forgesot-populator plan --observed F --intended F --mapping F [--out plan.json] [--report report.txt]\n\
                \x20 forgesot-populator semantics");
            ExitCode::FAILURE
        }
    }
}
