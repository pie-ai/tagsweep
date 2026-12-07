//! CLI entry point: parse, read each repository, decide, print, delete.

mod cli;

use std::io::{self, BufRead};
use std::process::ExitCode;

use clap::Parser;
use regex::Regex;
use time::OffsetDateTime;

use cli::Cli;
use tagsweep::policy::{self, Reason, Rules};
use tagsweep::registry::{Client, Repository, TlsOptions};
use tagsweep::report::{self, Outcome};
use tagsweep::sweep;

fn main() -> ExitCode {
    let args = Cli::parse();
    match run(args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("tagsweep: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Returns whether everything succeeded.
fn run(args: Cli) -> Result<bool, String> {
    let repos = args
        .repositories
        .iter()
        .map(|r| Repository::parse(r).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let host = &repos[0].host;
    if let Some(other) = repos.iter().find(|r| &r.host != host) {
        return Err(format!(
            "all repositories must be on one registry ({host} vs {})",
            other.host
        ));
    }

    let protect = args
        .protect
        .iter()
        .map(|p| Regex::new(p).map_err(|e| format!("--protect {p}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let rules = Rules {
        keep_last: args.keep_last,
        older_than: args.older_than,
        min_keep: args.min_keep,
        protect,
    };

    let client = Client::new(host, &tls(&args)?, auth(&args)?).map_err(|e| e.to_string())?;
    let now = OffsetDateTime::now_utc();

    let mut plans = Vec::new();
    let mut ok = true;
    for repo in &repos {
        let name = format!("{}/{}", repo.host, repo.path);
        let tags = match sweep::collect(&client, &repo.path, args.jobs) {
            Ok(tags) => tags,
            Err(err) => {
                eprintln!("tagsweep: {name}: {err}");
                ok = false;
                continue;
            }
        };
        let plan = policy::decide(tags, &rules, now);
        for d in plan.iter().filter(|d| d.reason == Reason::UnknownAge) {
            eprintln!(
                "tagsweep: warning: {name}:{} has no usable creation date and is kept",
                d.tag
            );
        }
        let failures = if args.delete {
            sweep::execute(&client, &repo.path, &plan)
        } else {
            Vec::new()
        };
        for (digest, err) in &failures {
            eprintln!("tagsweep: {name}: deleting {digest}: {err}");
        }
        ok &= failures.is_empty();
        plans.push((name, plan, failures));
    }

    let outcomes: Vec<Outcome> = plans
        .iter()
        .map(|(name, plan, failures)| Outcome {
            repository: name,
            dry_run: !args.delete,
            plan,
            failures,
        })
        .collect();
    if args.json {
        println!("{}", report::json(&outcomes));
    } else {
        for (i, o) in outcomes.iter().enumerate() {
            if i > 0 {
                println!();
            }
            print!("{}", report::table(o));
        }
    }
    Ok(ok)
}

fn tls(args: &Cli) -> Result<TlsOptions, String> {
    let ca_cert_pem = match &args.ca_cert {
        Some(path) => Some(std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?),
        None => None,
    };
    Ok(TlsOptions {
        plain_http: args.plain_http,
        insecure: args.insecure,
        ca_cert_pem,
    })
}

fn auth(args: &Cli) -> Result<Option<(String, String)>, String> {
    let Some(user) = &args.username else {
        if args.password_stdin {
            return Err("--password-stdin needs --username".into());
        }
        return Ok(None);
    };
    let password = if args.password_stdin {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("reading password from stdin: {e}"))?;
        line.trim_end_matches(['\r', '\n']).to_string()
    } else {
        std::env::var("TAGSWEEP_PASSWORD")
            .map_err(|_| "--username needs --password-stdin or TAGSWEEP_PASSWORD".to_string())?
    };
    Ok(Some((user.clone(), password)))
}
