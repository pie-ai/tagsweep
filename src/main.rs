//! CLI entry point: parse, read each repository, decide, print, delete.

mod cli;

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead};
use std::process::ExitCode;

use clap::Parser;
use regex::Regex;
use time::OffsetDateTime;

use cli::Cli;
use tagsweep::nexus;
use tagsweep::policy::{self, Reason, Rules, Untagged, UntaggedRules};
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

    let untagged_rules = UntaggedRules {
        enabled: args.untagged,
        older_than: args.untagged_older_than,
    };

    let client = Client::new(host, &tls(&args)?, auth(&args)?).map_err(|e| e.to_string())?;
    let now = OffsetDateTime::now_utc();
    let images: Vec<&str> = repos.iter().map(|r| r.path.as_str()).collect();
    let mut on_nexus = nexus_manifests(&client, &args, &images)?;

    let mut plans = Vec::new();
    let mut ok = true;
    for repo in &repos {
        let name = format!("{}/{}", repo.host, repo.path);
        let listed = on_nexus
            .as_mut()
            .map(|m| m.remove(&repo.path).unwrap_or_default());
        let listed_digests: Option<HashSet<String>> = listed
            .as_ref()
            .map(|l| l.iter().map(|u| u.digest.clone()).collect());
        let collected =
            match sweep::collect(&client, &repo.path, args.jobs, listed_digests.as_ref()) {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("tagsweep: {name}: {err}");
                    ok = false;
                    continue;
                }
            };
        let tagged: HashSet<String> = collected.tags.iter().map(|t| t.digest.clone()).collect();
        let mut plan = policy::decide(collected.tags, &rules, now);
        for d in plan.iter().filter(|d| d.reason == Reason::UnknownAge) {
            eprintln!(
                "tagsweep: warning: {name}:{} has no usable creation date and is kept",
                d.tag.as_deref().unwrap_or_default()
            );
        }
        if let Some(listed) = listed {
            let untagged: Vec<Untagged> = listed
                .into_iter()
                .filter(|u| !tagged.contains(&u.digest) && !collected.children.contains(&u.digest))
                .collect();
            plan = policy::merge_untagged(
                plan,
                policy::decide_untagged(untagged, &untagged_rules, now),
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

/// Digest-addressed manifests per image when the registry is a Nexus whose
/// REST API can be found; `None` otherwise. A failed guess is a warning (when
/// there is reason to believe it is a Nexus) and the run goes on with tags
/// only; a failure with explicitly given --nexus-* options is an error.
fn nexus_manifests(
    client: &Client,
    args: &Cli,
    images: &[&str],
) -> Result<Option<HashMap<String, Vec<Untagged>>>, String> {
    let explicit = args.nexus_url.is_some() || args.nexus_repository.is_some();
    let located = nexus::locate(
        client,
        args.nexus_url.as_deref(),
        args.nexus_repository.as_deref(),
        images[0],
    );
    let location = match located {
        Ok(l) => l,
        Err(e) if explicit => return Err(format!("Nexus: {e}")),
        Err(e) => {
            let server = client.server().unwrap_or_default();
            if nexus::is_nexus_server(&server) || args.untagged {
                eprintln!(
                    "tagsweep: warning: untagged manifests cannot be listed: {e}; \
                     pass --nexus-url and/or --nexus-repository"
                );
            }
            return Ok(None);
        }
    };
    match nexus::digest_manifests(client, &location, images) {
        Ok(m) => Ok(Some(m)),
        Err(e) if explicit => Err(format!("Nexus {}: {e}", location.repository)),
        Err(e) => {
            eprintln!(
                "tagsweep: warning: Nexus {}: listing assets failed, untagged manifests are \
                 not shown: {e}",
                location.repository
            );
            Ok(None)
        }
    }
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
