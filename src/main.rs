//! CLI entry point: parse, read each repository, decide, print, delete — or,
//! for `usage`, read and count.

mod cli;

use std::collections::HashSet;
use std::io::{self, BufRead};
use std::process::ExitCode;

use clap::Parser;
use regex::Regex;
use time::OffsetDateTime;

use serde::Serialize;

use cli::{Cli, Command, Connection, UsageArgs};
use tagsweep::nexus::{self, Location, Scan};
use tagsweep::policy::{self, Reason, Rules, Untagged, UntaggedRules};
use tagsweep::registry::{Client, Repository, TlsOptions};
use tagsweep::report::{self, Outcome};
use tagsweep::sweep;
use tagsweep::usage::{self, ImageUsage, Row, RowKind, Settings};

fn main() -> ExitCode {
    let mut args = Cli::parse();
    let result = match args.command.take() {
        Some(Command::Usage(usage)) => run_usage(usage),
        None => run(args),
    };
    match result {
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

    let protect = regexes(&args.protect)?;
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

    let client = client(host, &args.conn)?;
    let now = OffsetDateTime::now_utc();
    let images: Vec<&str> = repos.iter().map(|r| r.path.as_str()).collect();
    let mut on_nexus =
        nexus_scan(&client, &args.conn, args.untagged, &images)?.map(|(_, scan)| scan.manifests);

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
        let collected = match sweep::collect(
            &client,
            &repo.path,
            args.conn.jobs,
            listed_digests.as_ref(),
            false,
        ) {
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

/// Repository names (`host/path`) or a bare registry host, which stands for
/// its whole catalog.
fn usage_targets(targets: &[String]) -> Result<(String, Option<Vec<String>>), String> {
    if let [only] = targets
        && !only.contains('/')
    {
        return Ok((only.clone(), None));
    }
    let repos = targets
        .iter()
        .map(|r| Repository::parse(r).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let host = repos[0].host.clone();
    if let Some(other) = repos.iter().find(|r| r.host != host) {
        return Err(format!(
            "all repositories must be on one registry ({host} vs {})",
            other.host
        ));
    }
    Ok((host, Some(repos.into_iter().map(|r| r.path).collect())))
}

#[derive(Serialize)]
struct UsageJson<'a> {
    registry: &'a str,
    scenarios: Vec<&'a str>,
    rows: &'a [Row],
    #[serde(skip_serializing_if = "Option::is_none")]
    nexus: Option<NexusJson>,
}

#[derive(Serialize)]
struct NexusJson {
    repository: String,
    assets_bytes: u64,
    blob_store: Option<BlobStoreJson>,
}

#[derive(Serialize)]
struct BlobStoreJson {
    name: String,
    bytes: u64,
}

fn run_usage(args: UsageArgs) -> Result<bool, String> {
    let (host, given) = usage_targets(&args.targets)?;
    let scenarios = if args.scenario.is_empty() {
        usage::default_scenarios()
    } else {
        args.scenario
            .iter()
            .map(|s| usage::parse_scenario(s))
            .collect::<Result<Vec<_>, _>>()?
    };
    let settings = Settings {
        protect: regexes(&args.protect)?,
        min_keep: args.min_keep,
        untagged_older_than: args.untagged_older_than,
        untagged_sized: false,
    };
    let client = client(&host, &args.conn)?;
    let names = match given {
        Some(names) => names,
        None => client.catalog().map_err(|e| e.to_string())?,
    };
    if names.is_empty() {
        return Err(format!("{host}: no repositories"));
    }
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut on_nexus = nexus_scan(&client, &args.conn, false, &refs)?;
    let read_untagged = args.read_untagged && on_nexus.is_some();
    if args.read_untagged && !read_untagged {
        eprintln!("tagsweep: warning: --read-untagged has no effect: no Nexus REST API");
    }
    if read_untagged {
        eprintln!(
            "tagsweep: warning: --read-untagged: reading untagged manifests restarts their \
             --untagged-older-than grace period"
        );
    }
    let settings = Settings {
        untagged_sized: read_untagged,
        ..settings
    };

    let now = OffsetDateTime::now_utc();
    let mut ok = true;
    let mut images = Vec::new();
    for (i, name) in names.iter().enumerate() {
        if names.len() > 1 && (i % 25 == 0) {
            eprintln!("tagsweep: reading {name} ({}/{})", i + 1, names.len());
        }
        let listed = on_nexus
            .as_mut()
            .map(|(_, scan)| scan.manifests.remove(name).unwrap_or_default());
        let listed_digests: Option<HashSet<String>> = listed
            .as_ref()
            .map(|l| l.iter().map(|u| u.digest.clone()).collect());
        let collected =
            match sweep::collect(&client, name, args.conn.jobs, listed_digests.as_ref(), true) {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("tagsweep: {host}/{name}: {err}");
                    ok = false;
                    continue;
                }
            };
        let tagged: HashSet<&String> = collected.tags.iter().map(|t| &t.digest).collect();
        let untagged: Vec<Untagged> = listed
            .unwrap_or_default()
            .into_iter()
            .filter(|u| !tagged.contains(&u.digest) && !collected.children.contains(&u.digest))
            .collect();
        let mut manifests = collected.blobs;
        if read_untagged {
            let digests: Vec<&String> = untagged.iter().map(|u| &u.digest).collect();
            let read = sweep::par_map(&digests, args.conn.jobs, |d| client.inspect(name, d, true));
            for (digest, info) in digests.into_iter().zip(read) {
                match info {
                    Ok(info) => {
                        manifests.insert(digest.clone(), info.blobs);
                    }
                    Err(err) => {
                        eprintln!("tagsweep: {host}/{name}@{digest}: {err}");
                        ok = false;
                    }
                }
            }
        }
        images.push(ImageUsage {
            name: name.clone(),
            tags: collected.tags,
            untagged,
            manifests,
        });
    }

    let rows = usage::compute(
        &images,
        &scenarios,
        &settings,
        now,
        args.depth,
        on_nexus.as_ref().map(|(_, scan)| &scan.blobs),
    );
    let nexus_info = on_nexus.as_ref().map(|(location, scan)| NexusJson {
        repository: location.repository.clone(),
        assets_bytes: scan.total_bytes,
        blob_store: nexus::blob_store(&client, location)
            .ok()
            .map(|(name, bytes)| BlobStoreJson { name, bytes }),
    });

    if args.json {
        let doc = UsageJson {
            registry: &host,
            scenarios: scenarios.iter().map(|s| s.label.as_str()).collect(),
            rows: &rows,
            nexus: nexus_info,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).expect("plain data serializes")
        );
        return Ok(ok);
    }

    print!("{}", usage::table(&rows, &scenarios, read_untagged));
    println!();
    println!(
        "Columns after SIZE: storage freed if that cleanup ran (untagged manifests past \
         --untagged-older-than included); a layer counts only when no remaining image uses it."
    );
    if rows.iter().any(|r| r.kind == RowKind::Unreferenced) {
        if read_untagged {
            println!(
                "(orphaned blobs): used by no manifest; Nexus frees them with its cleanup tasks."
            );
        } else {
            println!(
                "(not used by any tag): held by untagged manifests or orphaned; pass \
                 --read-untagged to size untagged manifests per namespace."
            );
        }
    }
    if let Some(n) = &nexus_info {
        let store = match &n.blob_store {
            Some(b) => format!(
                "; blob store {}: {} on disk (all repositories, incl. soft-deleted blobs until \
                 compacted)",
                b.name,
                usage::human(b.bytes)
            ),
            None => String::new(),
        };
        println!(
            "Nexus {}: assets {}{store}.",
            n.repository,
            usage::human(n.assets_bytes)
        );
    }
    Ok(ok)
}

/// The Nexus location and one scan of its assets, when the registry is a
/// Nexus whose REST API can be found; `None` otherwise. A failed guess is a
/// warning (when there is reason to believe it is a Nexus, or `insist`) and
/// the run goes on without; a failure with explicitly given --nexus-*
/// options is an error.
fn nexus_scan(
    client: &Client,
    conn: &Connection,
    insist: bool,
    images: &[&str],
) -> Result<Option<(Location, Scan)>, String> {
    let explicit = conn.nexus_url.is_some() || conn.nexus_repository.is_some();
    let located = nexus::locate(
        client,
        conn.nexus_url.as_deref(),
        conn.nexus_repository.as_deref(),
        images[0],
    );
    let location = match located {
        Ok(l) => l,
        Err(e) if explicit => return Err(format!("Nexus: {e}")),
        Err(e) => {
            let server = client.server().unwrap_or_default();
            if nexus::is_nexus_server(&server) || insist {
                eprintln!(
                    "tagsweep: warning: untagged manifests cannot be listed: {e}; \
                     pass --nexus-url and/or --nexus-repository"
                );
            }
            return Ok(None);
        }
    };
    match nexus::scan(client, &location, images) {
        Ok(scan) => Ok(Some((location, scan))),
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

fn regexes(patterns: &[String]) -> Result<Vec<Regex>, String> {
    patterns
        .iter()
        .map(|p| Regex::new(p).map_err(|e| format!("--protect {p}: {e}")))
        .collect()
}

fn client(host: &str, conn: &Connection) -> Result<Client, String> {
    Client::new(host, &tls(conn)?, auth(conn)?).map_err(|e| e.to_string())
}

fn tls(args: &Connection) -> Result<TlsOptions, String> {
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

fn auth(args: &Connection) -> Result<Option<(String, String)>, String> {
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
