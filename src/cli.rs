// Command line definition.
//
// This file is the single source for the parser, the help text, the man page
// and the shell completions: `main.rs` declares it as a module and `build.rs`
// pulls it in with `include!`. Regular comments rather than `//!` on purpose —
// inner doc comments are not allowed at an `include!` site. Keep this file free
// of crate-internal types; `build.rs` compiles it without the rest of the crate.

use clap::{ArgGroup, Parser};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "tagsweep",
    version,
    long_version = concat!(
        env!("CARGO_PKG_VERSION"),
        "\n",
        env!("CARGO_PKG_REPOSITORY")
    ),
    about = "Delete old tags from a Docker registry (CNCF distribution, Nexus)",
    long_about = "Deletes old tags from repositories in a self-hosted registry \
                  (CNCF distribution, `registry:2`/`registry:3`) so that a later \
                  `registry garbage-collect` can free the storage.\n\n\
                  Without --delete nothing is changed: the plan is printed and that \
                  is all. Tags are ordered by the `created` date of their image \
                  config; tags whose age cannot be determined are never deleted.\n\n\
                  The registry deletes by manifest digest, which removes every tag \
                  pointing to it. A digest is therefore only deleted when all of its \
                  tags are due.\n\n\
                  On Nexus, manifests left untagged by pushing a tag again are listed \
                  too (found through the Nexus REST API) and deleted with --untagged.",
    group(ArgGroup::new("rule").required(true).multiple(true).args(["keep_last", "older_than"]))
)]
pub struct Cli {
    /// Repositories to clean, as `host[:port]/path` without tag
    #[arg(value_name = "REPOSITORY", required = true)]
    pub repositories: Vec<String>,

    /// Keep the N newest tags that are not protected
    #[arg(long, value_name = "N", env = "TAGSWEEP_KEEP_LAST")]
    pub keep_last: Option<usize>,

    /// Only delete tags created longer ago than this, e.g. `30d`, `12h`
    #[arg(long, value_name = "DURATION", value_parser = humantime::parse_duration,
          env = "TAGSWEEP_OLDER_THAN")]
    pub older_than: Option<Duration>,

    /// Never leave fewer than N tags in a repository
    #[arg(long, value_name = "N", default_value_t = 0, env = "TAGSWEEP_MIN_KEEP")]
    pub min_keep: usize,

    /// Never delete tags matching this regular expression (repeatable)
    #[arg(long, value_name = "REGEX")]
    pub protect: Vec<String>,

    /// Nexus: also delete untagged manifests unused for --untagged-older-than
    #[arg(long, env = "TAGSWEEP_UNTAGGED")]
    pub untagged: bool,

    /// Nexus: grace period since the last push or pull of an untagged manifest
    #[arg(long, value_name = "DURATION", value_parser = humantime::parse_duration,
          default_value = "7d", env = "TAGSWEEP_UNTAGGED_OLDER_THAN")]
    pub untagged_older_than: Duration,

    /// Nexus base URL for the REST API, if not on the registry host
    #[arg(long, value_name = "URL", env = "TAGSWEEP_NEXUS_URL")]
    pub nexus_url: Option<String>,

    /// Nexus repository name, if it cannot be found automatically
    #[arg(long, value_name = "NAME", env = "TAGSWEEP_NEXUS_REPOSITORY")]
    pub nexus_repository: Option<String>,

    /// Actually delete; without it only the plan is printed
    #[arg(long)]
    pub delete: bool,

    /// Print the plan and result as JSON
    #[arg(long)]
    pub json: bool,

    /// Number of parallel requests while reading the registry
    #[arg(long, value_name = "N", default_value_t = 8, env = "TAGSWEEP_JOBS")]
    pub jobs: usize,

    /// User name for basic auth
    #[arg(short, long, env = "TAGSWEEP_USERNAME")]
    pub username: Option<String>,

    /// Read the password from stdin (otherwise from TAGSWEEP_PASSWORD)
    #[arg(long)]
    pub password_stdin: bool,

    /// Additional PEM CA certificate to trust
    #[arg(long, value_name = "FILE", env = "TAGSWEEP_CA_CERT")]
    pub ca_cert: Option<PathBuf>,

    /// Talk plain HTTP instead of HTTPS
    #[arg(long, env = "TAGSWEEP_PLAIN_HTTP")]
    pub plain_http: bool,

    /// Do not verify the TLS certificate
    #[arg(long, env = "TAGSWEEP_INSECURE")]
    pub insecure: bool,
}
