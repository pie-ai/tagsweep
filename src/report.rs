//! Human-readable table and JSON output of a plan and its outcome.

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;

use crate::policy::{Decision, Reason};

/// Plan and outcome for one repository.
pub struct Outcome<'a> {
    pub repository: &'a str,
    pub dry_run: bool,
    pub plan: &'a [Decision],
    /// Digests whose deletion failed, with the error.
    pub failures: &'a [(String, String)],
}

impl Outcome<'_> {
    fn failed(&self, digest: &str) -> bool {
        self.failures.iter().any(|(d, _)| d == digest)
    }

    fn action(&self, d: &Decision) -> &'static str {
        match (d.delete, self.dry_run, self.failed(&d.digest)) {
            (false, _, _) => "keep",
            (true, true, _) => "delete",
            (true, false, true) => "failed",
            (true, false, false) => "deleted",
        }
    }

    fn summary(&self) -> String {
        let total = self.plan.len();
        let deleted = self
            .plan
            .iter()
            .filter(|d| d.delete && !self.failed(&d.digest))
            .count();
        let kept = self.plan.iter().filter(|d| !d.delete).count();
        let shared = self
            .plan
            .iter()
            .filter(|d| d.reason == Reason::SharedDigest)
            .count();
        let mut line = if self.dry_run {
            format!(
                "{}: {total} tags, {deleted} to delete (dry run, pass --delete), {kept} kept",
                self.repository
            )
        } else {
            format!(
                "{}: {total} tags, {deleted} deleted, {kept} kept",
                self.repository
            )
        };
        if shared > 0 {
            line.push_str(&format!(" ({shared} on a shared digest)"));
        }
        if !self.failures.is_empty() {
            line.push_str(&format!(", {} digests failed", self.failures.len()));
        }
        line
    }
}

fn short_digest(digest: &str) -> &str {
    let hex = digest.split_once(':').map_or(digest, |(_, h)| h);
    &hex[..hex.len().min(12)]
}

fn date(created: Option<OffsetDateTime>) -> String {
    created
        .and_then(|c| {
            c.format(format_description!("[year]-[month]-[day] [hour]:[minute]"))
                .ok()
        })
        .unwrap_or_else(|| "-".into())
}

pub fn table(outcome: &Outcome) -> String {
    let rows: Vec<[String; 5]> = outcome
        .plan
        .iter()
        .map(|d| {
            [
                d.tag.clone(),
                short_digest(&d.digest).to_string(),
                date(d.created),
                outcome.action(d).to_string(),
                d.reason.as_str().to_string(),
            ]
        })
        .collect();
    let header = ["TAG", "DIGEST", "CREATED", "ACTION", "REASON"];
    let mut widths = header.map(str::len);
    for row in &rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let line = |cells: [&str; 5]| {
        let mut s = String::new();
        for (i, (cell, w)) in cells.iter().zip(widths).enumerate() {
            if i < 4 {
                s.push_str(&format!("{cell:<w$}  "));
            } else {
                s.push_str(cell);
            }
        }
        s.push('\n');
        s
    };
    let mut out = line(header);
    for row in &rows {
        out.push_str(&line([&row[0], &row[1], &row[2], &row[3], &row[4]]));
    }
    out.push_str(&outcome.summary());
    out.push('\n');
    out
}

#[derive(Serialize)]
struct JsonOutcome<'a> {
    repository: &'a str,
    dry_run: bool,
    tags: Vec<JsonTag<'a>>,
    failures: Vec<JsonFailure<'a>>,
}

#[derive(Serialize)]
struct JsonTag<'a> {
    tag: &'a str,
    digest: &'a str,
    created: Option<String>,
    action: &'static str,
    reason: Reason,
}

#[derive(Serialize)]
struct JsonFailure<'a> {
    digest: &'a str,
    error: &'a str,
}

pub fn json(outcomes: &[Outcome]) -> String {
    let docs: Vec<JsonOutcome> = outcomes
        .iter()
        .map(|o| JsonOutcome {
            repository: o.repository,
            dry_run: o.dry_run,
            tags: o
                .plan
                .iter()
                .map(|d| JsonTag {
                    tag: &d.tag,
                    digest: &d.digest,
                    created: d.created.and_then(|c| c.format(&Rfc3339).ok()),
                    action: o.action(d),
                    reason: d.reason,
                })
                .collect(),
            failures: o
                .failures
                .iter()
                .map(|(digest, error)| JsonFailure { digest, error })
                .collect(),
        })
        .collect();
    serde_json::to_string_pretty(&docs).expect("plain data serializes")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> Vec<Decision> {
        vec![
            Decision {
                tag: "new".into(),
                digest: "sha256:aaaaaaaaaaaaaaaaaaaa".into(),
                created: Some(OffsetDateTime::UNIX_EPOCH),
                delete: false,
                reason: Reason::Newest,
            },
            Decision {
                tag: "old".into(),
                digest: "sha256:bbbbbbbbbbbbbbbbbbbb".into(),
                created: None,
                delete: true,
                reason: Reason::Expired,
            },
        ]
    }

    #[test]
    fn table_dry_run() {
        let plan = plan();
        let out = table(&Outcome {
            repository: "h/app",
            dry_run: true,
            plan: &plan,
            failures: &[],
        });
        assert!(out.starts_with("TAG  DIGEST        CREATED           ACTION  REASON\n"));
        assert!(out.contains("old  bbbbbbbbbbbb  -                 delete  expired\n"));
        assert!(out.ends_with("h/app: 2 tags, 1 to delete (dry run, pass --delete), 1 kept\n"));
    }

    #[test]
    fn failures_are_reported() {
        let plan = plan();
        let failures = vec![(
            "sha256:bbbbbbbbbbbbbbbbbbbb".to_string(),
            "boom".to_string(),
        )];
        let o = Outcome {
            repository: "h/app",
            dry_run: false,
            plan: &plan,
            failures: &failures,
        };
        assert!(table(&o).contains("failed"));
        assert!(table(&o).ends_with("h/app: 2 tags, 0 deleted, 1 kept, 1 digests failed\n"));
        let v: serde_json::Value = serde_json::from_str(&json(&[o])).unwrap();
        assert_eq!(v[0]["tags"][1]["action"], "failed");
        assert_eq!(v[0]["tags"][1]["reason"], "expired");
        assert_eq!(v[0]["tags"][0]["created"], "1970-01-01T00:00:00Z");
    }
}
