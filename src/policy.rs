//! Retention decisions for the tags of one repository.
//!
//! Pure on purpose: no I/O, and the clock is passed in, so every rule
//! combination can be tested without a registry.

use std::collections::HashSet;
use std::time::Duration;

use regex::Regex;
use serde::Serialize;
use time::OffsetDateTime;

/// Anything created before this is treated as "age unknown": reproducible
/// builds (ko, Nix, `SOURCE_DATE_EPOCH`) set `created` to the epoch, and such a
/// tag would otherwise look ancient and be deleted right after its push.
const EARLIEST_PLAUSIBLE: i64 = 315_532_800; // 1980-01-01T00:00:00Z

pub struct Tag {
    pub name: String,
    pub digest: String,
    pub kind: Kind,
}

pub enum Kind {
    /// A regular image tag.
    Image { created: Option<OffsetDateTime> },
    /// A cosign companion (`sha256-<hex>.sig/.att/.sbom`). It follows its
    /// subject and is never counted on its own.
    Companion {
        subject: String,
        subject_exists: bool,
    },
}

pub struct Rules {
    pub keep_last: Option<usize>,
    pub older_than: Option<Duration>,
    pub min_keep: usize,
    pub protect: Vec<Regex>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Matches a `--protect` pattern.
    Protected,
    /// Among the `--keep-last` newest unprotected tags.
    Newest,
    /// Not older than `--older-than`.
    TooYoung,
    /// Deleting it would leave fewer than `--min-keep` tags.
    MinKeep,
    /// `created` is missing or implausibly early.
    UnknownAge,
    /// Its digest is also referenced by a tag that stays.
    SharedDigest,
    /// Due for deletion under the rules.
    Expired,
    /// Companion whose subject is deleted in this run.
    SubjectDeleted,
    /// Companion whose subject no longer exists.
    Orphaned,
    /// Companion whose subject stays.
    SubjectKept,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Protected => "protected",
            Reason::Newest => "newest",
            Reason::TooYoung => "too young",
            Reason::MinKeep => "min-keep",
            Reason::UnknownAge => "unknown age",
            Reason::SharedDigest => "shared digest",
            Reason::Expired => "expired",
            Reason::SubjectDeleted => "subject deleted",
            Reason::Orphaned => "orphaned",
            Reason::SubjectKept => "subject kept",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub tag: String,
    pub digest: String,
    pub created: Option<OffsetDateTime>,
    pub delete: bool,
    pub reason: Reason,
}

/// The subject digest of a cosign companion tag, e.g.
/// `sha256-<64 hex>.sig` → `sha256:<64 hex>`.
pub fn companion_subject(tag: &str) -> Option<String> {
    let rest = tag.strip_prefix("sha256-")?;
    let (hex, suffix) = rest.split_once('.')?;
    let is_hex = hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    (is_hex && matches!(suffix, "sig" | "att" | "sbom")).then(|| format!("sha256:{hex}"))
}

/// Decides for every tag whether it is deleted. Images come first, newest
/// first and those of unknown age last; companions follow.
pub fn decide(tags: Vec<Tag>, rules: &Rules, now: OffsetDateTime) -> Vec<Decision> {
    let earliest = OffsetDateTime::from_unix_timestamp(EARLIEST_PLAUSIBLE).expect("valid");
    let cutoff = rules.older_than.map(|d| now - d);

    let mut images = Vec::new();
    let mut companions = Vec::new();
    for tag in tags {
        match tag.kind {
            Kind::Image { created } => images.push((tag.name, tag.digest, created)),
            Kind::Companion {
                subject,
                subject_exists,
            } => companions.push((tag.name, tag.digest, subject, subject_exists)),
        }
    }

    // Newest first; equal dates by name so the outcome is deterministic.
    images.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.0.cmp(&a.0)));
    let total_images = images.len();

    let mut decisions: Vec<Decision> = Vec::with_capacity(images.len() + companions.len());
    let mut rank = 0;
    for (name, digest, created) in images {
        let reason = match created {
            Some(c) if c >= earliest => {
                if rules.protect.iter().any(|re| re.is_match(&name)) {
                    Reason::Protected
                } else {
                    rank += 1;
                    if rules.keep_last.is_some_and(|n| rank <= n) {
                        Reason::Newest
                    } else if cutoff.is_some_and(|cut| c > cut) {
                        Reason::TooYoung
                    } else {
                        Reason::Expired
                    }
                }
            }
            _ => Reason::UnknownAge,
        };
        decisions.push(Decision {
            tag: name,
            digest,
            created,
            delete: reason == Reason::Expired,
            reason,
        });
    }
    // Unknown ages sort as `None`, which is the smallest value and therefore
    // already last.

    // Min-keep: spare the newest candidates until enough tags remain.
    let allowed = total_images.saturating_sub(rules.min_keep);
    let candidates = decisions.iter().filter(|d| d.delete).count();
    let mut excess = candidates.saturating_sub(allowed);
    for d in decisions.iter_mut().filter(|d| d.delete) {
        if excess == 0 {
            break;
        }
        d.delete = false;
        d.reason = Reason::MinKeep;
        excess -= 1;
    }

    spare_shared_digests(&mut decisions);

    let deleted: HashSet<String> = decisions
        .iter()
        .filter(|d| d.delete)
        .map(|d| d.digest.clone())
        .collect();
    for (name, digest, subject, subject_exists) in companions {
        let reason = if deleted.contains(&subject) {
            Reason::SubjectDeleted
        } else if !subject_exists {
            Reason::Orphaned
        } else {
            Reason::SubjectKept
        };
        decisions.push(Decision {
            tag: name,
            digest,
            created: None,
            delete: reason != Reason::SubjectKept,
            reason,
        });
    }

    spare_shared_digests(&mut decisions);
    decisions
}

/// Deleting a digest removes every tag on it, so a digest goes only when all
/// of its tags are due.
fn spare_shared_digests(decisions: &mut [Decision]) {
    let kept: HashSet<String> = decisions
        .iter()
        .filter(|d| !d.delete)
        .map(|d| d.digest.clone())
        .collect();
    for d in decisions.iter_mut() {
        if d.delete && kept.contains(&d.digest) {
            d.delete = false;
            d.reason = Reason::SharedDigest;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;
    // 2026-12-07T00:00:00Z
    const NOW: i64 = 1_796_601_600;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(NOW).unwrap()
    }

    fn img(name: &str, digest: &str, days_old: i64) -> Tag {
        Tag {
            name: name.into(),
            digest: digest.into(),
            kind: Kind::Image {
                created: Some(OffsetDateTime::from_unix_timestamp(NOW - days_old * DAY).unwrap()),
            },
        }
    }

    fn rules(keep_last: Option<usize>, older_than_days: Option<u64>) -> Rules {
        Rules {
            keep_last,
            older_than: older_than_days.map(|d| Duration::from_secs(d * 86_400)),
            min_keep: 0,
            protect: vec![],
        }
    }

    fn deleted(ds: &[Decision]) -> Vec<&str> {
        ds.iter()
            .filter(|d| d.delete)
            .map(|d| d.tag.as_str())
            .collect()
    }

    fn reason_of(ds: &[Decision], tag: &str) -> Reason {
        ds.iter().find(|d| d.tag == tag).unwrap().reason
    }

    fn five() -> Vec<Tag> {
        vec![
            img("a", "d:a", 50),
            img("b", "d:b", 40),
            img("c", "d:c", 30),
            img("d", "d:d", 20),
            img("e", "d:e", 10),
        ]
    }

    #[test]
    fn keep_last_keeps_the_newest() {
        let ds = decide(five(), &rules(Some(2), None), now());
        assert_eq!(deleted(&ds), ["c", "b", "a"]);
        assert_eq!(reason_of(&ds, "e"), Reason::Newest);
    }

    #[test]
    fn older_than_alone() {
        let ds = decide(five(), &rules(None, Some(35)), now());
        assert_eq!(deleted(&ds), ["b", "a"]);
        assert_eq!(reason_of(&ds, "c"), Reason::TooYoung);
    }

    #[test]
    fn keep_last_and_older_than_both_must_allow() {
        let ds = decide(five(), &rules(Some(1), Some(35)), now());
        assert_eq!(deleted(&ds), ["b", "a"]);
        let ds = decide(five(), &rules(Some(4), Some(15)), now());
        assert_eq!(deleted(&ds), ["a"]);
    }

    #[test]
    fn protected_tags_do_not_take_a_keep_last_slot() {
        let mut tags = five();
        tags.push(img("latest", "d:latest", 0));
        let mut r = rules(Some(2), None);
        r.protect = vec![Regex::new("^latest$").unwrap()];
        let ds = decide(tags, &r, now());
        assert_eq!(reason_of(&ds, "latest"), Reason::Protected);
        assert_eq!(deleted(&ds), ["c", "b", "a"]);
    }

    #[test]
    fn min_keep_spares_the_newest_candidates() {
        let mut r = rules(None, Some(1));
        r.min_keep = 2;
        let ds = decide(five(), &r, now());
        assert_eq!(deleted(&ds), ["c", "b", "a"]);
        assert_eq!(reason_of(&ds, "e"), Reason::MinKeep);
        assert_eq!(reason_of(&ds, "d"), Reason::MinKeep);
    }

    #[test]
    fn min_keep_larger_than_repository_deletes_nothing() {
        let mut r = rules(Some(0), None);
        r.min_keep = 10;
        assert!(deleted(&decide(five(), &r, now())).is_empty());
    }

    #[test]
    fn shared_digest_with_a_kept_tag_is_spared() {
        let tags = vec![
            img("new", "d:x", 1),
            img("old", "d:x", 90),
            img("older", "d:y", 100),
        ];
        let ds = decide(tags, &rules(Some(1), None), now());
        assert_eq!(reason_of(&ds, "old"), Reason::SharedDigest);
        assert_eq!(deleted(&ds), ["older"]);
    }

    #[test]
    fn digest_goes_when_all_its_tags_are_due() {
        let tags = vec![
            img("new", "d:n", 1),
            img("old1", "d:x", 90),
            img("old2", "d:x", 91),
        ];
        let ds = decide(tags, &rules(Some(1), None), now());
        assert_eq!(deleted(&ds), ["old1", "old2"]);
    }

    #[test]
    fn unknown_age_is_never_deleted_and_counts_for_min_keep() {
        let epoch = Tag {
            name: "repro".into(),
            digest: "d:r".into(),
            kind: Kind::Image {
                created: Some(OffsetDateTime::UNIX_EPOCH),
            },
        };
        let missing = Tag {
            name: "nodate".into(),
            digest: "d:m".into(),
            kind: Kind::Image { created: None },
        };
        let mut tags = five();
        tags.push(epoch);
        tags.push(missing);
        let mut r = rules(Some(0), None);
        r.min_keep = 4;
        let ds = decide(tags, &r, now());
        assert_eq!(reason_of(&ds, "repro"), Reason::UnknownAge);
        assert_eq!(reason_of(&ds, "nodate"), Reason::UnknownAge);
        // 7 tags, min-keep 4 → 3 may go; the 2 unknown ones stay anyway.
        assert_eq!(deleted(&ds), ["c", "b", "a"]);
    }

    #[test]
    fn equal_dates_are_ordered_by_name() {
        let tags = vec![
            img("x1", "d:1", 5),
            img("x3", "d:3", 5),
            img("x2", "d:2", 5),
        ];
        let ds = decide(tags, &rules(Some(1), None), now());
        assert_eq!(deleted(&ds), ["x2", "x1"]);
    }

    fn companion(subject_hex: char, exists: bool) -> Tag {
        let hex: String = std::iter::repeat_n(subject_hex, 64).collect();
        Tag {
            name: format!("sha256-{hex}.sig"),
            digest: format!("d:sig{subject_hex}"),
            kind: Kind::Companion {
                subject: format!("sha256:{hex}"),
                subject_exists: exists,
            },
        }
    }

    #[test]
    fn companions_follow_their_subject() {
        let a: String = std::iter::repeat_n('a', 64).collect();
        let e: String = std::iter::repeat_n('e', 64).collect();
        let tags = vec![
            img("old", &format!("sha256:{a}"), 50),
            img("new", &format!("sha256:{e}"), 1),
            companion('a', true),
            companion('e', true),
            companion('f', false),
        ];
        let ds = decide(tags, &rules(Some(1), None), now());
        assert_eq!(
            reason_of(&ds, &format!("sha256-{a}.sig")),
            Reason::SubjectDeleted
        );
        assert_eq!(
            reason_of(&ds, &format!("sha256-{e}.sig")),
            Reason::SubjectKept
        );
        let f: String = std::iter::repeat_n('f', 64).collect();
        assert_eq!(reason_of(&ds, &format!("sha256-{f}.sig")), Reason::Orphaned);
        assert_eq!(ds.iter().filter(|d| d.delete).count(), 3);
    }

    #[test]
    fn companions_do_not_count_for_min_keep() {
        let mut tags = five();
        tags.push(companion('1', true));
        let mut r = rules(Some(0), None);
        r.min_keep = 4;
        let ds = decide(tags, &r, now());
        assert_eq!(deleted(&ds), ["a"]);
    }

    #[test]
    fn companion_tag_shape() {
        let hex: String = std::iter::repeat_n('0', 64).collect();
        assert_eq!(
            companion_subject(&format!("sha256-{hex}.att")),
            Some(format!("sha256:{hex}"))
        );
        assert_eq!(companion_subject(&format!("sha256-{hex}.txt")), None);
        assert_eq!(companion_subject("sha256-abc.sig"), None);
        assert_eq!(companion_subject("v1.0"), None);
    }
}
