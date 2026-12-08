//! `tagsweep usage`: storage per namespace, and what cleanup scenarios would
//! free.
//!
//! Pure like `policy`: the caller reads the registry, this module counts. A
//! blob counts as freed only when no remaining manifest anywhere in the
//! registry refers to it, because layers are shared between tags, images and
//! namespaces. Blobs shared by several namespaces belong to none of them and
//! are reported in a row of their own.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use regex::Regex;
use serde::Serialize;
use time::OffsetDateTime;

use crate::policy::{self, Rules, Tag, Untagged, UntaggedRules};

/// One column: what would be deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    pub label: String,
    pub keep_last: Option<usize>,
    pub older_than: Option<Duration>,
}

impl Scenario {
    /// Only untagged manifests, no tag rule.
    fn untagged_only(&self) -> bool {
        self.keep_last.is_none() && self.older_than.is_none()
    }
}

/// Parses `keep-last=5`, `older-than=30d`, both comma-separated, or `untagged`.
pub fn parse_scenario(spec: &str) -> Result<Scenario, String> {
    let mut s = Scenario {
        label: String::new(),
        keep_last: None,
        older_than: None,
    };
    if spec.trim() == "untagged" {
        s.label = "untagged".into();
        return Ok(s);
    }
    let mut label = Vec::new();
    for part in spec.split(',').map(str::trim) {
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| format!("--scenario {spec}: expected key=value, got `{part}`"))?;
        match key.trim() {
            "keep-last" => {
                let n = value
                    .trim()
                    .parse()
                    .map_err(|e| format!("--scenario {spec}: keep-last: {e}"))?;
                s.keep_last = Some(n);
                label.push(format!("keep {n}"));
            }
            "older-than" => {
                s.older_than = Some(
                    humantime::parse_duration(value.trim())
                        .map_err(|e| format!("--scenario {spec}: older-than: {e}"))?,
                );
                label.push(format!(">{}", value.trim()));
            }
            other => {
                return Err(format!(
                    "--scenario {spec}: unknown key `{other}` (keep-last, older-than)"
                ));
            }
        }
    }
    s.label = label.join(" ");
    Ok(s)
}

pub fn default_scenarios() -> Vec<Scenario> {
    [
        "untagged",
        "keep-last=10",
        "keep-last=5",
        "keep-last=1",
        "older-than=90d",
        "older-than=30d",
    ]
    .iter()
    .map(|s| parse_scenario(s).expect("valid built-in scenario"))
    .collect()
}

/// Everything known about one repository (image).
pub struct ImageUsage {
    pub name: String,
    pub tags: Vec<Tag>,
    pub untagged: Vec<Untagged>,
    /// Blobs per manifest digest: every tagged digest, and the untagged ones
    /// if they were read.
    pub manifests: HashMap<String, Vec<(String, u64)>>,
}

pub struct Settings {
    pub protect: Vec<Regex>,
    pub min_keep: usize,
    pub untagged_older_than: Duration,
    /// Untagged manifests were read, so their blobs are in `manifests`.
    pub untagged_sized: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RowKind {
    Namespace,
    /// Blobs used by more than one namespace.
    Shared,
    /// Nexus: blobs no known manifest uses — untagged manifests not read,
    /// or orphans waiting for the Nexus cleanup task.
    Unreferenced,
    Total,
}

#[derive(Debug, Clone, Serialize)]
pub struct Row {
    pub kind: RowKind,
    /// Full namespace or image name; empty for the special rows.
    pub namespace: String,
    /// Shown name: relative to the parent row in a tree.
    #[serde(skip)]
    pub label: String,
    #[serde(skip)]
    pub indent: usize,
    pub images: usize,
    pub tags: usize,
    pub untagged: usize,
    pub bytes: u64,
    /// Per scenario; `None` where it cannot be known.
    pub freed: Vec<Option<u64>>,
}

impl Row {
    fn new(kind: RowKind, namespace: &str, columns: usize) -> Self {
        Row {
            kind,
            namespace: namespace.to_string(),
            label: namespace.to_string(),
            indent: 0,
            images: 0,
            tags: 0,
            untagged: 0,
            bytes: 0,
            freed: vec![Some(0); columns],
        }
    }
}

/// Every prefix of a name ending before a `/` or `.`, and the name itself:
/// `com.example/app` → `com`, `com.example`, `com.example/app`.
fn prefixes(name: &str) -> Vec<&str> {
    let mut out: Vec<&str> = name
        .char_indices()
        .filter(|(i, c)| matches!(c, '/' | '.') && *i > 0)
        .map(|(i, _)| &name[..i])
        .collect();
    out.push(name);
    out.dedup();
    out
}

/// Manifests each scenario deletes, per image index.
fn deleted(
    images: &[ImageUsage],
    scenario: &Scenario,
    settings: &Settings,
    now: OffsetDateTime,
) -> Vec<HashSet<String>> {
    images
        .iter()
        .map(|img| {
            let tag_plan = if scenario.untagged_only() {
                Vec::new()
            } else {
                let rules = Rules {
                    keep_last: scenario.keep_last,
                    older_than: scenario.older_than,
                    min_keep: settings.min_keep,
                    protect: settings.protect.clone(),
                };
                policy::decide(img.tags.clone(), &rules, now)
            };
            let untagged_plan = policy::decide_untagged(
                img.untagged.clone(),
                &UntaggedRules {
                    enabled: true,
                    older_than: settings.untagged_older_than,
                },
                now,
            );
            policy::merge_untagged(tag_plan, untagged_plan)
                .into_iter()
                .filter(|d| d.delete)
                .map(|d| d.digest)
                .collect()
        })
        .collect()
}

/// Counts storage and savings. `depth` groups at one namespace level;
/// without it every level is a row, as a tree. `repository_blobs` (Nexus)
/// is every blob in the repository with its size, to report those no known
/// manifest uses.
pub fn compute(
    images: &[ImageUsage],
    scenarios: &[Scenario],
    settings: &Settings,
    now: OffsetDateTime,
    depth: Option<usize>,
    repository_blobs: Option<&HashMap<String, u64>>,
) -> Vec<Row> {
    let columns = scenarios.len();

    // Which images use each blob, and its size.
    let mut sizes: HashMap<&str, u64> = HashMap::new();
    let mut owners: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, img) in images.iter().enumerate() {
        for (blob, size) in img.manifests.values().flatten() {
            sizes.insert(blob, *size);
            let o = owners.entry(blob).or_default();
            if o.last() != Some(&i) {
                o.push(i);
            }
        }
    }

    // Blobs freed per scenario.
    let freed: Vec<HashSet<&str>> = scenarios
        .iter()
        .map(|scenario| {
            let gone = deleted(images, scenario, settings, now);
            let mut kept: HashSet<&str> = HashSet::new();
            for (i, img) in images.iter().enumerate() {
                for (digest, blobs) in &img.manifests {
                    if !gone[i].contains(digest) {
                        kept.extend(blobs.iter().map(|(b, _)| b.as_str()));
                    }
                }
            }
            sizes
                .keys()
                .filter(|b| !kept.contains(*b))
                .copied()
                .collect()
        })
        .collect();

    // Namespaces each image belongs to: one per level, or the one at `depth`.
    let groups: Vec<Vec<&str>> = images
        .iter()
        .map(|img| {
            let p = prefixes(&img.name);
            match depth {
                Some(d) => vec![p[d.clamp(1, p.len()) - 1]],
                None => p,
            }
        })
        .collect();

    let mut rows: BTreeMap<&str, Row> = BTreeMap::new();
    let mut parent: HashMap<&str, Option<&str>> = HashMap::new();
    for (i, img) in images.iter().enumerate() {
        let mut up = None;
        for g in &groups[i] {
            let row = rows
                .entry(g)
                .or_insert_with(|| Row::new(RowKind::Namespace, g, columns));
            row.images += 1;
            row.tags += img.tags.len();
            row.untagged += img.untagged.len();
            parent.entry(g).or_insert(up);
            up = Some(*g);
        }
    }
    let mut shared = Row::new(RowKind::Shared, "", columns);
    let mut total = Row::new(RowKind::Total, "", columns);

    for (blob, users) in &owners {
        let size = sizes[blob];
        // The groups every user of this blob is in.
        let mut common: Vec<&str> = groups[users[0]].clone();
        for u in &users[1..] {
            let n = common
                .iter()
                .zip(&groups[*u])
                .take_while(|(a, b)| a == b)
                .count();
            common.truncate(n);
        }
        let freed_here: Vec<bool> = freed.iter().map(|f| f.contains(blob)).collect();
        let add = |row: &mut Row| {
            row.bytes += size;
            for (c, hit) in freed_here.iter().enumerate() {
                if *hit {
                    *row.freed[c].as_mut().expect("still counting") += size;
                }
            }
        };
        if common.is_empty() {
            add(&mut shared);
        }
        for name in &common {
            add(rows.get_mut(name).expect("every group has a row"));
        }
        add(&mut total);
    }

    // Untagged savings cannot be known per namespace when they were not read.
    if !settings.untagged_sized {
        for (c, s) in scenarios.iter().enumerate() {
            if s.untagged_only() {
                for row in rows.values_mut().chain([&mut shared, &mut total]) {
                    row.freed[c] = None;
                }
            }
        }
    }

    let mut out = Vec::new();
    // Children per parent, largest first.
    let mut children: BTreeMap<Option<&str>, Vec<&str>> = BTreeMap::new();
    for (name, p) in &parent {
        children.entry(*p).or_default().push(name);
    }
    for list in children.values_mut() {
        list.sort_by(|a, b| rows[b].bytes.cmp(&rows[a].bytes).then_with(|| a.cmp(b)));
    }
    let is_image: HashSet<&str> = images.iter().map(|i| i.name.as_str()).collect();
    fn walk<'a>(
        node: &'a str,
        shown_parent: Option<&'a str>,
        indent: usize,
        rows: &BTreeMap<&'a str, Row>,
        children: &BTreeMap<Option<&'a str>, Vec<&'a str>>,
        is_image: &HashSet<&'a str>,
        out: &mut Vec<Row>,
    ) {
        let kids = children.get(&Some(node)).map(Vec::as_slice).unwrap_or(&[]);
        // A namespace with a single child and no image of its own adds
        // nothing: its numbers are its child's.
        let shown = kids.len() != 1 || is_image.contains(node);
        let (next_parent, next_indent) = if shown {
            let mut row = rows[node].clone();
            row.label = match shown_parent {
                Some(p) => node[p.len() + 1..].to_string(),
                None => node.to_string(),
            };
            row.indent = indent;
            out.push(row);
            (Some(node), indent + 1)
        } else {
            (shown_parent, indent)
        };
        for kid in kids {
            walk(kid, next_parent, next_indent, rows, children, is_image, out);
        }
    }
    for top in children.get(&None).cloned().unwrap_or_default() {
        walk(top, None, 0, &rows, &children, &is_image, &mut out);
    }

    if shared.bytes > 0 {
        out.push(shared);
    }
    if let Some(all) = repository_blobs {
        let mut unreferenced = Row::new(RowKind::Unreferenced, "", columns);
        unreferenced.bytes = all
            .iter()
            .filter(|(b, _)| !sizes.contains_key(b.as_str()))
            .map(|(_, s)| s)
            .sum();
        unreferenced.freed = vec![None; columns];
        total.bytes += unreferenced.bytes;
        if unreferenced.bytes > 0 {
            out.push(unreferenced);
        }
    }
    total.images = images.len();
    total.tags = images.iter().map(|i| i.tags.len()).sum();
    total.untagged = images.iter().map(|i| i.untagged.len()).sum();
    out.push(total);
    out
}

/// Bytes as `1.5 GiB`.
pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn table(rows: &[Row], scenarios: &[Scenario], untagged_read: bool) -> String {
    let mut header: Vec<String> = ["NAMESPACE", "IMAGES", "TAGS", "UNTAGGED", "SIZE"]
        .map(String::from)
        .to_vec();
    header.extend(scenarios.iter().map(|s| s.label.clone()));
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            let name = match r.kind {
                RowKind::Namespace => format!("{}{}", "  ".repeat(r.indent), r.label),
                RowKind::Shared => "(shared by namespaces)".into(),
                RowKind::Unreferenced if untagged_read => "(orphaned blobs)".into(),
                RowKind::Unreferenced => "(not used by any tag)".into(),
                RowKind::Total => "total".into(),
            };
            let count = |n: usize| {
                if matches!(r.kind, RowKind::Shared | RowKind::Unreferenced) {
                    String::new()
                } else {
                    n.to_string()
                }
            };
            let mut row = vec![
                name,
                count(r.images),
                count(r.tags),
                count(r.untagged),
                human(r.bytes),
            ];
            row.extend(r.freed.iter().map(|f| f.map_or_else(|| "-".into(), human)));
            row
        })
        .collect();
    let mut widths: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for row in &cells {
        for (w, c) in widths.iter_mut().zip(row) {
            *w = (*w).max(c.chars().count());
        }
    }
    let line = |row: &[String]| {
        let mut s = String::new();
        for (i, (c, w)) in row.iter().zip(&widths).enumerate() {
            if i == 0 {
                s.push_str(&format!("{c:<w$}"));
            } else {
                s.push_str(&format!("  {c:>w$}"));
            }
        }
        s.trim_end().to_string() + "\n"
    };
    let mut out = line(&header);
    for row in &cells {
        out.push_str(&line(row));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Kind;

    const DAY: i64 = 86_400;
    const NOW: i64 = 1_796_601_600;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(NOW).unwrap()
    }

    fn settings() -> Settings {
        Settings {
            protect: vec![],
            min_keep: 0,
            untagged_older_than: Duration::from_secs(7 * 86_400),
            untagged_sized: true,
        }
    }

    /// (tag, age in days, blobs with sizes)
    type TagSpec<'a> = (&'a str, i64, &'a [(&'a str, u64)]);

    /// An image whose tags each have a manifest with the given blobs.
    fn image(name: &str, tags: &[TagSpec]) -> ImageUsage {
        let mut img = ImageUsage {
            name: name.into(),
            tags: Vec::new(),
            untagged: Vec::new(),
            manifests: HashMap::new(),
        };
        for (tag, days, blobs) in tags {
            let digest = format!("m:{name}:{tag}");
            img.tags.push(Tag {
                name: tag.to_string(),
                digest: digest.clone(),
                kind: Kind::Image {
                    created: Some(OffsetDateTime::from_unix_timestamp(NOW - days * DAY).unwrap()),
                },
            });
            img.manifests.insert(
                digest,
                blobs.iter().map(|(b, s)| (b.to_string(), *s)).collect(),
            );
        }
        img
    }

    fn row<'a>(rows: &'a [Row], namespace: &str) -> &'a Row {
        rows.iter().find(|r| r.namespace == namespace).unwrap()
    }

    #[test]
    fn splits_names_at_slash_and_dot() {
        assert_eq!(
            prefixes("com.example/app"),
            ["com", "com.example", "com.example/app"]
        );
        assert_eq!(prefixes("app"), ["app"]);
    }

    #[test]
    fn parses_scenarios() {
        let s = parse_scenario("keep-last=5,older-than=30d").unwrap();
        assert_eq!(s.label, "keep 5 >30d");
        assert_eq!(s.keep_last, Some(5));
        assert!(parse_scenario("untagged").unwrap().untagged_only());
        assert!(parse_scenario("keep=5").is_err());
        assert!(parse_scenario("keep-last=x").is_err());
        assert_eq!(default_scenarios().len(), 6);
    }

    #[test]
    fn shared_base_layer_is_not_freed_while_used() {
        // Both tags share the 100-byte base; only the old top layer goes.
        let images = vec![image(
            "a.app",
            &[
                ("new", 1, &[("base", 100), ("top2", 10)]),
                ("old", 50, &[("base", 100), ("top1", 7)]),
            ],
        )];
        let scenarios = vec![parse_scenario("keep-last=1").unwrap()];
        let rows = compute(&images, &scenarios, &settings(), now(), Some(2), None);
        let r = row(&rows, "a.app");
        assert_eq!(r.bytes, 117);
        assert_eq!(r.freed, [Some(7)]);
    }

    #[test]
    fn layers_shared_across_namespaces_get_their_own_row() {
        let images = vec![
            image("a.x", &[("t", 1, &[("base", 100), ("ax", 1)])]),
            image("b.y", &[("t", 1, &[("base", 100), ("by", 2)])]),
        ];
        let scenarios = vec![parse_scenario("keep-last=0").unwrap()];
        let rows = compute(&images, &scenarios, &settings(), now(), Some(1), None);
        assert_eq!(row(&rows, "a").bytes, 1);
        assert_eq!(row(&rows, "b").bytes, 2);
        let shared = rows.iter().find(|r| r.kind == RowKind::Shared).unwrap();
        assert_eq!(shared.bytes, 100);
        // Everything goes: the base is freed too, and counted as shared.
        assert_eq!(shared.freed, [Some(100)]);
        let total = rows.last().unwrap();
        assert_eq!((total.bytes, total.freed[0]), (103, Some(103)));
    }

    #[test]
    fn tree_sums_and_collapses_single_child_chains() {
        let images = vec![
            image("com.ex.vmp.app1", &[("t", 1, &[("base", 100), ("a1", 1)])]),
            image("com.ex.vmp.app2", &[("t", 1, &[("base", 100), ("a2", 2)])]),
        ];
        let rows = compute(&images, &[], &settings(), now(), None, None);
        let labels: Vec<(String, usize, u64)> = rows
            .iter()
            .filter(|r| r.kind == RowKind::Namespace)
            .map(|r| (r.label.clone(), r.indent, r.bytes))
            .collect();
        assert_eq!(
            labels,
            [
                ("com.ex.vmp".to_string(), 0, 103),
                ("app2".to_string(), 1, 2),
                ("app1".to_string(), 1, 1),
            ]
        );
    }

    #[test]
    fn untagged_column_is_unknown_when_not_read() {
        let mut img = image("a", &[("t", 1, &[("x", 1)])]);
        img.untagged.push(Untagged {
            digest: "u".into(),
            is_index: false,
            last_used: None,
        });
        let mut s = settings();
        s.untagged_sized = false;
        let mut repo_blobs = HashMap::new();
        repo_blobs.insert("x".to_string(), 1);
        repo_blobs.insert("orphan".to_string(), 50);
        let rows = compute(
            &[img],
            &default_scenarios(),
            &s,
            now(),
            Some(1),
            Some(&repo_blobs),
        );
        assert_eq!(row(&rows, "a").freed[0], None);
        assert_eq!(row(&rows, "a").untagged, 1);
        let unref = rows
            .iter()
            .find(|r| r.kind == RowKind::Unreferenced)
            .unwrap();
        assert_eq!(unref.bytes, 50);
        assert_eq!(rows.last().unwrap().bytes, 51);
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human(512), "512 B");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }
}
