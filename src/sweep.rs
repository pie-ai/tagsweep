//! Reads a repository into `policy::Tag`s and carries out a decided plan.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::policy::{Decision, Kind, Tag, companion_subject};
use crate::registry::{Client, Result};

/// A repository's tags and the digests their indexes refer to.
pub struct Collected {
    pub tags: Vec<Tag>,
    /// Children of tagged indexes: untagged, but in use.
    pub children: HashSet<String>,
    /// Blobs of every tagged digest, companions included; only with `blobs`.
    pub blobs: HashMap<String, Vec<(String, u64)>>,
}

/// Reads every tag with its digest, and the creation date of every distinct
/// image digest. Companion subjects that are not tagged are looked up, so a
/// signature of an untagged child manifest is not mistaken for an orphan.
/// With `existing` (the digests Nexus lists) they are not requested at all:
/// a request would refresh their `lastDownloaded`.
pub fn collect(
    client: &Client,
    repo: &str,
    jobs: usize,
    existing: Option<&HashSet<String>>,
    blobs: bool,
) -> Result<Collected> {
    let names = client.tags(repo)?;
    let digests = par_map(&names, jobs, |name| client.digest(repo, name));

    let mut tagged = Vec::new();
    for (name, digest) in names.into_iter().zip(digests) {
        // A tag deleted between listing and lookup is simply gone.
        if let Some(digest) = digest? {
            tagged.push((name, digest));
        }
    }

    let image_digests: Vec<String> = tagged
        .iter()
        .filter(|(name, _)| companion_subject(name).is_none())
        .map(|(_, d)| d.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // Sizing needs the companions' blobs too; dating needs only images.
    let inspected: Vec<String> = if blobs {
        tagged
            .iter()
            .map(|(_, d)| d.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    } else {
        image_digests.clone()
    };
    let mut infos: HashMap<String, _> = inspected
        .iter()
        .cloned()
        .zip(par_map(&inspected, jobs, |d| {
            client.inspect(repo, d, blobs)
        }))
        .map(|(d, c)| c.map(|c| (d, c)))
        .collect::<Result<_>>()?;
    let children: HashSet<String> = infos
        .values()
        .flat_map(|i| i.children.iter().cloned())
        .collect();
    let blob_map: HashMap<String, Vec<(String, u64)>> = infos
        .iter_mut()
        .map(|(d, i)| (d.clone(), std::mem::take(&mut i.blobs)))
        .collect();

    let known: HashSet<&String> = image_digests.iter().collect();
    let untagged_subjects: Vec<String> = tagged
        .iter()
        .filter_map(|(name, _)| companion_subject(name))
        .filter(|s| !known.contains(s))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let exists: HashMap<String, bool> = match existing {
        Some(listed) => untagged_subjects
            .iter()
            .map(|s| (s.clone(), listed.contains(s)))
            .collect(),
        None => untagged_subjects
            .iter()
            .cloned()
            .zip(par_map(&untagged_subjects, jobs, |s| {
                client.digest(repo, s)
            }))
            .map(|(s, d)| d.map(|d| (s, d.is_some())))
            .collect::<Result<_>>()?,
    };

    let tags = tagged
        .into_iter()
        .map(|(name, digest)| {
            let kind = match companion_subject(&name) {
                Some(subject) => Kind::Companion {
                    subject_exists: known.contains(&subject) || exists[&subject],
                    subject,
                },
                None => Kind::Image {
                    created: infos[&digest].created,
                },
            };
            Tag { name, digest, kind }
        })
        .collect();
    Ok(Collected {
        tags,
        children,
        blobs: if blobs { blob_map } else { HashMap::new() },
    })
}

/// Deletes every digest marked for deletion, once each and sequentially.
/// Returns the digests that failed, with their error.
pub fn execute(client: &Client, repo: &str, plan: &[Decision]) -> Vec<(String, String)> {
    let digests: BTreeSet<&str> = plan
        .iter()
        .filter(|d| d.delete)
        .map(|d| d.digest.as_str())
        .collect();
    digests
        .into_iter()
        .filter_map(|digest| {
            client
                .delete(repo, digest)
                .err()
                .map(|e| (digest.to_string(), e.to_string()))
        })
        .collect()
}

/// Applies `f` to every item on up to `jobs` threads, keeping the order.
pub fn par_map<T: Sync, R: Send>(items: &[T], jobs: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<R>>> = Mutex::new(items.iter().map(|_| None).collect());
    thread::scope(|scope| {
        for _ in 0..jobs.clamp(1, items.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    let r = f(item);
                    results.lock().expect("no worker panicked")[i] = Some(r);
                }
            });
        }
    });
    results
        .into_inner()
        .expect("no worker panicked")
        .into_iter()
        .map(|r| r.expect("every index was processed"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::par_map;

    #[test]
    fn par_map_keeps_order() {
        let items: Vec<u32> = (0..100).collect();
        assert_eq!(
            par_map(&items, 7, |x| x * 2),
            items.iter().map(|x| x * 2).collect::<Vec<_>>()
        );
        assert!(par_map(&[] as &[u32], 4, |x| *x).is_empty());
    }
}
