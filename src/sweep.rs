//! Reads a repository into `policy::Tag`s and carries out a decided plan.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::policy::{Decision, Kind, Tag, companion_subject};
use crate::registry::{Client, Result};

/// Reads every tag with its digest, and the creation date of every distinct
/// image digest. Companion subjects that are not tagged are looked up, so a
/// signature of an untagged child manifest is not mistaken for an orphan.
pub fn collect(client: &Client, repo: &str, jobs: usize) -> Result<Vec<Tag>> {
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
    let created: HashMap<String, _> = image_digests
        .iter()
        .cloned()
        .zip(par_map(&image_digests, jobs, |d| client.created(repo, d)))
        .map(|(d, c)| c.map(|c| (d, c)))
        .collect::<Result<_>>()?;

    let known: HashSet<&String> = image_digests.iter().collect();
    let untagged_subjects: Vec<String> = tagged
        .iter()
        .filter_map(|(name, _)| companion_subject(name))
        .filter(|s| !known.contains(s))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let existing: HashMap<String, bool> = untagged_subjects
        .iter()
        .cloned()
        .zip(par_map(&untagged_subjects, jobs, |s| {
            client.digest(repo, s)
        }))
        .map(|(s, d)| d.map(|d| (s, d.is_some())))
        .collect::<Result<_>>()?;

    Ok(tagged
        .into_iter()
        .map(|(name, digest)| {
            let kind = match companion_subject(&name) {
                Some(subject) => Kind::Companion {
                    subject_exists: known.contains(&subject) || existing[&subject],
                    subject,
                },
                None => Kind::Image {
                    created: created[&digest],
                },
            };
            Tag { name, digest, kind }
        })
        .collect())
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
fn par_map<T: Sync, R: Send>(items: &[T], jobs: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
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
