//! Nexus Repository support: finding the untagged manifests a Docker hosted
//! repository keeps after a tag was pushed over.
//!
//! Nexus stores every manifest twice, as `v2/<image>/manifests/<tag>` and as
//! `v2/<image>/manifests/sha256:<hex>`. Pushing a tag again replaces the first
//! and leaves the old digest asset behind, still pullable by digest but absent
//! from `tags/list`. Only the REST asset listing shows it. Deleting it works
//! through the ordinary registry API.
//!
//! Nothing here touches a manifest through the registry API: every such read
//! sets `lastDownloaded`, which is what the grace period is measured by.

use std::collections::{HashMap, HashSet};

use reqwest::Url;
use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::policy::Untagged;
use crate::registry::{Client, Error, Result};

/// Where the REST API and the Docker hosted repository are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    /// e.g. `https://nexus.example.org`
    pub base: String,
    /// Nexus repository name, e.g. `docker-hosted`
    pub repository: String,
}

/// Whether a registry's `Server` header names Nexus.
pub fn is_nexus_server(server: &str) -> bool {
    server.starts_with("Nexus/")
}

#[derive(Deserialize)]
struct Repo {
    name: String,
    format: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct Page<T> {
    items: Vec<T>,
    #[serde(rename = "continuationToken")]
    continuation_token: Option<String>,
}

#[derive(Deserialize)]
struct Asset {
    path: String,
    #[serde(rename = "contentType", default)]
    content_type: String,
    #[serde(rename = "lastModified")]
    last_modified: Option<String>,
    #[serde(rename = "lastDownloaded")]
    last_downloaded: Option<String>,
    #[serde(rename = "fileSize", default)]
    file_size: u64,
}

/// What one pass over a repository's assets yields.
#[derive(Default)]
pub struct Scan {
    /// Digest-addressed manifests per wanted image — tagged ones included;
    /// the caller subtracts those.
    pub manifests: HashMap<String, Vec<Untagged>>,
    /// Size of every blob in the repository (blobs are not per image).
    pub blobs: HashMap<String, u64>,
    /// Size of all assets: blobs, manifests, tag entries.
    pub total_bytes: u64,
}

fn url(base: &str, path: &str, params: &[(&str, &str)]) -> Result<String> {
    let full = format!("{base}{path}");
    let parsed = if params.is_empty() {
        Url::parse(&full)
    } else {
        Url::parse_with_params(&full, params)
    };
    parsed
        .map(String::from)
        .map_err(|e| Error(format!("{base}{path}: {e}")))
}

/// Finds the REST API and the repository holding `image`. Given values are
/// checked, missing ones are looked up. The error says which step failed.
pub fn locate(
    client: &Client,
    base: Option<&str>,
    repository: Option<&str>,
    image: &str,
) -> Result<Location> {
    let base = base
        .unwrap_or(client.base())
        .trim_end_matches('/')
        .to_string();
    client
        .get_url(&url(&base, "/service/rest/v1/status", &[])?)
        .map_err(|e| Error(format!("no Nexus REST API at {base} ({e})")))?;

    if let Some(name) = repository {
        let path = format!("/service/rest/v1/repositories/docker/hosted/{name}");
        client.get_url(&url(&base, &path, &[])?).map_err(|e| {
            Error(format!(
                "no Docker hosted repository `{name}` at {base} ({e})"
            ))
        })?;
        return Ok(Location {
            base,
            repository: name.to_string(),
        });
    }

    let repos: Vec<Repo> = client
        .get_url(&url(&base, "/service/rest/v1/repositories", &[])?)?
        .json()?;
    let mut holding = Vec::new();
    for repo in repos
        .iter()
        .filter(|r| r.format == "docker" && r.kind == "hosted")
    {
        let search = url(
            &base,
            "/service/rest/v1/search",
            &[
                ("repository", &repo.name),
                ("format", "docker"),
                ("name", image),
            ],
        )?;
        let page: Page<serde_json::Value> = client.get_url(&search)?.json()?;
        if !page.items.is_empty() {
            holding.push(repo.name.clone());
        }
    }
    match holding.as_slice() {
        [one] => Ok(Location {
            base,
            repository: one.clone(),
        }),
        [] => Err(Error(format!(
            "no Docker hosted repository at {base} contains `{image}`"
        ))),
        many => Err(Error(format!(
            "`{image}` is in several Docker hosted repositories at {base}: {}",
            many.join(", ")
        ))),
    }
}

fn timestamp(value: Option<&str>) -> Option<OffsetDateTime> {
    value.and_then(|v| OffsetDateTime::parse(v, &Rfc3339).ok())
}

/// Reads the whole repository in one pass: the digest-addressed manifests of
/// `images` and the size of every blob. The REST API pages ten assets at a
/// time, so a large repository takes a while; progress goes to stderr.
pub fn scan(client: &Client, location: &Location, images: &[&str]) -> Result<Scan> {
    let wanted: HashSet<&str> = images.iter().copied().collect();
    let mut result = Scan {
        manifests: images.iter().map(|i| (i.to_string(), Vec::new())).collect(),
        ..Scan::default()
    };
    let mut token: Option<String> = None;
    let (mut seen, mut report_at) = (0usize, 1000usize);
    loop {
        let mut params = vec![("repository", location.repository.as_str())];
        if let Some(t) = &token {
            params.push(("continuationToken", t));
        }
        let page: Page<Asset> = client
            .get_url(&url(&location.base, "/service/rest/v1/assets", &params)?)?
            .json()?;
        seen += page.items.len();
        for asset in page.items {
            result.total_bytes += asset.file_size;
            if let Some(blob) = asset.path.strip_prefix("v2/-/blobs/") {
                result.blobs.insert(blob.to_string(), asset.file_size);
                continue;
            }
            let Some((image, reference)) = asset
                .path
                .strip_prefix("v2/")
                .and_then(|p| p.rsplit_once("/manifests/"))
            else {
                continue;
            };
            if !reference.starts_with("sha256:") || !wanted.contains(image) {
                continue;
            }
            let last_used = timestamp(asset.last_modified.as_deref())
                .max(timestamp(asset.last_downloaded.as_deref()));
            result
                .manifests
                .get_mut(image)
                .expect("wanted images are prefilled")
                .push(Untagged {
                    digest: reference.to_string(),
                    is_index: asset.content_type.contains("index")
                        || asset.content_type.contains("manifest.list"),
                    last_used,
                });
        }
        if seen >= report_at {
            eprintln!("tagsweep: {}: {seen} assets read", location.repository);
            report_at += 1000;
        }
        match page.continuation_token {
            Some(t) => token = Some(t),
            None => break,
        }
    }
    Ok(result)
}

#[derive(Deserialize)]
struct HostedRepo {
    storage: Storage,
}

#[derive(Deserialize)]
struct Storage {
    #[serde(rename = "blobStoreName")]
    blob_store_name: String,
}

#[derive(Deserialize)]
struct BlobStore {
    name: String,
    #[serde(rename = "totalSizeInBytes", default)]
    total_size_in_bytes: u64,
}

/// Name and size on disk of the repository's blob store. Needs rights most
/// CI users lack, so callers treat an error as "not shown".
pub fn blob_store(client: &Client, location: &Location) -> Result<(String, u64)> {
    let path = format!(
        "/service/rest/v1/repositories/docker/hosted/{}",
        location.repository
    );
    let repo: HostedRepo = client.get_url(&url(&location.base, &path, &[])?)?.json()?;
    let stores: Vec<BlobStore> = client
        .get_url(&url(&location.base, "/service/rest/v1/blobstores", &[])?)?
        .json()?;
    stores
        .into_iter()
        .find(|s| s.name == repo.storage.blob_store_name)
        .map(|s| (s.name, s.total_size_in_bytes))
        .ok_or_else(|| {
            Error(format!(
                "blob store {} not listed",
                repo.storage.blob_store_name
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_nexus() {
        assert!(is_nexus_server("Nexus/3.70.4-02 (OSS)"));
        assert!(!is_nexus_server("nginx"));
    }

    #[test]
    fn timestamps_with_offset_and_millis() {
        let t = timestamp(Some("2026-12-08T12:35:40.066+00:00")).unwrap();
        assert_eq!(t.unix_timestamp(), 1_796_733_340);
        assert_eq!(timestamp(Some("garbage")), None);
    }
}
