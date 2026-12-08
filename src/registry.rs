//! Minimal client for the OCI distribution API v2 as served by CNCF
//! distribution and Nexus: list tags, resolve digests, read the image creation
//! date and delete manifests.

use std::fmt;
use std::time::Duration;

use reqwest::blocking::{Client as Http, RequestBuilder, Response};
use reqwest::header::{ACCEPT, LINK};
use reqwest::{Certificate, StatusCode};
use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Every manifest type a tag can point to. Without an explicit Accept the
/// registry would answer with a converted or legacy representation, and its
/// digest would not be the one to delete.
const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<reqwest::Error> for Error {
    fn from(err: reqwest::Error) -> Self {
        // reqwest's own message omits the cause chain, which is where TLS and
        // connection errors actually say what went wrong.
        let mut msg = err.to_string();
        let mut source = std::error::Error::source(&err);
        while let Some(cause) = source {
            msg.push_str(": ");
            msg.push_str(&cause.to_string());
            source = cause.source();
        }
        Error(msg)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// A repository reference split into registry host and path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    pub host: String,
    pub path: String,
}

impl Repository {
    /// Parses `host[:port]/path`. The first component must look like a host
    /// (contain `.` or `:`, or be `localhost`) — there is no default registry,
    /// because Docker Hub is not a supported target.
    pub fn parse(reference: &str) -> Result<Self> {
        let (host, path) = reference.split_once('/').ok_or_else(|| {
            Error(format!(
                "{reference}: expected host[:port]/repository, e.g. registry.example.org/team/app"
            ))
        })?;
        if !(host.contains('.') || host.contains(':') || host == "localhost") {
            return Err(Error(format!(
                "{reference}: `{host}` is not a registry host; write host[:port]/repository"
            )));
        }
        if path.contains('@')
            || path
                .rsplit('/')
                .next()
                .is_some_and(|last| last.contains(':'))
        {
            return Err(Error(format!(
                "{reference}: give the repository without tag or digest"
            )));
        }
        if path.is_empty() {
            return Err(Error(format!("{reference}: repository path is empty")));
        }
        Ok(Repository {
            host: host.to_string(),
            path: path.to_string(),
        })
    }
}

pub struct TlsOptions {
    pub plain_http: bool,
    pub insecure: bool,
    pub ca_cert_pem: Option<Vec<u8>>,
}

pub struct Client {
    http: Http,
    base: String,
    auth: Option<(String, String)>,
}

#[derive(Deserialize)]
struct Manifest {
    config: Option<Descriptor>,
    layers: Option<Vec<Descriptor>>,
    manifests: Option<Vec<IndexEntry>>,
}

impl Manifest {
    fn blobs(&self) -> impl Iterator<Item = (String, u64)> + '_ {
        self.config
            .iter()
            .chain(self.layers.iter().flatten())
            .map(|d| (d.digest.clone(), d.size))
    }
}

#[derive(Deserialize)]
struct Descriptor {
    digest: String,
    #[serde(default)]
    size: u64,
}

#[derive(Deserialize)]
struct IndexEntry {
    digest: String,
    platform: Option<Platform>,
}

#[derive(Deserialize)]
struct Platform {
    os: String,
}

#[derive(Deserialize)]
struct ImageConfig {
    created: Option<String>,
}

/// What a manifest digest tells about its image.
#[derive(Debug, Default)]
pub struct ManifestInfo {
    /// `created` of the image config; for an index, of its first platform image.
    pub created: Option<OffsetDateTime>,
    /// Digests an index refers to; empty for a plain image manifest.
    pub children: Vec<String>,
    /// Config and layer blobs with their sizes, of every platform image for
    /// an index. Only filled by `inspect(…, true)`.
    pub blobs: Vec<(String, u64)>,
}

impl Client {
    pub fn new(host: &str, tls: &TlsOptions, auth: Option<(String, String)>) -> Result<Self> {
        let mut builder = Http::builder()
            .user_agent(concat!("tagsweep/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(60))
            .danger_accept_invalid_certs(tls.insecure);
        if let Some(pem) = &tls.ca_cert_pem {
            for cert in Certificate::from_pem_bundle(pem)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        let scheme = if tls.plain_http { "http" } else { "https" };
        Ok(Client {
            http: builder.build()?,
            base: format!("{scheme}://{host}"),
            auth,
        })
    }

    fn with_auth(&self, req: RequestBuilder) -> RequestBuilder {
        match &self.auth {
            Some((user, pass)) => req.basic_auth(user, Some(pass)),
            None => req,
        }
    }

    fn send(&self, req: RequestBuilder) -> Result<Response> {
        let resp = self.with_auth(req).send()?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            let token_auth = resp
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.to_ascii_lowercase().starts_with("bearer"));
            return Err(Error(if token_auth {
                format!(
                    "{}: registry uses token auth, which tagsweep does not support",
                    resp.url()
                )
            } else if self.auth.is_none() {
                format!(
                    "{}: authentication required (--username, TAGSWEEP_PASSWORD)",
                    resp.url()
                )
            } else {
                format!("{}: credentials rejected", resp.url())
            }));
        }
        Ok(resp)
    }

    /// `<scheme>://<host>` of the registry.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// The `Server` header of `/v2/`, e.g. `Nexus/3.70.4-02 (OSS)`. `None` on
    /// any error: this only feeds a guess.
    pub fn server(&self) -> Option<String> {
        let resp = self
            .send(self.http.get(format!("{}/v2/", self.base)))
            .ok()?;
        resp.headers()
            .get(reqwest::header::SERVER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }

    /// GET an absolute URL with the registry's credentials and TLS settings,
    /// e.g. the Nexus REST API. Fails on any non-success status.
    pub fn get_url(&self, url: &str) -> Result<Response> {
        checked(self.send(self.http.get(url))?)
    }

    /// All tags of a repository.
    pub fn tags(&self, repo: &str) -> Result<Vec<String>> {
        self.paged(&format!("{}/v2/{repo}/tags/list", self.base), "tags")
            .map_err(|e| match e {
                Paged::NotFound => Error(format!("{repo}: repository not found")),
                Paged::Other(e) => e,
            })
    }

    /// All repositories of the registry (`/v2/_catalog`).
    pub fn catalog(&self) -> Result<Vec<String>> {
        self.paged(&format!("{}/v2/_catalog?n=1000", self.base), "repositories")
            .map_err(|e| match e {
                Paged::NotFound => Error(format!("{}: the registry has no catalog", self.base)),
                Paged::Other(e) => e,
            })
    }

    /// A string list under `key`, following `Link: <…>; rel="next"`.
    fn paged(&self, first: &str, key: &str) -> std::result::Result<Vec<String>, Paged> {
        let mut url = first.to_string();
        let mut all = Vec::new();
        loop {
            let resp = self.send(self.http.get(&url))?;
            if resp.status() == StatusCode::NOT_FOUND {
                return Err(Paged::NotFound);
            }
            let resp = checked(resp)?;
            let next = resp
                .headers()
                .get(LINK)
                .and_then(|v| v.to_str().ok())
                .and_then(next_link);
            let page: serde_json::Value = resp.json().map_err(Error::from)?;
            all.extend(
                page[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(str::to_string)),
            );
            match next {
                Some(path) if path.starts_with('/') => url = format!("{}{path}", self.base),
                Some(abs) => url = abs,
                None => break,
            }
        }
        Ok(all)
    }

    /// Digest a tag or digest reference resolves to; `None` if it does not exist.
    pub fn digest(&self, repo: &str, reference: &str) -> Result<Option<String>> {
        let url = format!("{}/v2/{repo}/manifests/{reference}", self.base);
        let resp = self.send(self.http.head(&url).header(ACCEPT, MANIFEST_TYPES))?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resp = checked(resp)?;
        let digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| Error(format!("{url}: no Docker-Content-Digest header")))?;
        Ok(Some(digest.to_string()))
    }

    /// The `created` date of the image a manifest digest describes, and the
    /// children if it is an index. For an index, the first real platform image
    /// is dated. `created` is `None` when the date is missing or unparsable.
    pub fn created(&self, repo: &str, digest: &str) -> Result<ManifestInfo> {
        self.inspect(repo, digest, false)
    }

    /// Like `created`, and with `blobs` also every config and layer blob —
    /// which for an index means reading every child.
    pub fn inspect(&self, repo: &str, digest: &str, blobs: bool) -> Result<ManifestInfo> {
        let mut manifest = self.manifest(repo, digest)?;
        let mut info = ManifestInfo::default();
        if let Some(entries) = manifest.manifests.take() {
            info.children = entries.iter().map(|e| e.digest.clone()).collect();
            // buildx attestation manifests are listed with platform unknown/unknown.
            let real = |e: &IndexEntry| e.platform.as_ref().is_none_or(|p| p.os != "unknown");
            let mut dated = None;
            if blobs {
                for entry in &entries {
                    let child = self.manifest(repo, &entry.digest)?;
                    info.blobs.extend(child.blobs());
                    if dated.is_none() && real(entry) {
                        dated = Some(child);
                    }
                }
            } else if let Some(entry) = entries.iter().find(|e| real(e)) {
                dated = Some(self.manifest(repo, &entry.digest)?);
            }
            let Some(child) = dated else {
                return Ok(info);
            };
            manifest = child;
        } else if blobs {
            info.blobs.extend(manifest.blobs());
        }
        let Some(config) = manifest.config else {
            return Ok(info);
        };
        let url = format!("{}/v2/{repo}/blobs/{}", self.base, config.digest);
        let config: ImageConfig = checked(self.send(self.http.get(&url))?)?.json()?;
        info.created = config
            .created
            .and_then(|c| OffsetDateTime::parse(&c, &Rfc3339).ok());
        Ok(info)
    }

    fn manifest(&self, repo: &str, digest: &str) -> Result<Manifest> {
        let url = format!("{}/v2/{repo}/manifests/{digest}", self.base);
        let resp = self.send(self.http.get(&url).header(ACCEPT, MANIFEST_TYPES))?;
        Ok(checked(resp)?.json()?)
    }

    pub fn delete(&self, repo: &str, digest: &str) -> Result<()> {
        let url = format!("{}/v2/{repo}/manifests/{digest}", self.base);
        let resp = self.send(self.http.delete(&url))?;
        match resp.status() {
            s if s.is_success() => Ok(()),
            // Already gone, e.g. deleted by a concurrent run: the goal is reached.
            StatusCode::NOT_FOUND => Ok(()),
            StatusCode::METHOD_NOT_ALLOWED => Err(Error(format!(
                "{repo}: the registry refuses deletes; start it with \
                 REGISTRY_STORAGE_DELETE_ENABLED=true"
            ))),
            _ => checked(resp).map(|_| ()),
        }
    }
}

enum Paged {
    NotFound,
    Other(Error),
}

impl From<Error> for Paged {
    fn from(e: Error) -> Self {
        Paged::Other(e)
    }
}

fn checked(resp: Response) -> Result<Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let url = resp.url().clone();
    // An HTML error page (proxies, Nexus on a connector port) says nothing
    // the status does not; registry errors are JSON and worth showing.
    let html = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("html"));
    let body = if html {
        String::new()
    } else {
        resp.text().unwrap_or_default()
    };
    let body = body.trim();
    Err(Error(if body.is_empty() {
        format!("{url}: {status}")
    } else {
        format!("{url}: {status}: {body}")
    }))
}

/// Extracts the target of `rel="next"` from a Link header.
fn next_link(header: &str) -> Option<String> {
    header.split(',').find_map(|part| {
        let (target, params) = part.split_once(';')?;
        params
            .split(';')
            .any(|p| p.trim().replace(' ', "") == "rel=\"next\"")
            .then(|| {
                target
                    .trim()
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .to_string()
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_repositories() {
        let r = Repository::parse("registry.example.org:5000/team/app").unwrap();
        assert_eq!(r.host, "registry.example.org:5000");
        assert_eq!(r.path, "team/app");
        assert_eq!(Repository::parse("localhost/app").unwrap().path, "app");
        assert!(Repository::parse("team/app").is_err());
        assert!(Repository::parse("app").is_err());
        assert!(Repository::parse("localhost:5000/app:latest").is_err());
        assert!(Repository::parse("localhost:5000/app@sha256:00").is_err());
        assert!(Repository::parse("localhost:5000/").is_err());
    }

    #[test]
    fn follows_next_links() {
        assert_eq!(
            next_link(r#"</v2/app/tags/list?last=b&n=2>; rel="next""#).as_deref(),
            Some("/v2/app/tags/list?last=b&n=2")
        );
        assert_eq!(next_link(r#"</x>; rel="prev""#), None);
    }
}
