//! Integration test against Nexus Repository OSS 3.70.4 in a throwaway
//! container: a tag pushed over leaves an untagged manifest, which tagsweep
//! lists through the REST API and deletes with --untagged.
//!
//! 3.70.4 is the last release that runs without accepting an EULA. Nexus
//! takes a minute or two to start. Needs a running Docker daemon; set
//! TAGSWEEP_SKIP_DOCKER_TESTS=1 to skip.

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use reqwest::blocking::Client as Http;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use testcontainers::core::{ExecCommand, IntoContainerPort, WaitFor};
use testcontainers::runners::SyncRunner;
use testcontainers::{Container, GenericImage, ImageExt};

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const REPO: &str = "docker-hosted";

struct Nexus {
    _container: Container<GenericImage>,
    /// REST API, e.g. http://127.0.0.1:32768
    rest: String,
    /// Docker connector host, e.g. 127.0.0.1:32769
    registry: String,
    password: String,
    http: Http,
}

fn sha256(data: &[u8]) -> String {
    let hex: String = Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(
            start.elapsed() < Duration::from_secs(240),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_secs(2));
    }
}

impl Nexus {
    fn start() -> Self {
        let container = GenericImage::new("sonatype/nexus3", "3.70.4")
            .with_exposed_port(8081.tcp())
            .with_exposed_port(8082.tcp())
            .with_wait_for(WaitFor::message_on_stdout("Started Sonatype Nexus"))
            .with_startup_timeout(Duration::from_secs(300))
            .start()
            .expect("start sonatype/nexus3 (is Docker running?)");
        let rest = format!(
            "http://127.0.0.1:{}",
            container.get_host_port_ipv4(8081).unwrap()
        );
        let registry = format!("127.0.0.1:{}", container.get_host_port_ipv4(8082).unwrap());
        let mut res = container
            .exec(ExecCommand::new(["cat", "/nexus-data/admin.password"]))
            .unwrap();
        let password = String::from_utf8(res.stdout_to_vec().unwrap()).unwrap();
        let nexus = Nexus {
            _container: container,
            rest,
            registry,
            password: password.trim().to_string(),
            http: Http::new(),
        };
        wait_until("the REST API", || {
            nexus
                .get(&format!("{}/service/rest/v1/status/writable", nexus.rest))
                .is_ok_and(|r| r.status().is_success())
        });
        // A second Docker hosted repository without a connector, so finding
        // the right one is a real choice.
        for (name, connector) in [(REPO, json!(8082)), ("docker-other", Value::Null)] {
            let resp = nexus
                .req(
                    reqwest::Method::POST,
                    &format!("{}/service/rest/v1/repositories/docker/hosted", nexus.rest),
                )
                .json(&json!({
                    "name": name,
                    "online": true,
                    "storage": {"blobStoreName": "default", "strictContentTypeValidation": true,
                                "writePolicy": "ALLOW"},
                    "docker": {"v1Enabled": false, "forceBasicAuth": true, "httpPort": connector},
                }))
                .send()
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED, "{:?}", resp.text());
        }
        wait_until("the Docker connector", || {
            nexus
                .get(&nexus.v2("/"))
                .is_ok_and(|r| r.status().is_success())
        });
        nexus
    }

    fn req(&self, method: reqwest::Method, url: &str) -> reqwest::blocking::RequestBuilder {
        self.http
            .request(method, url)
            .basic_auth("admin", Some(&self.password))
    }

    fn get(&self, url: &str) -> reqwest::Result<reqwest::blocking::Response> {
        self.req(reqwest::Method::GET, url).send()
    }

    fn v2(&self, path: &str) -> String {
        format!("http://{}/v2{path}", self.registry)
    }

    fn put_blob(&self, repo: &str, data: &[u8]) -> (String, usize) {
        let digest = sha256(data);
        let resp = self
            .req(
                reqwest::Method::POST,
                &self.v2(&format!("/{repo}/blobs/uploads/")),
            )
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let loc = resp.headers()["location"].to_str().unwrap().to_string();
        let loc = if loc.starts_with('/') {
            format!("http://{}{loc}", self.registry)
        } else {
            loc
        };
        let sep = if loc.contains('?') { '&' } else { '?' };
        let resp = self
            .req(reqwest::Method::PUT, &format!("{loc}{sep}digest={digest}"))
            .header("content-type", "application/octet-stream")
            .body(data.to_vec())
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED, "{:?}", resp.text());
        (digest, data.len())
    }

    fn put_manifest(&self, repo: &str, reference: &str, media_type: &str, body: &[u8]) -> String {
        let resp = self
            .req(
                reqwest::Method::PUT,
                &self.v2(&format!("/{repo}/manifests/{reference}")),
            )
            .header("content-type", media_type)
            .body(body.to_vec())
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED, "{:?}", resp.text());
        sha256(body)
    }

    /// Image manifest body with a distinct config and layer.
    fn image_body(&self, repo: &str, created: &str) -> Vec<u8> {
        let config = json!({
            "architecture": "amd64", "os": "linux", "created": created,
            "rootfs": {"type": "layers", "diff_ids": []}, "config": {},
        });
        let (config_digest, config_size) =
            self.put_blob(repo, &serde_json::to_vec(&config).unwrap());
        let (layer_digest, layer_size) = self.put_blob(repo, format!("layer {created}").as_bytes());
        serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": config_digest, "size": config_size},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                        "digest": layer_digest, "size": layer_size}],
        }))
        .unwrap()
    }

    fn manifest_status(&self, repo: &str, digest: &str) -> StatusCode {
        self.req(
            reqwest::Method::HEAD,
            &self.v2(&format!("/{repo}/manifests/{digest}")),
        )
        .header("accept", format!("{OCI_MANIFEST}, {OCI_INDEX}"))
        .send()
        .unwrap()
        .status()
    }

    fn tags(&self, repo: &str) -> Vec<String> {
        let v: Value = self
            .get(&self.v2(&format!("/{repo}/tags/list")))
            .unwrap()
            .json()
            .unwrap();
        let mut tags: Vec<String> = v["tags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap().to_string())
            .collect();
        tags.sort();
        tags
    }

    /// `lastDownloaded` of the digest asset, as Nexus reports it.
    fn last_downloaded(&self, repo: &str, digest: &str) -> Value {
        let path = format!("v2/{repo}/manifests/{digest}");
        let mut token: Option<String> = None;
        loop {
            let mut url = format!("{}/service/rest/v1/assets?repository={REPO}", self.rest);
            if let Some(t) = &token {
                url.push_str(&format!("&continuationToken={t}"));
            }
            let page: Value = self.get(&url).unwrap().json().unwrap();
            if let Some(a) = page["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|a| a["path"] == path)
            {
                return a["lastDownloaded"].clone();
            }
            match page["continuationToken"].as_str() {
                Some(t) => token = Some(t.to_string()),
                None => panic!("{path} not listed"),
            }
        }
    }

    fn tagsweep(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_tagsweep"))
            .args(args)
            .args(["--plain-http", "-u", "admin"])
            .env("TAGSWEEP_PASSWORD", &self.password)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    }
}

fn rows(out: &Output) -> Vec<Value> {
    assert!(
        out.status.success(),
        "tagsweep failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .flat_map(|repo| repo["tags"].as_array().unwrap().clone())
        .collect()
}

fn untagged(rows: &[Value]) -> Vec<(String, String)> {
    rows.iter()
        .filter(|r| r["tag"].is_null())
        .map(|r| {
            (
                r["digest"].as_str().unwrap().to_string(),
                r["reason"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn untagged_manifests_on_nexus() {
    if std::env::var_os("TAGSWEEP_SKIP_DOCKER_TESTS").is_some() {
        return;
    }
    let nx = Nexus::start();

    // `c1` and `latest` are pushed, then pushed over with a rebuild of the
    // same commit: the first manifest is left untagged.
    let old = nx.image_body("app", "2026-11-01T10:00:00Z");
    let old_digest = nx.put_manifest("app", "c1", OCI_MANIFEST, &old);
    nx.put_manifest("app", "latest", OCI_MANIFEST, &old);
    let new = nx.image_body("app", "2026-11-02T10:00:00Z");
    let new_digest = nx.put_manifest("app", "c1", OCI_MANIFEST, &new);
    nx.put_manifest("app", "latest", OCI_MANIFEST, &new);
    assert_eq!(nx.manifest_status("app", &old_digest), StatusCode::OK);

    // A tagged index: its platform manifests exist only by digest, but are
    // in use and must not count as untagged.
    let mut children = Vec::new();
    for arch in ["amd64", "arm64"] {
        let body = nx.image_body("multi", &format!("2026-11-03T10:00:00Z{arch}"));
        children.push((
            nx.put_manifest("multi", &sha256(&body), OCI_MANIFEST, &body),
            body.len(),
            arch,
        ));
    }
    let index = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "manifests": children.iter().map(|(d, size, arch)| json!({
            "mediaType": OCI_MANIFEST, "digest": d, "size": size,
            "platform": {"architecture": arch, "os": "linux"},
        })).collect::<Vec<_>>(),
    });
    nx.put_manifest(
        "multi",
        "v1",
        OCI_INDEX,
        &serde_json::to_vec(&index).unwrap(),
    );

    // Repository discovery goes through the search index, which lags.
    wait_until("the search index", || {
        let url = format!(
            "{}/service/rest/v1/search?repository={REPO}&format=docker&name=app",
            nx.rest
        );
        nx.get(&url)
            .ok()
            .and_then(|r| r.json::<Value>().ok())
            .is_some_and(|v| !v["items"].as_array().unwrap().is_empty())
    });

    let app = format!("{}/app", nx.registry);
    let multi = format!("{}/multi", nx.registry);
    let base = ["--keep-last", "5", "--json"];

    // The connector port has no REST API: warn, carry on with tags only.
    let out = nx.tagsweep(&[&base[..], &[&app]].concat());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("untagged manifests cannot be listed"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(untagged(&rows(&out)).is_empty());

    // With the REST URL the repository is found and the old manifest listed —
    // without touching it through the registry API.
    let before = nx.last_downloaded("app", &old_digest);
    let out = nx.tagsweep(&[&base[..], &[&app, &multi, "--nexus-url", &nx.rest]].concat());
    assert_eq!(
        untagged(&rows(&out)),
        [(old_digest.clone(), "untagged_not_requested".to_string())]
    );
    assert_eq!(nx.last_downloaded("app", &old_digest), before);

    // --untagged keeps it during the grace period.
    let out = nx.tagsweep(&[&base[..], &[&app, "--nexus-url", &nx.rest, "--untagged"]].concat());
    assert_eq!(
        untagged(&rows(&out)),
        [(old_digest.clone(), "untagged_recent".to_string())]
    );

    // After it, it is deleted; tags and the index children stay.
    let out = nx.tagsweep(
        &[
            &base[..],
            &[
                &app,
                &multi,
                "--nexus-url",
                &nx.rest,
                "--nexus-repository",
                REPO,
                "--untagged",
                "--untagged-older-than",
                "0s",
                "--delete",
            ],
        ]
        .concat(),
    );
    let deleted: Vec<String> = rows(&out)
        .iter()
        .filter(|r| r["action"] == "deleted")
        .map(|r| r["digest"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(deleted, std::slice::from_ref(&old_digest));
    assert_eq!(
        nx.manifest_status("app", &old_digest),
        StatusCode::NOT_FOUND
    );
    assert_eq!(nx.manifest_status("app", &new_digest), StatusCode::OK);
    assert_eq!(nx.tags("app"), ["c1", "latest"]);
    for (child, _, _) in &children {
        assert_eq!(nx.manifest_status("multi", child), StatusCode::OK);
    }

    // A wrong explicit repository is an error, not a silent fallback.
    let out = nx.tagsweep(
        &[
            &base[..],
            &[&app, "--nexus-url", &nx.rest, "--nexus-repository", "nope"],
        ]
        .concat(),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no Docker hosted repository `nope`"));

    // usage: a fresh overwrite leaves an untagged manifest, which is counted
    // but not read — its grace period must not restart.
    let rebuilt = nx.image_body("app", "2026-11-05T10:00:00Z");
    let untagged_digest = new_digest.clone();
    nx.put_manifest("app", "c1", OCI_MANIFEST, &rebuilt);
    nx.put_manifest("app", "latest", OCI_MANIFEST, &rebuilt);
    let before = nx.last_downloaded("app", &untagged_digest);
    let usage = |extra: &[&str]| -> Value {
        let out = nx.tagsweep(
            &[
                &["usage", &nx.registry, "--nexus-url", &nx.rest, "--json"][..],
                extra,
            ]
            .concat(),
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let find = |v: &Value, kind: &str, ns: &str| -> Value {
        v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["kind"] == kind && r["namespace"] == ns)
            .cloned()
            .unwrap_or(Value::Null)
    };
    let unread = usage(&[]);
    assert_eq!(nx.last_downloaded("app", &untagged_digest), before);
    assert_eq!(find(&unread, "namespace", "app")["untagged"], 1);
    assert_eq!(find(&unread, "namespace", "app")["freed"][0], Value::Null);
    assert!(find(&unread, "unreferenced", "")["bytes"].as_u64().unwrap() > 0);
    assert_eq!(unread["nexus"]["repository"], REPO);

    // Within the grace period nothing is freed; after it, the manifest's blobs are.
    let read = usage(&["--read-untagged"]);
    assert_eq!(find(&read, "namespace", "app")["freed"][0], 0);
    let read = usage(&["--read-untagged", "--untagged-older-than", "0s"]);
    let app_unread = find(&unread, "namespace", "app")["bytes"].as_u64().unwrap();
    let app_read = find(&read, "namespace", "app")["bytes"].as_u64().unwrap();
    assert!(app_read > app_unread, "{app_read} <= {app_unread}");
    assert!(
        find(&read, "namespace", "app")["freed"][0]
            .as_u64()
            .unwrap()
            > 0
    );
}
