//! Integration tests against a real `registry:3` in a throwaway container.
//!
//! Images are pushed straight through the distribution API with a chosen
//! `created` date, so no `docker build` is needed and every case (shared
//! digests, indexes, epoch dates, cosign companions) is exact.
//!
//! Needs a running Docker daemon. Set TAGSWEEP_SKIP_DOCKER_TESTS=1 to skip.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use reqwest::StatusCode;
use reqwest::blocking::Client as Http;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use testcontainers::core::{ExecCommand, IntoContainerPort, WaitFor};
use testcontainers::runners::SyncRunner;
use testcontainers::{Container, GenericImage, ImageExt};

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
// `htpasswd -Bbn tester s3cret`
const HTPASSWD: &str = "tester:$2y$05$fA70iD7CVU3nHhIJyuXM6uPUgDmOcEIzkwPJW/LLSncfjot.GpxBC\n";

fn skip() -> bool {
    std::env::var_os("TAGSWEEP_SKIP_DOCKER_TESTS").is_some()
}

struct Registry {
    container: Container<GenericImage>,
    host: String,
    http: Http,
    auth: Option<(&'static str, &'static str)>,
}

enum Mode {
    Open,
    Auth,
    NoDelete,
}

impl Registry {
    fn start(mode: Mode) -> Self {
        let mut req = GenericImage::new("registry", "3")
            .with_exposed_port(5000.tcp())
            .with_wait_for(WaitFor::message_on_stderr("listening on"))
            .with_env_var(
                "REGISTRY_STORAGE_DELETE_ENABLED",
                matches!(mode, Mode::NoDelete)
                    .then_some("false")
                    .unwrap_or("true"),
            );
        let mut auth = None;
        if let Mode::Auth = mode {
            req = req
                .with_env_var("REGISTRY_AUTH", "htpasswd")
                .with_env_var("REGISTRY_AUTH_HTPASSWD_REALM", "test")
                .with_env_var("REGISTRY_AUTH_HTPASSWD_PATH", "/auth/htpasswd")
                .with_copy_to("/auth/htpasswd", HTPASSWD.as_bytes().to_vec());
            auth = Some(("tester", "s3cret"));
        }
        let container = req.start().expect("start registry:3 (is Docker running?)");
        let port = container.get_host_port_ipv4(5000).unwrap();
        Registry {
            container,
            host: format!("localhost:{port}"),
            http: Http::new(),
            auth,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.host)
    }

    fn req(&self, method: reqwest::Method, url: &str) -> reqwest::blocking::RequestBuilder {
        let r = self.http.request(method, url);
        match self.auth {
            Some((u, p)) => r.basic_auth(u, Some(p)),
            None => r,
        }
    }

    fn put_blob(&self, repo: &str, data: &[u8]) -> (String, usize) {
        let hex: String = Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let digest = format!("sha256:{hex}");
        let resp = self
            .req(
                reqwest::Method::POST,
                &self.url(&format!("/v2/{repo}/blobs/uploads/")),
            )
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let loc = resp.headers()["location"].to_str().unwrap().to_string();
        let loc = if loc.starts_with('/') {
            self.url(&loc)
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
                &self.url(&format!("/v2/{repo}/manifests/{reference}")),
            )
            .header("content-type", media_type)
            .body(body.to_vec())
            .send()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED, "{:?}", resp.text());
        resp.headers()["docker-content-digest"]
            .to_str()
            .unwrap()
            .to_string()
    }

    /// Pushes a single-platform image; returns (manifest digest, manifest body, layer digest).
    fn image(&self, repo: &str, tag: &str, created: Option<&str>) -> (String, Vec<u8>, String) {
        let mut config = json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": []},
            "config": {"Labels": {"tag": tag}},
        });
        if let Some(c) = created {
            config["created"] = json!(c);
        }
        let (cfg_digest, cfg_size) = self.put_blob(repo, config.to_string().as_bytes());
        let (layer_digest, layer_size) = self.put_blob(repo, format!("layer of {tag}").as_bytes());
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": cfg_digest, "size": cfg_size},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                        "digest": layer_digest, "size": layer_size}],
        });
        let body = serde_json::to_vec(&manifest).unwrap();
        let digest = self.put_manifest(repo, tag, OCI_MANIFEST, &body);
        (digest, body, layer_digest)
    }

    fn retag(&self, repo: &str, tag: &str, body: &[u8]) {
        self.put_manifest(repo, tag, OCI_MANIFEST, body);
    }

    /// Pushes an index with one platform image and one buildx-style
    /// attestation entry (platform unknown/unknown) listed first.
    fn index(&self, repo: &str, tag: &str, created: &str) -> String {
        let (child, child_body, _) = self.image(repo, &format!("{tag}-amd64"), Some(created));
        let (att, att_body, _) = self.image(repo, &format!("{tag}-att"), None);
        let index = json!({
            "schemaVersion": 2,
            "mediaType": OCI_INDEX,
            "manifests": [
                {"mediaType": OCI_MANIFEST, "digest": att, "size": att_body.len(),
                 "platform": {"architecture": "unknown", "os": "unknown"}},
                {"mediaType": OCI_MANIFEST, "digest": child, "size": child_body.len(),
                 "platform": {"architecture": "amd64", "os": "linux"}},
            ],
        });
        // The children stay tagged as `<tag>-amd64`/`<tag>-att`; callers
        // protect them so they do not take part in the scenario.
        self.put_manifest(repo, tag, OCI_INDEX, &serde_json::to_vec(&index).unwrap())
    }

    fn tags(&self, repo: &str) -> Vec<String> {
        let v: Value = self
            .req(
                reqwest::Method::GET,
                &self.url(&format!("/v2/{repo}/tags/list")),
            )
            .send()
            .unwrap()
            .json()
            .unwrap();
        let mut tags: Vec<String> = v["tags"]
            .as_array()
            .map(|a| a.iter().map(|t| t.as_str().unwrap().to_string()).collect())
            .unwrap_or_default();
        tags.sort();
        tags
    }

    fn exec(&self, cmd: &[&str]) -> String {
        let mut res = self
            .container
            .exec(ExecCommand::new(cmd.iter().copied()))
            .unwrap();
        String::from_utf8(res.stdout_to_vec().unwrap()).unwrap()
    }

    fn blob_on_disk(&self, digest: &str) -> bool {
        let hex = digest.trim_start_matches("sha256:");
        let path = format!(
            "/var/lib/registry/docker/registry/v2/blobs/sha256/{}/{hex}/data",
            &hex[..2]
        );
        self.exec(&[
            "sh",
            "-c",
            &format!("test -f {path} && echo yes || echo no"),
        ])
        .trim()
            == "yes"
    }
}

fn days_ago(days: i64) -> String {
    let t = time::OffsetDateTime::now_utc() - time::Duration::days(days);
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn tagsweep(args: &[&str], password: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tagsweep"));
    cmd.args(args)
        .env_remove("TAGSWEEP_PASSWORD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(p) = password {
        cmd.env("TAGSWEEP_PASSWORD", p);
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"").unwrap();
    child.wait_with_output().unwrap()
}

fn text(out: &[u8]) -> String {
    String::from_utf8_lossy(out).into_owned()
}

#[test]
fn full_scenario_dry_run_delete_and_gc() {
    if skip() {
        return;
    }
    let reg = Registry::start(Mode::Open);
    let repo = "team/app";

    let (a1, _, a1_layer) = reg.image(repo, "a1", Some(&days_ago(50)));
    let (_, a2_body, _) = reg.image(repo, "a2", Some(&days_ago(40)));
    let (_, _, a3_layer) = reg.image(repo, "a3", Some(&days_ago(30)));
    reg.image(repo, "a4", Some(&days_ago(20)));
    let (_, a5_body, a5_layer) = reg.image(repo, "a5", Some(&days_ago(10)));
    reg.retag(repo, "latest", &a5_body);
    reg.retag(repo, "stable", &a2_body);
    reg.image(repo, "v1.0.0", Some(&days_ago(100)));
    reg.image(repo, "repro", Some("1970-01-01T00:00:00Z"));
    reg.index(repo, "multi", &days_ago(60));

    let a1_hex = a1.trim_start_matches("sha256:");
    let sig = format!("sha256-{a1_hex}.sig");
    reg.image(repo, &sig, None);
    let orphan = format!("sha256-{}.sig", "f".repeat(64));
    reg.image(repo, &orphan, None);

    let before = reg.tags(repo);

    let target = format!("{}/{repo}", reg.host);
    let rules = [
        "--plain-http",
        "--keep-last",
        "2",
        "--protect",
        "^v",
        "--protect",
        "^(latest|stable)$",
        "--protect",
        "^multi-",
    ];

    // Dry run: plan only, nothing changes.
    let mut args = vec![target.as_str()];
    args.extend(rules);
    let out = tagsweep(&args, None);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("to delete (dry run"), "{stdout}");
    assert!(text(&out.stderr).contains("repro has no usable creation date"));
    assert_eq!(reg.tags(repo), before);

    // Real run.
    args.extend(["--delete", "--json"]);
    let out = tagsweep(&args, None);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let action = |tag: &str| -> (String, String) {
        let t = report[0]["tags"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["tag"] == tag)
            .unwrap_or_else(|| panic!("{tag} missing from report"));
        (
            t["action"].as_str().unwrap().into(),
            t["reason"].as_str().unwrap().into(),
        )
    };
    assert_eq!(action("a5"), ("keep".into(), "newest".into()));
    assert_eq!(action("a4"), ("keep".into(), "newest".into()));
    assert_eq!(action("a3"), ("deleted".into(), "expired".into()));
    assert_eq!(action("a2"), ("keep".into(), "shared_digest".into()));
    assert_eq!(action("a1"), ("deleted".into(), "expired".into()));
    assert_eq!(action("multi"), ("deleted".into(), "expired".into()));
    assert_eq!(action("repro"), ("keep".into(), "unknown_age".into()));
    assert_eq!(action(&sig), ("deleted".into(), "subject_deleted".into()));
    assert_eq!(action(&orphan), ("deleted".into(), "orphaned".into()));

    let mut expected = vec![
        "a2",
        "a4",
        "a5",
        "latest",
        "multi-amd64",
        "multi-att",
        "repro",
        "stable",
        "v1.0.0",
    ];
    expected.sort();
    assert_eq!(reg.tags(repo), expected);

    // Garbage collection frees exactly the deleted images' blobs.
    assert!(reg.blob_on_disk(&a1_layer));
    reg.exec(&[
        "registry",
        "garbage-collect",
        "--delete-untagged",
        "/etc/distribution/config.yml",
    ]);
    assert!(!reg.blob_on_disk(&a1_layer));
    assert!(!reg.blob_on_disk(&a3_layer));
    assert!(reg.blob_on_disk(&a5_layer));
}

#[test]
fn basic_auth() {
    if skip() {
        return;
    }
    let reg = Registry::start(Mode::Auth);
    reg.image("app", "old", Some(&days_ago(10)));
    reg.image("app", "new", Some(&days_ago(1)));
    let target = format!("{}/app", reg.host);
    let base = ["--plain-http", "--keep-last", "1", "--delete"];

    let mut args = vec![target.as_str()];
    args.extend(base);
    let out = tagsweep(&args, None);
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("authentication required"),
        "{}",
        text(&out.stderr)
    );

    args.extend(["--username", "tester"]);
    let out = tagsweep(&args, Some("wrong"));
    assert!(
        text(&out.stderr).contains("credentials rejected"),
        "{}",
        text(&out.stderr)
    );

    let out = tagsweep(&args, Some("s3cret"));
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(reg.tags("app"), ["new"]);
}

#[test]
fn registry_without_delete_explains_itself() {
    if skip() {
        return;
    }
    let reg = Registry::start(Mode::NoDelete);
    reg.image("app", "old", Some(&days_ago(10)));
    reg.image("app", "new", Some(&days_ago(1)));
    let target = format!("{}/app", reg.host);
    let out = tagsweep(
        &[&target, "--plain-http", "--keep-last", "1", "--delete"],
        None,
    );
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("REGISTRY_STORAGE_DELETE_ENABLED=true"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn library_reads_dates_through_an_index() {
    if skip() {
        return;
    }
    use tagsweep::registry::{Client, TlsOptions};
    let reg = Registry::start(Mode::Open);
    let created = "2025-03-04T05:06:07Z";
    let digest = reg.index("app", "multi", created);
    let tls = TlsOptions {
        plain_http: true,
        insecure: false,
        ca_cert_pem: None,
    };
    let client = Client::new(&reg.host, &tls, None).unwrap();
    let got = client.created("app", &digest).unwrap().created.unwrap();
    assert_eq!(got.unix_timestamp(), 1_741_064_767);
}

#[test]
fn usage_counts_shared_layers_once() {
    if skip() {
        return;
    }
    let reg = Registry::start(Mode::Open);
    let config_size = |body: &[u8]| -> u64 {
        let v: Value = serde_json::from_slice(body).unwrap();
        v["config"]["size"].as_u64().unwrap()
    };
    // The layer of a tag is `layer of <tag>`, so `v1` in both repositories
    // shares one layer blob across the two namespaces.
    let (_, web_v1, _) = reg.image("acme.web/app", "v1", Some(&days_ago(60)));
    let (_, web_v2, _) = reg.image("acme.web/app", "v2", Some(&days_ago(1)));
    let (_, api_v1, _) = reg.image("acme.api/app", "v1", Some(&days_ago(50)));
    let layer = |tag: &str| format!("layer of {tag}").len() as u64;

    let out = tagsweep(
        &[
            "usage",
            &reg.host,
            "--plain-http",
            "--depth",
            "2",
            "--scenario",
            "keep-last=1",
            "--json",
        ],
        None,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rows = v["rows"].as_array().unwrap();
    let row = |kind: &str, ns: &str| {
        rows.iter()
            .find(|r| r["kind"] == kind && r["namespace"] == ns)
            .unwrap_or_else(|| panic!("no row {kind} {ns}: {rows:?}"))
    };

    let web = row("namespace", "acme.web");
    assert_eq!(
        web["bytes"],
        config_size(&web_v1) + config_size(&web_v2) + layer("v2")
    );
    // Deleting web's v1 frees only its config: the layer is still used by api.
    assert_eq!(web["freed"][0], config_size(&web_v1));
    assert_eq!(web["tags"], 2);
    assert_eq!(row("namespace", "acme.api")["bytes"], config_size(&api_v1));
    assert_eq!(row("shared", "")["bytes"], layer("v1"));
    assert!(v.get("nexus").is_none());

    // The table renders, as a tree without --depth.
    let out = tagsweep(&["usage", &reg.host, "--plain-http"], None);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let table = text(&out.stdout);
    assert!(table.starts_with("NAMESPACE"), "{table}");
    assert!(
        table.contains("\n  web/app") || table.contains("\n  web"),
        "{table}"
    );
}
