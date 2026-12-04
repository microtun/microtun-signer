use std::{path::PathBuf, process::Command};

use axum::{Router, http::StatusCode, routing::get};

const PUBLIC_PEM: &str = include_str!("fixtures/fingerprint-public.pem");
const EXPECTED: &str = "d56a3b6ab835fb083b367dc141d79d8c19c5a58979ade1f63780c328e8dc18c5";

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_microtun-signer"));
    command
        .env_remove("MICROTUN_SIGNER_URL")
        .env_remove("MICROTUN_SIGNER_KEY_ID")
        .env_remove("MICROTUN_SIGNER_LOCAL_DIR");
    command
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn pem_is_offline_and_overrides_signer_environment_defaults() {
    for file in ["fingerprint-public.pem", "fingerprint-cert.pem"] {
        let output = cli()
            .env("MICROTUN_SIGNER_URL", "not a URL")
            .env("MICROTUN_SIGNER_KEY_ID", "unused")
            .args(["fingerprint", "--pem"])
            .arg(fixture(file))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, format!("{EXPECTED}\n").as_bytes());
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn invalid_sources_fail_without_printing_a_fingerprint() {
    for args in [
        vec!["fingerprint"],
        vec!["fingerprint", "--key-id", "test"],
        vec!["fingerprint", "--pem", "missing.pem"],
        vec!["fingerprint", "--pem", "missing.pem", "--key-id", "test"],
        vec![
            "fingerprint",
            "--url",
            "http://localhost",
            "--key-id",
            "a/b",
        ],
    ] {
        let output = cli().args(args).output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_fingerprint_reuses_public_key_endpoint_and_errors() {
    let app = Router::new()
        .route("/prefix/v1/public-key/test", get(|| async { PUBLIC_PEM }))
        .route(
            "/prefix/v1/public-key/locked",
            get(|| async { (StatusCode::LOCKED, "locked") }),
        )
        .route(
            "/prefix/v1/public-key/malformed",
            get(|| async { "-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----\n" }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let output = cli()
        .env("MICROTUN_SIGNER_URL", &url)
        .env("MICROTUN_SIGNER_KEY_ID", "test")
        .arg("fingerprint")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, format!("{EXPECTED}\n").as_bytes());
    assert!(output.stderr.is_empty());

    for id in ["locked", "unknown", "malformed"] {
        let output = cli()
            .args(["fingerprint", "--url", &url, "--key-id", id])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty());
    }
    server.abort();
}

#[test]
fn local_store_and_exported_public_pem_match() {
    struct TempStore(PathBuf);
    impl Drop for TempStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let store = TempStore(std::env::temp_dir().join(format!("fingerprint-{}", ulid::Ulid::new())));
    let url = format!("local:{}", store.0.display());
    let output = cli()
        .args([
            "local",
            "init",
            "--url",
            &url,
            "--key-id",
            "test",
            "--algorithm",
            "p256",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let from_store = cli()
        .args(["fingerprint", "--url", &url, "--key-id", "test"])
        .output()
        .unwrap();
    let from_file = cli()
        .args(["fingerprint", "--pem"])
        .arg(store.0.join("test.pub.pem"))
        .output()
        .unwrap();
    assert!(from_store.status.success(), "{from_store:?}");
    assert!(from_file.status.success(), "{from_file:?}");
    assert_eq!(from_store.stdout, from_file.stdout);
    assert_eq!(from_store.stdout.len(), 65);
}
