//! Live container integration tests for S3 (MinIO) and SFTP (`SystemSshTransport`).
//! Run explicitly with `--ignored` once the target container env vars are set.

use std::path::PathBuf;

use kista_backend::conformance::run_conformance_suite;
use kista_backend::s3::{S3Backend, S3Config};
use kista_backend::sftp::{SftpBackend, SftpConfig, SystemSshTransport};

#[test]
#[ignore]
fn live_s3_minio_conformance() {
    let endpoint = std::env::var("KISTA_TEST_S3_ENDPOINT").expect("KISTA_TEST_S3_ENDPOINT");
    let bucket = std::env::var("KISTA_TEST_S3_BUCKET").expect("KISTA_TEST_S3_BUCKET");
    let access_key = std::env::var("KISTA_TEST_S3_ACCESS_KEY").expect("KISTA_TEST_S3_ACCESS_KEY");
    let secret_key = std::env::var("KISTA_TEST_S3_SECRET_KEY").expect("KISTA_TEST_S3_SECRET_KEY");
    let region = std::env::var("KISTA_TEST_S3_REGION").unwrap_or_else(|_| "us-east-1".to_string());
    let prefix = std::env::var("KISTA_TEST_S3_PREFIX").unwrap_or_else(|_| "ci-test".to_string());

    let backend = S3Backend::new(S3Config {
        endpoint,
        bucket,
        region,
        prefix,
        path_style: true,
        access_key,
        secret_key,
        session_token: None,
        allow_insecure_http: true,
        ..Default::default()
    })
    .expect("construct S3Backend");

    run_conformance_suite(&backend);
}

#[test]
#[ignore]
fn live_sftp_ssh_conformance() {
    let host = std::env::var("KISTA_TEST_SFTP_HOST").expect("KISTA_TEST_SFTP_HOST");
    let port: u16 = std::env::var("KISTA_TEST_SFTP_PORT")
        .expect("KISTA_TEST_SFTP_PORT")
        .parse()
        .expect("valid port");
    let user = std::env::var("KISTA_TEST_SFTP_USER").expect("KISTA_TEST_SFTP_USER");
    let remote_root = std::env::var("KISTA_TEST_SFTP_ROOT").expect("KISTA_TEST_SFTP_ROOT");
    let known_hosts_path =
        PathBuf::from(std::env::var("KISTA_TEST_SFTP_KNOWN_HOSTS").expect("known_hosts path"));
    let identity_file =
        PathBuf::from(std::env::var("KISTA_TEST_SFTP_IDENTITY").expect("identity path"));

    let cfg = SftpConfig {
        host,
        port,
        user,
        remote_root: remote_root.clone(),
        known_hosts_path,
        identity_file: Some(identity_file),
        keepalive_secs: 15,
    };
    let transport = SystemSshTransport::new(cfg);
    let backend = SftpBackend::new(remote_root, transport);

    run_conformance_suite(&backend);
}
