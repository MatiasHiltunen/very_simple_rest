//! Self-signed TLS certificate generation for local development and testing.

use std::fs;
use std::path::{Path, PathBuf};

use rcgen::generate_simple_self_signed;
use vsr_core::error::{VsrError, VsrResult};
use vsr_runtime::tls::{DEFAULT_TLS_CERT_PATH, DEFAULT_TLS_KEY_PATH};

use crate::platform::{resolve_relative_path, set_owner_only_permissions};

/// Result describing a generated self-signed TLS certificate and private key pair.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneratedTlsCertificate {
    /// Filesystem path where the PEM-encoded certificate was written.
    pub cert_path: PathBuf,
    /// Filesystem path where the PEM-encoded private key was written.
    pub key_path: PathBuf,
    /// Subject Alternative Names embedded in the certificate.
    pub hostnames: Vec<String>,
}

/// Generate a self-signed TLS certificate and private key PEM pair on disk.
///
/// Output paths come either from explicit `(cert_path, key_path)` arguments,
/// from the `tls` block of `config_path`, or from the workspace defaults under
/// the current working directory when neither is provided.
pub fn generate_self_signed_certificate(
    config_path: Option<&Path>,
    cert_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
    hosts: &[String],
    force: bool,
) -> VsrResult<GeneratedTlsCertificate> {
    let (cert_path, key_path) = resolve_output_paths(config_path, cert_path, key_path)?;
    ensure_output_available(&cert_path, force)?;
    ensure_output_available(&key_path, force)?;

    let hostnames = if hosts.is_empty() {
        vec![
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
            "::1".to_owned(),
        ]
    } else {
        hosts.to_vec()
    };

    let certified = generate_simple_self_signed(hostnames.clone()).map_err(|error| {
        VsrError::Config {
            message: format!("failed to generate self-signed certificate: {error}"),
            key: Some("tls".to_owned()),
        }
    })?;

    write_pem_file(&cert_path, certified.cert.pem().as_bytes())?;
    write_pem_file(&key_path, certified.signing_key.serialize_pem().as_bytes())?;
    set_owner_only_permissions(&key_path)?;

    Ok(GeneratedTlsCertificate {
        cert_path,
        key_path,
        hostnames,
    })
}

fn resolve_output_paths(
    config_path: Option<&Path>,
    cert_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
) -> VsrResult<(PathBuf, PathBuf)> {
    match (cert_path, key_path) {
        (Some(cert_path), Some(key_path)) => Ok((cert_path, key_path)),
        (Some(_), None) | (None, Some(_)) => Err(VsrError::Config {
            message: "`vsr tls self-signed` requires both --cert-path and --key-path together"
                .to_owned(),
            key: Some("tls".to_owned()),
        }),
        (None, None) => resolve_config_default_paths(config_path),
    }
}

fn resolve_config_default_paths(config_path: Option<&Path>) -> VsrResult<(PathBuf, PathBuf)> {
    let Some(config_path) = config_path else {
        let cwd = std::env::current_dir()?;
        return Ok((
            cwd.join(DEFAULT_TLS_CERT_PATH),
            cwd.join(DEFAULT_TLS_KEY_PATH),
        ));
    };

    let service = vsr_codegen::load_service_from_path(config_path).map_err(|error| {
        VsrError::Config {
            message: format!("failed to load `{}`: {error}", config_path.display()),
            key: Some("config".to_owned()),
        }
    })?;
    if !service.tls.is_enabled() {
        return Err(VsrError::Config {
            message: "service config does not define `tls`; add `tls: {}` or pass --cert-path and --key-path".to_owned(),
            key: Some("tls".to_owned()),
        });
    }

    let base_dir = config_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let cert_path = service
        .tls
        .cert_path
        .as_deref()
        .map(|path| resolve_relative_path(&base_dir, path))
        .ok_or_else(|| VsrError::Config {
            message: "service TLS config is missing tls.cert_path".to_owned(),
            key: Some("tls.cert_path".to_owned()),
        })?;
    let key_path = service
        .tls
        .key_path
        .as_deref()
        .map(|path| resolve_relative_path(&base_dir, path))
        .ok_or_else(|| VsrError::Config {
            message: "service TLS config is missing tls.key_path".to_owned(),
            key: Some("tls.key_path".to_owned()),
        })?;

    Ok((cert_path, key_path))
}

fn ensure_output_available(path: &Path, force: bool) -> VsrResult<()> {
    if path.exists() && !force {
        return Err(VsrError::Config {
            message: format!(
                "refusing to overwrite existing file: {} (pass --force to overwrite)",
                path.display()
            ),
            key: None,
        });
    }
    Ok(())
}

fn write_pem_file(path: &Path, contents: &[u8]) -> VsrResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    Ok(())
}
