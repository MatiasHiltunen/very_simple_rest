use std::path::{Path, PathBuf};

use colored::Colorize;
use vsr_core::error::VsrError;

use crate::error::{Error, Result};

pub fn generate_self_signed_certificate(
    config_path: Option<&Path>,
    cert_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
    hosts: &[String],
    force: bool,
) -> Result<(PathBuf, PathBuf)> {
    let generated = vsr_ops::tls::generate_self_signed_certificate(
        config_path,
        cert_path,
        key_path,
        hosts,
        force,
    )
    .map_err(map_ops_error)?;

    println!(
        "{} {}",
        "Generated TLS certificate:".green().bold(),
        generated.cert_path.display()
    );
    println!(
        "{} {}",
        "Generated TLS private key:".green().bold(),
        generated.key_path.display()
    );
    println!(
        "{} {}",
        "Certificate SANs:".green().bold(),
        generated.hostnames.join(", ")
    );

    Ok((generated.cert_path, generated.key_path))
}

pub fn doctor_tls(input: &Path) -> Result<()> {
    let service = rest_macro_core::compiler::load_service_from_path(input)
        .map_err(|error| Error::Config(error.to_string()))?;

    if !service.tls.is_enabled() {
        println!(
            "{} TLS is not enabled in {}",
            "TLS doctor:".yellow().bold(),
            input.display()
        );
        return Ok(());
    }

    let base_dir = input.parent().unwrap_or_else(|| Path::new("."));
    let paths = rest_macro_core::tls::resolve_tls_paths(&service.tls, base_dir)
        .map_err(Error::Io)?;
    rest_macro_core::tls::load_rustls_server_config(&service.tls, base_dir)
        .map_err(Error::Io)?;

    println!(
        "{} TLS certificate and private key loaded successfully",
        "TLS doctor OK:".green().bold()
    );
    println!("  cert: {}", paths.cert_path.display());
    println!("  key:  {}", paths.key_path.display());
    Ok(())
}

fn map_ops_error(error: VsrError) -> Error {
    match error {
        VsrError::Io(io) => Error::Io(io),
        VsrError::Config { message, .. } => Error::Config(message),
        other => Error::Config(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{doctor_tls, generate_self_signed_certificate};
    use rest_macro_core::compiler;

    fn test_root(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        std::env::temp_dir().join(format!("{name}_{stamp}"))
    }

    #[test]
    fn self_signed_certificate_generation_uses_service_tls_defaults() {
        let root = test_root("vsr_tls_command");
        fs::create_dir_all(&root).expect("test root should exist");
        let config_path = root.join("service.eon");
        fs::write(
            &config_path,
            r#"
            module: "tls_service"
            tls: {}
            resources: [
                {
                    name: "Note"
                    fields: [{ name: "id", type: I64 }]
                }
            ]
            "#,
        )
        .expect("config should write");

        let (cert_path, key_path) = generate_self_signed_certificate(
            Some(&config_path),
            None,
            None,
            &["localhost".to_owned()],
            false,
        )
        .expect("cert generation should succeed");

        assert!(cert_path.exists());
        assert!(key_path.exists());
        assert!(
            fs::read_to_string(&cert_path)
                .expect("cert should read")
                .contains("BEGIN CERTIFICATE")
        );
        assert!(
            fs::read_to_string(&key_path)
                .expect("key should read")
                .contains("BEGIN PRIVATE KEY")
        );

        let service =
            compiler::load_service_from_path(&config_path).expect("service config should reload");
        rest_macro_core::tls::load_rustls_server_config(&service.tls, &root)
            .expect("generated PEM files should load into rustls");
    }

    #[test]
    fn self_signed_certificate_generation_rejects_missing_tls_config_defaults() {
        let root = test_root("vsr_tls_missing_config");
        fs::create_dir_all(&root).expect("test root should exist");
        let config_path = root.join("service.eon");
        fs::write(
            &config_path,
            r#"
            module: "plain_service"
            resources: [
                {
                    name: "Note"
                    fields: [{ name: "id", type: I64 }]
                }
            ]
            "#,
        )
        .expect("config should write");

        let error = generate_self_signed_certificate(Some(&config_path), None, None, &[], false)
            .expect_err("missing tls config should fail");
        assert!(error.to_string().contains("does not define `tls`"));
        doctor_tls(&config_path).expect("doctor_tls should succeed when TLS is disabled");
    }

    #[test]
    fn doctor_tls_validates_configured_certificate_and_reports_missing_files() {
        let root = test_root("vsr_tls_doctor");
        fs::create_dir_all(&root).expect("test root should exist");
        let config_path = root.join("service.eon");
        fs::write(
            &config_path,
            r#"
            module: "tls_doctor_service"
            tls: {}
            resources: [
                {
                    name: "Note"
                    fields: [{ name: "id", type: I64 }]
                }
            ]
            "#,
        )
        .expect("config should write");

        assert!(
            doctor_tls(&config_path).is_err(),
            "missing cert/key should fail TLS doctor"
        );

        generate_self_signed_certificate(
            Some(&config_path),
            None,
            None,
            &["localhost".to_owned()],
            false,
        )
        .expect("cert generation should succeed");

        doctor_tls(&config_path).expect("valid generated cert/key should pass TLS doctor");
    }
}
