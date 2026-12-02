use std::path::{Path, PathBuf};

use vsr_core::error::VsrError;

use crate::error::{Error, Result};

pub use vsr_ops::env::{EnvFileReport, EnvTemplateMode};

fn map_ops_error(error: VsrError) -> Error {
    match error {
        VsrError::Io(io) => Error::Io(io),
        VsrError::Config { message, .. } => Error::Config(message),
        other => Error::Config(other.to_string()),
    }
}

pub fn render_env_template_for_mode(
    config_path: Option<&Path>,
    mode: EnvTemplateMode,
) -> Result<String> {
    vsr_ops::env::render_env_template_for_mode(config_path, mode).map_err(map_ops_error)
}

pub fn render_env_template(config_path: Option<&Path>) -> Result<String> {
    vsr_ops::env::render_env_template(config_path).map_err(map_ops_error)
}

pub fn default_env_path(config_path: Option<&Path>) -> Result<PathBuf> {
    vsr_ops::env::default_env_path(config_path).map_err(map_ops_error)
}

// Legacy bootstrap boundary: callers must load environment before starting workers.
#[allow(unsafe_code)]
pub fn load_env_file(path: &Path) -> Result<()> {
    for (key, value) in vsr_ops::env::parse_env_file(path).map_err(map_ops_error)? {
        if std::env::var_os(&key).is_none() {
            unsafe {
                std::env::set_var(key, value);
            }
        }
    }

    Ok(())
}

pub fn write_env_file(
    output_path: Option<&Path>,
    config_path: Option<&Path>,
    backup_existing: bool,
    refuse_existing: bool,
    mode: EnvTemplateMode,
) -> Result<EnvFileReport> {
    vsr_ops::env::write_env_file(
        output_path,
        config_path,
        backup_existing,
        refuse_existing,
        mode,
    )
    .map_err(map_ops_error)
}

/// Generate .env template file
pub fn generate_env_template(
    config_path: Option<&Path>,
    mode: EnvTemplateMode,
) -> Result<EnvFileReport> {
    vsr_ops::env::generate_env_template(config_path, mode).map_err(map_ops_error)
}

#[cfg(test)]
// Legacy environment fixtures; this exception is confined to tests.
#[allow(unsafe_code)]
mod tests {
    use super::{
        EnvTemplateMode, default_env_path, render_env_template, render_env_template_for_mode,
        write_env_file,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fixture_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    fn temp_root(prefix: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time should move forward")
            .as_nanos();
        std::env::temp_dir().join(format!("vsr_env_{prefix}_{stamp}"))
    }

    fn env_lock() -> &'static Mutex<()> {
        crate::test_support::env_lock()
    }

    fn env_line_value<'a>(content: &'a str, key: &str) -> Option<&'a str> {
        content
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key}=")))
    }

    #[test]
    fn rendered_env_template_reflects_service_security_and_turso_vars() {
        let content = render_env_template(Some(&fixture_path("security_api.eon")))
            .expect("security fixture should render");
        assert!(content.contains("DATABASE_URL=sqlite:var/data/security_api.db?mode=rwc"));
        let turso_key =
            env_line_value(&content, "TURSO_ENCRYPTION_KEY").expect("turso key should exist");
        assert_eq!(turso_key.len(), 64);
        assert!(turso_key.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert!(content.contains("# CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000"));
        assert!(content.contains("# TRUSTED_PROXIES=127.0.0.1,::1"));
        assert!(content.contains("APP_LOG=debug,sqlx=warn"));
    }

    #[test]
    fn rendered_env_template_reflects_turso_encryption_var() {
        let content = render_env_template(Some(&fixture_path("turso_local_encrypted_api.eon")))
            .expect("encrypted fixture should render");
        assert!(content.contains("DATABASE_URL=sqlite:var/data/turso_encrypted.db?mode=rwc"));
        let turso_key =
            env_line_value(&content, "TURSO_ENCRYPTION_KEY").expect("turso key should exist");
        assert_eq!(turso_key.len(), 64);
        assert!(turso_key.chars().all(|ch| ch.is_ascii_hexdigit()));
    }

    #[test]
    fn rendered_env_template_includes_auth_email_provider_env_hints() {
        let content = render_env_template(Some(&fixture_path("auth_management_api.eon")))
            .expect("auth management fixture should render");
        assert!(content.contains("RESEND_API_KEY=change-me"));
        assert!(content.contains(
            "# Or mount a secret file and set RESEND_API_KEY_FILE=/run/secrets/RESEND_API_KEY"
        ));
    }

    #[test]
    fn rendered_env_template_includes_explicit_auth_claim_examples() {
        let content = render_env_template(Some(&fixture_path("auth_claims_api.eon")))
            .expect("auth claims fixture should render");
        assert!(content.contains("# ADMIN_TENANT_SCOPE=1"));
        assert!(content.contains("# ADMIN_CLAIM_WORKSPACE_ID=1"));
        assert!(content.contains("# ADMIN_IS_STAFF=true"));
        assert!(content.contains("# ADMIN_PLAN=pro"));
    }

    #[test]
    fn production_env_template_does_not_write_live_secret_values() {
        let content = render_env_template_for_mode(
            Some(&fixture_path("auth_management_api.eon")),
            EnvTemplateMode::Production,
        )
        .expect("production template should render");
        assert!(
            content.contains("# Production mode: this template does not write live secret values.")
        );
        assert!(content.contains("DATABASE_URL=sqlite:var/data/auth_management_api.db?mode=rwc"));
        assert!(content.contains("# JWT_SECRET=change-me"));
        assert!(!content.contains("\nJWT_SECRET="));
        assert!(content.contains("# RESEND_API_KEY=change-me"));
        assert!(!content.contains("\nRESEND_API_KEY="));
    }

    #[test]
    fn default_env_path_uses_service_directory_when_config_is_present() {
        let config = std::env::temp_dir()
            .join("vsr_env_path")
            .join("service")
            .join("api.eon");
        assert_eq!(
            default_env_path(Some(&config)).expect("env path should resolve"),
            config
                .parent()
                .expect("config should have a parent")
                .join(".env")
        );
    }

    #[test]
    fn write_env_file_can_backup_existing_env_in_service_directory() {
        let root = temp_root("write_env");
        fs::create_dir_all(&root).expect("root should exist");
        let config = root.join("api.eon");
        fs::copy(fixture_path("security_api.eon"), &config).expect("fixture should copy");
        let env_path = root.join(".env");
        fs::write(&env_path, "DATABASE_URL=sqlite:old.db\n").expect("existing env should write");

        let report = write_env_file(
            None,
            Some(&config),
            true,
            false,
            EnvTemplateMode::Development,
        )
        .expect("env file should write with backup");
        assert_eq!(report.path, env_path);
        assert_eq!(report.backup_path, Some(root.join(".env.backup")));
        assert!(
            fs::read_to_string(root.join(".env.backup"))
                .expect("backup should read")
                .contains("DATABASE_URL=sqlite:old.db")
        );
        assert!(
            fs::read_to_string(&report.path)
                .expect("env should read")
                .contains("JWT_SECRET=")
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn write_env_file_preserves_existing_secret_values_and_custom_vars() {
        let root = temp_root("preserve_env");
        fs::create_dir_all(&root).expect("root should exist");
        let config = root.join("api.eon");
        fs::copy(fixture_path("turso_local_encrypted_api.eon"), &config)
            .expect("fixture should copy");
        let env_path = root.join(".env");
        fs::write(
            &env_path,
            "DATABASE_URL=sqlite:custom.db?mode=rwc\nJWT_SECRET=preserve-jwt\nTURSO_ENCRYPTION_KEY=preserve-key\nEXTRA_TOKEN=keep-me\n",
        )
        .expect("existing env should write");

        let report = write_env_file(
            None,
            Some(&config),
            true,
            false,
            EnvTemplateMode::Development,
        )
        .expect("env file should preserve existing values");
        let content = fs::read_to_string(&report.path).expect("env should read");

        assert!(report.preserved_jwt_secret);
        assert!(!report.generated_jwt_secret);
        assert_eq!(
            report.preserved_turso_encryption_var.as_deref(),
            Some("TURSO_ENCRYPTION_KEY")
        );
        assert_eq!(report.generated_turso_encryption_var, None);
        assert!(content.contains("DATABASE_URL=sqlite:custom.db?mode=rwc"));
        assert!(content.contains("JWT_SECRET=preserve-jwt"));
        assert!(content.contains("TURSO_ENCRYPTION_KEY=preserve-key"));
        assert!(content.contains("EXTRA_TOKEN=keep-me"));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn write_env_file_preserves_current_env_secret_values_when_creating_new_file() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", "keep-current-jwt");
            std::env::set_var("TURSO_ENCRYPTION_KEY", "keep-current-turso");
        }

        let root = temp_root("preserve_current_env");
        fs::create_dir_all(&root).expect("root should exist");
        let config = root.join("api.eon");
        fs::copy(fixture_path("turso_local_encrypted_api.eon"), &config)
            .expect("fixture should copy");

        let report = write_env_file(
            None,
            Some(&config),
            false,
            false,
            EnvTemplateMode::Development,
        )
        .expect("env file should write");
        let content = fs::read_to_string(root.join(".env")).expect("env file should exist");

        assert!(report.preserved_jwt_secret);
        assert!(!report.generated_jwt_secret);
        assert_eq!(
            report.preserved_turso_encryption_var.as_deref(),
            Some("TURSO_ENCRYPTION_KEY")
        );
        assert_eq!(report.generated_turso_encryption_var, None);
        assert!(content.contains("JWT_SECRET=keep-current-jwt"));
        assert!(content.contains("TURSO_ENCRYPTION_KEY=keep-current-turso"));

        unsafe {
            std::env::remove_var("JWT_SECRET");
            std::env::remove_var("TURSO_ENCRYPTION_KEY");
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn rendered_env_template_prefers_file_hints_for_asymmetric_jwt() {
        let root = temp_root("jwt_asymmetric_env");
        fs::create_dir_all(&root).expect("root should exist");
        let config = root.join("api.eon");
        fs::write(
            &config,
            r#"
            module: "jwt_env_api"
            security: {
                auth: {
                    jwt: {
                        algorithm: EdDSA
                        active_kid: "current"
                        signing_key: { env_or_file: "JWT_SIGNING_KEY" }
                        verification_keys: [
                            { kid: "current", key: { env_or_file: "JWT_VERIFYING_KEY" } }
                        ]
                    }
                }
            }
            resources: [
                {
                    name: "Post"
                    fields: [{ name: "id", type: I64, id: true }]
                }
            ]
            "#,
        )
        .expect("config should write");

        let content = render_env_template(Some(&config)).expect("env template should render");
        assert!(!content.contains("\nJWT_SIGNING_KEY="));
        assert!(content.contains("# JWT_SIGNING_KEY=-----BEGIN PRIVATE KEY-----..."));
        assert!(content.contains(
            "# Prefer a PEM file and set JWT_SIGNING_KEY_FILE=/run/secrets/JWT_SIGNING_KEY"
        ));

        let _ = fs::remove_dir_all(root);
    }
}
