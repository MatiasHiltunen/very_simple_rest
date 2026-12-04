//! Environment file template generation, secret-preserving updates, and parsing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use rand::distr::{Alphanumeric, SampleString};
use rand::{RngExt, rng};
use vsr_codegen::default_service_database_url;
use vsr_core::error::{VsrError, VsrResult};
use vsr_runtime::auth::settings::{
    AuthClaimMapping, AuthClaimType, AuthEmailProvider, AuthJwtAlgorithm,
    auth_jwt_signing_secret_ref,
};
use vsr_runtime::config_secret::SecretRef;
use vsr_runtime::database::{DEFAULT_TURSO_LOCAL_ENCRYPTION_KEY_ENV, DatabaseEngine};
use vsr_runtime::security::DEFAULT_ANON_CLIENT_KEY_ENV;

use crate::platform::absolutize_path;

/// Controls whether generated `.env` templates include random local development secrets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvTemplateMode {
    /// Emit generated development secrets for local workflows.
    Development,
    /// Never write live secrets; emit secret-manager / `*_FILE` placeholders only.
    Production,
}

impl EnvTemplateMode {
    /// Returns `true` when this mode emits generated live secret values.
    pub fn writes_live_secrets(self) -> bool {
        matches!(self, Self::Development)
    }
}

/// Summary returned after writing or updating a `.env` file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnvFileReport {
    /// Absolute path of the written environment file.
    pub path: PathBuf,
    /// Optional backup file created prior to overwriting an existing file.
    pub backup_path: Option<PathBuf>,
    /// Local Turso encryption key environment variable generated, if any.
    pub generated_turso_encryption_var: Option<String>,
    /// Local Turso encryption key environment variable preserved from prior state, if any.
    pub preserved_turso_encryption_var: Option<String>,
    /// Whether a new `JWT_SECRET` (or custom signing secret) was generated.
    pub generated_jwt_secret: bool,
    /// Whether an existing signing secret value was preserved.
    pub preserved_jwt_secret: bool,
    /// Template mode used when writing the file.
    pub mode: EnvTemplateMode,
}

struct EnvTemplateConfig {
    database_url: String,
    anon_key_var: String,
    jwt_secret_var: Option<String>,
    jwt_algorithm: Option<AuthJwtAlgorithm>,
    turso_encryption_var: Option<String>,
    auth_email_env_var: Option<String>,
    auth_email_env_comment: Option<String>,
    admin_claim_examples: Vec<AdminClaimEnvExample>,
    cors_origins_var: Option<String>,
    trusted_proxies_var: Option<String>,
    log_filter_env: String,
    log_default_filter: String,
    bind_addr: String,
    tls_cert_path_env: Option<String>,
    tls_key_path_env: Option<String>,
    tls_cert_path: Option<String>,
    tls_key_path: Option<String>,
}

struct AdminClaimEnvExample {
    env_var: String,
    example_value: String,
    comment: String,
}

fn generate_random_secret(length: usize) -> String {
    let mut random = rng();
    Alphanumeric.sample_string(&mut random, length)
}

fn generate_random_hex(bytes_len: usize) -> String {
    let mut random = rng();
    let mut output = String::with_capacity(bytes_len * 2);
    for _ in 0..(bytes_len * 2) {
        let value = random.random_range(0_u8..16_u8);
        let _ = write!(&mut output, "{value:x}");
    }
    output
}

fn env_template_config(config_path: Option<&Path>) -> VsrResult<EnvTemplateConfig> {
    let Some(path) = config_path else {
        return Ok(EnvTemplateConfig {
            database_url: "sqlite:var/data/app.db?mode=rwc".to_owned(),
            anon_key_var: DEFAULT_ANON_CLIENT_KEY_ENV.to_owned(),
            jwt_secret_var: Some("JWT_SECRET".to_owned()),
            jwt_algorithm: Some(AuthJwtAlgorithm::Hs256),
            turso_encryption_var: None,
            auth_email_env_var: None,
            auth_email_env_comment: None,
            admin_claim_examples: Vec::new(),
            cors_origins_var: None,
            trusted_proxies_var: None,
            log_filter_env: "RUST_LOG".to_owned(),
            log_default_filter: "info".to_owned(),
            bind_addr: "127.0.0.1:8080".to_owned(),
            tls_cert_path_env: None,
            tls_key_path_env: None,
            tls_cert_path: None,
            tls_key_path: None,
        });
    };

    let service = vsr_codegen::load_service_from_path(path).map_err(|error| VsrError::Config {
        message: error.to_string(),
        key: Some("config".to_owned()),
    })?;
    let jwt_secret_var = auth_jwt_signing_secret_ref(&service.security.auth)
        .and_then(SecretRef::env_binding_name)
        .map(str::to_owned);
    let jwt_algorithm = service.security.auth.jwt.as_ref().map(|jwt| jwt.algorithm);
    let turso_encryption_var = match &service.database.engine {
        DatabaseEngine::TursoLocal(engine) => engine
            .encryption_key
            .as_ref()
            .and_then(SecretRef::env_binding_name)
            .map(str::to_owned),
        DatabaseEngine::Sqlx => None,
    };
    let (auth_email_env_var, auth_email_env_comment) = match service.security.auth.email.as_ref() {
        Some(email) => match &email.provider {
            AuthEmailProvider::Resend { api_key, .. } => (
                api_key.env_binding_name().map(str::to_owned),
                Some("Built-in auth email delivery via Resend".to_owned()),
            ),
            AuthEmailProvider::Smtp { connection_url } => (
                connection_url.env_binding_name().map(str::to_owned),
                Some("Built-in auth email delivery via SMTP/lettre".to_owned()),
            ),
        },
        None => (None, None),
    };
    let admin_claim_examples = configured_admin_claim_env_examples(&service.security.auth.claims);

    Ok(EnvTemplateConfig {
        database_url: default_service_database_url(&service),
        anon_key_var: DEFAULT_ANON_CLIENT_KEY_ENV.to_owned(),
        jwt_secret_var,
        jwt_algorithm,
        turso_encryption_var,
        auth_email_env_var,
        auth_email_env_comment,
        admin_claim_examples,
        cors_origins_var: service.security.cors.origins_env.clone(),
        trusted_proxies_var: service.security.trusted_proxies.proxies_env.clone(),
        log_filter_env: service.logging.filter_env.clone(),
        log_default_filter: service.logging.default_filter.clone(),
        bind_addr: if service.tls.is_enabled() {
            "127.0.0.1:8443".to_owned()
        } else {
            "127.0.0.1:8080".to_owned()
        },
        tls_cert_path_env: service.tls.cert_path_env.clone(),
        tls_key_path_env: service.tls.key_path_env.clone(),
        tls_cert_path: service.tls.cert_path.clone(),
        tls_key_path: service.tls.key_path.clone(),
    })
}

fn render_secret_binding_comment(output: &mut String, var_name: &str, example: &str) {
    let _ = writeln!(output, "# {var_name}={example}");
    let _ = writeln!(
        output,
        "# Or mount a secret file and set {var_name}_FILE=/run/secrets/{var_name}"
    );
}

#[allow(clippy::too_many_lines)]
fn render_env_template_with_config(config: &EnvTemplateConfig, mode: EnvTemplateMode) -> String {
    let jwt_secret = generate_random_secret(32);
    let mut output = String::new();

    let _ = writeln!(&mut output, "# very_simple_rest API Configuration");
    if mode == EnvTemplateMode::Production {
        let _ = writeln!(
            &mut output,
            "# Production mode: this template does not write live secret values."
        );
        let _ = writeln!(
            &mut output,
            "# Prefer workload identity or a secret manager. Mounted secret files are the next-best option."
        );
    }
    let _ = writeln!(&mut output);
    let _ = writeln!(&mut output, "# Database Configuration");
    let _ = writeln!(
        &mut output,
        "# Override DATABASE_URL only if you need a runtime target different from the service defaults."
    );
    let _ = writeln!(&mut output, "DATABASE_URL={}", config.database_url);
    let _ = writeln!(
        &mut output,
        "# If the runtime database URL contains credentials, prefer DATABASE_URL_FILE=/run/secrets/DATABASE_URL"
    );
    let _ = writeln!(&mut output);

    if let Some(var_name) = &config.turso_encryption_var {
        let heading = if var_name == DEFAULT_TURSO_LOCAL_ENCRYPTION_KEY_ENV {
            "# Local Turso encryption used by the compiled database engine"
        } else {
            "# Local Turso encryption"
        };
        let _ = writeln!(&mut output, "{heading}");
        if mode.writes_live_secrets() {
            let turso_key = generate_random_hex(32);
            let _ = writeln!(&mut output, "{var_name}={turso_key}");
            let _ = writeln!(
                &mut output,
                "# Or mount a secret file and set {var_name}_FILE=/run/secrets/{var_name}"
            );
        } else {
            render_secret_binding_comment(&mut output, var_name, "change-me-64-hex-characters");
        }
        let _ = writeln!(&mut output);
    }

    if let (Some(cert_env), Some(key_env), Some(cert_path), Some(key_path)) = (
        config.tls_cert_path_env.as_deref(),
        config.tls_key_path_env.as_deref(),
        config.tls_cert_path.as_deref(),
        config.tls_key_path.as_deref(),
    ) {
        let _ = writeln!(&mut output, "# TLS (Rustls)");
        let _ = writeln!(
            &mut output,
            "# This service defaults to HTTPS + HTTP/2. Generate local certs with `vsr tls self-signed`."
        );
        let _ = writeln!(&mut output, "# {cert_env}={cert_path}");
        let _ = writeln!(&mut output, "# {key_env}={key_path}");
        let _ = writeln!(&mut output);
    }

    let _ = writeln!(&mut output, "# Authentication");
    let _ = writeln!(
        &mut output,
        "# Optional override for the anonymous client key attached by generated clients"
    );
    let _ = writeln!(
        &mut output,
        "# Leave this unset to use the built-in default key for generated clients."
    );
    render_secret_binding_comment(&mut output, &config.anon_key_var, "change-me");
    let _ = writeln!(&mut output);
    let _ = writeln!(
        &mut output,
        "# Required secret key used for JWT token generation and verification"
    );
    let _ = writeln!(
        &mut output,
        "# IMPORTANT: Changing this will invalidate all existing user tokens"
    );
    let jwt_secret_var = config.jwt_secret_var.as_deref().unwrap_or("JWT_SECRET");
    let symmetric_jwt = config
        .jwt_algorithm
        .unwrap_or(AuthJwtAlgorithm::Hs256)
        .is_symmetric();
    if mode.writes_live_secrets() && symmetric_jwt {
        let _ = writeln!(&mut output, "{jwt_secret_var}={jwt_secret}");
        let _ = writeln!(
            &mut output,
            "# Or mount a secret file and set {jwt_secret_var}_FILE=/run/secrets/{jwt_secret_var}"
        );
    } else if symmetric_jwt {
        render_secret_binding_comment(&mut output, jwt_secret_var, "change-me");
    } else {
        let _ = writeln!(
            &mut output,
            "# Prefer a PEM file and set {jwt_secret_var}_FILE=/run/secrets/{jwt_secret_var}"
        );
        let _ = writeln!(
            &mut output,
            "# {jwt_secret_var}=-----BEGIN PRIVATE KEY-----..."
        );
    }
    let _ = writeln!(&mut output);
    if let Some(var_name) = &config.auth_email_env_var {
        let _ = writeln!(
            &mut output,
            "# {}",
            config
                .auth_email_env_comment
                .as_deref()
                .unwrap_or("Built-in auth email delivery")
        );
        if config
            .auth_email_env_comment
            .as_deref()
            .unwrap_or_default()
            .contains("SMTP")
        {
            render_secret_binding_comment(
                &mut output,
                var_name,
                "smtp://user:password@smtp.example.com:587",
            );
        } else {
            render_secret_binding_comment(&mut output, var_name, "change-me");
        }
        let _ = writeln!(&mut output);
    }
    let _ = writeln!(&mut output, "# Admin User (optional)");
    if mode == EnvTemplateMode::Production {
        let _ = writeln!(
            &mut output,
            "# Avoid storing bootstrap credentials in persisted env files for production."
        );
        let _ = writeln!(
            &mut output,
            "# Prefer interactive bootstrap or one-shot CI / secret-manager injection during setup."
        );
    } else {
        let _ = writeln!(
            &mut output,
            "# If set, these will be used when creating the admin user"
        );
    }
    let _ = writeln!(&mut output, "# ADMIN_EMAIL=admin@example.com");
    let _ = writeln!(&mut output, "# ADMIN_PASSWORD=securepassword");
    if config.admin_claim_examples.is_empty() {
        let _ = writeln!(
            &mut output,
            "# Optional auth claim columns use ADMIN_<COLUMN_NAME>, for example:"
        );
        let _ = writeln!(&mut output, "# ADMIN_TENANT_ID=1");
    } else {
        let _ = writeln!(
            &mut output,
            "# Explicit security.auth.claims values are supplied with ADMIN_<COLUMN_NAME>:"
        );
        for example in &config.admin_claim_examples {
            let _ = writeln!(
                &mut output,
                "# {}={} ({})",
                example.env_var, example.example_value, example.comment
            );
        }
    }
    let _ = writeln!(&mut output);
    let _ = writeln!(&mut output, "# Server Configuration");
    let _ = writeln!(&mut output, "BIND_ADDR={}", config.bind_addr);
    let _ = writeln!(&mut output);

    if let Some(var_name) = &config.cors_origins_var {
        let _ = writeln!(&mut output, "# Security Overrides");
        let _ = writeln!(
            &mut output,
            "# {var_name}=http://localhost:3000,http://127.0.0.1:3000"
        );
        if let Some(proxy_var) = &config.trusted_proxies_var {
            let _ = writeln!(&mut output, "# {proxy_var}=127.0.0.1,::1");
        }
        let _ = writeln!(&mut output);
    } else if let Some(proxy_var) = &config.trusted_proxies_var {
        let _ = writeln!(&mut output, "# Security Overrides");
        let _ = writeln!(&mut output, "# {proxy_var}=127.0.0.1,::1");
        let _ = writeln!(&mut output);
    }

    let _ = writeln!(&mut output, "# Logging");
    let _ = writeln!(
        &mut output,
        "# Possible values: error, warn, info, debug, trace"
    );
    let _ = writeln!(
        &mut output,
        "{}={}",
        config.log_filter_env, config.log_default_filter
    );

    output
}

/// Render an environment file template for the requested [`EnvTemplateMode`].
pub fn render_env_template_for_mode(
    config_path: Option<&Path>,
    mode: EnvTemplateMode,
) -> VsrResult<String> {
    let config = env_template_config(config_path)?;
    Ok(render_env_template_with_config(&config, mode))
}

/// Render a development-mode environment file template.
pub fn render_env_template(config_path: Option<&Path>) -> VsrResult<String> {
    render_env_template_for_mode(config_path, EnvTemplateMode::Development)
}

fn configured_admin_claim_env_examples(
    claims: &BTreeMap<String, AuthClaimMapping>,
) -> Vec<AdminClaimEnvExample> {
    let mut seen_columns = BTreeSet::new();
    let mut examples = Vec::new();

    for (claim_name, mapping) in claims {
        if !seen_columns.insert(mapping.column.clone()) {
            continue;
        }

        let example_value = match mapping.ty {
            AuthClaimType::I64 => "1",
            AuthClaimType::String => "pro",
            AuthClaimType::Bool => "true",
        };
        let comment = if claim_name == &mapping.column {
            format!(
                "claim.{claim_name} ({})",
                admin_claim_type_label(mapping.ty)
            )
        } else {
            format!(
                "claim.{claim_name} from user.{} ({})",
                mapping.column,
                admin_claim_type_label(mapping.ty)
            )
        };
        examples.push(AdminClaimEnvExample {
            env_var: admin_claim_env_var(&mapping.column),
            example_value: example_value.to_owned(),
            comment,
        });
    }

    examples
}

fn admin_claim_env_var(column_name: &str) -> String {
    let mut env_var = String::from("ADMIN_");
    for ch in column_name.chars() {
        if ch.is_ascii_alphanumeric() {
            env_var.push(ch.to_ascii_uppercase());
        } else {
            env_var.push('_');
        }
    }
    env_var
}

fn admin_claim_type_label(ty: AuthClaimType) -> &'static str {
    match ty {
        AuthClaimType::I64 => "I64",
        AuthClaimType::String => "String",
        AuthClaimType::Bool => "Bool",
    }
}

/// Resolve the default `.env` file path for `config_path` (or the current working directory).
pub fn default_env_path(config_path: Option<&Path>) -> VsrResult<PathBuf> {
    let relative = match config_path {
        Some(config_path) => config_path
            .parent()
            .map_or_else(|| PathBuf::from(".env"), |parent| parent.join(".env")),
        None => PathBuf::from(".env"),
    };
    absolutize_path(&relative)
}

/// Parse a `.env` file into ordered `(key, decoded_value)` pairs without mutating process state.
pub fn parse_env_file(path: &Path) -> VsrResult<Vec<(String, String)>> {
    let content = std::fs::read_to_string(path).map_err(|error| VsrError::Config {
        message: format!(
            "failed to load environment file `{}`: {error}",
            path.display()
        ),
        key: None,
    })?;

    let mut entries = Vec::new();
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let assignment = trimmed
            .strip_prefix("export ")
            .map_or(trimmed, str::trim_start);
        let Some((key, value)) = assignment.split_once('=') else {
            return Err(VsrError::Config {
                message: format!(
                    "failed to load environment file `{}`: Error parsing line {}: `{}`",
                    path.display(),
                    index + 1,
                    line
                ),
                key: None,
            });
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(VsrError::Config {
                message: format!(
                    "failed to load environment file `{}`: Error parsing line {}: `{}`",
                    path.display(),
                    index + 1,
                    line
                ),
                key: None,
            });
        }
        let value = decode_env_value(value).map_err(|error| VsrError::Config {
            message: format!(
                "failed to load environment file `{}`: Error parsing line {}: `{}` ({error})",
                path.display(),
                index + 1,
                line
            ),
            key: None,
        })?;
        entries.push((key.to_owned(), value));
    }

    Ok(entries)
}

fn decode_env_value(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let mut decoded = String::with_capacity(trimmed.len().saturating_sub(2));
        let mut chars = trimmed[1..trimmed.len() - 1].chars();
        while let Some(ch) = chars.next() {
            if ch != '\\' {
                decoded.push(ch);
                continue;
            }

            let escaped = chars.next().ok_or("unterminated escape sequence")?;
            match escaped {
                '\\' => decoded.push('\\'),
                '"' => decoded.push('"'),
                'n' => decoded.push('\n'),
                'r' => decoded.push('\r'),
                't' => decoded.push('\t'),
                '0' => decoded.push('\0'),
                _ => return Err("unsupported escape sequence"),
            }
        }
        return Ok(decoded);
    }

    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return Ok(trimmed[1..trimmed.len() - 1].to_owned());
    }

    Ok(trimmed.to_owned())
}

/// Write or update a `.env` file while optionally preserving existing assignments and backups.
pub fn write_env_file(
    output_path: Option<&Path>,
    config_path: Option<&Path>,
    backup_existing: bool,
    refuse_existing: bool,
    mode: EnvTemplateMode,
) -> VsrResult<EnvFileReport> {
    let env_path = match output_path {
        Some(path) => absolutize_path(path)?,
        None => default_env_path(config_path)?,
    };

    if let Some(parent) = env_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let existing_assignments = if env_path.exists() {
        parse_env_assignments(&std::fs::read_to_string(&env_path)?)
    } else {
        BTreeMap::new()
    };

    let backup_path = if env_path.exists() {
        if refuse_existing {
            return Err(VsrError::Config {
                message: format!(
                    "Environment file already exists at {}. Use --force to overwrite.",
                    env_path.display()
                ),
                key: None,
            });
        }

        if backup_existing {
            let backup_name = format!(
                "{}.backup",
                env_path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .unwrap_or(".env")
            );
            let backup_path = env_path
                .parent()
                .map_or_else(|| PathBuf::from(&backup_name), |parent| parent.join(&backup_name));
            write_private_file(&backup_path, &std::fs::read(&env_path)?, false)?;
            Some(backup_path)
        } else {
            None
        }
    } else {
        None
    };

    let config = env_template_config(config_path)?;
    let preserved_assignments =
        merge_preserved_assignments_with_current_env(&config, &existing_assignments);
    let jwt_secret_var = config.jwt_secret_var.as_deref().unwrap_or("JWT_SECRET");
    let preserved_jwt_secret = existing_env_value(&preserved_assignments, jwt_secret_var).is_some();
    let preserved_turso_encryption_var = config
        .turso_encryption_var
        .as_ref()
        .filter(|var_name| existing_env_value(&preserved_assignments, var_name.as_str()).is_some())
        .cloned();
    let content = merge_env_template_with_existing(
        &render_env_template_with_config(&config, mode),
        &preserved_assignments,
    );
    write_private_file(&env_path, content.as_bytes(), refuse_existing)?;

    Ok(EnvFileReport {
        path: env_path,
        backup_path,
        generated_turso_encryption_var: if mode.writes_live_secrets()
            && config.turso_encryption_var.is_some()
            && preserved_turso_encryption_var.is_none()
        {
            config.turso_encryption_var
        } else {
            None
        },
        preserved_turso_encryption_var,
        generated_jwt_secret: mode.writes_live_secrets()
            && config
                .jwt_algorithm
                .unwrap_or(AuthJwtAlgorithm::Hs256)
                .is_symmetric()
            && !preserved_jwt_secret,
        preserved_jwt_secret,
        mode,
    })
}

fn write_private_file(path: &Path, contents: &[u8], refuse_existing: bool) -> std::io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    file.write_all(contents)?;
    file.as_file().sync_all()?;
    if refuse_existing {
        file.persist_noclobber(path)?;
    } else {
        file.persist(path)?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod secret_file_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn regenerating_env_restricts_both_the_original_and_its_backup() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join(".env");
        std::fs::write(&env, "ADMIN_EMAIL=fixture@example.test\n").unwrap();
        std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o644)).unwrap();
        let report = write_env_file(Some(&env), None, true, false, EnvTemplateMode::Development).unwrap();
        for path in [env, report.backup_path.unwrap()] {
            assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}

/// Generate or update the default `.env` file while backing up any existing file.
pub fn generate_env_template(
    config_path: Option<&Path>,
    mode: EnvTemplateMode,
) -> VsrResult<EnvFileReport> {
    write_env_file(None, config_path, true, false, mode)
}

fn parse_env_assignments(content: &str) -> BTreeMap<String, String> {
    content
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let (key, value) = trimmed.split_once('=')?;
            let key = key.trim();
            if key.is_empty() {
                return None;
            }
            Some((key.to_owned(), value.to_owned()))
        })
        .collect()
}

fn existing_env_value<'a>(
    existing_assignments: &'a BTreeMap<String, String>,
    key: &str,
) -> Option<&'a String> {
    existing_assignments
        .get(key)
        .filter(|value| !value.trim().is_empty())
}

fn merge_preserved_assignments_with_current_env(
    config: &EnvTemplateConfig,
    existing_assignments: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = existing_assignments.clone();
    let mut candidate_keys = BTreeSet::new();
    candidate_keys.insert("DATABASE_URL".to_owned());
    candidate_keys.insert(config.anon_key_var.clone());
    if let Some(var_name) = &config.jwt_secret_var {
        candidate_keys.insert(var_name.clone());
    }
    if let Some(var_name) = &config.turso_encryption_var {
        candidate_keys.insert(var_name.clone());
    }
    if let Some(var_name) = &config.auth_email_env_var {
        candidate_keys.insert(var_name.clone());
    }

    for key in candidate_keys {
        if existing_env_value(&merged, &key).is_some() {
            continue;
        }
        if let Ok(value) = std::env::var(&key)
            && !value.trim().is_empty()
        {
            merged.insert(key, value);
        }
    }

    merged
}

fn merge_env_template_with_existing(
    rendered: &str,
    existing_assignments: &BTreeMap<String, String>,
) -> String {
    if existing_assignments.is_empty() {
        return rendered.to_owned();
    }

    let mut merged = Vec::new();
    let mut seen = BTreeSet::new();

    for line in rendered.lines() {
        if let Some((key, _)) = line.split_once('=')
            && let Some(existing_value) = existing_env_value(existing_assignments, key.trim())
        {
            merged.push(format!("{}={}", key.trim(), existing_value));
            seen.insert(key.trim().to_owned());
            continue;
        }
        merged.push(line.to_owned());
    }

    let extra_assignments = existing_assignments
        .iter()
        .filter(|(key, value)| !seen.contains(key.as_str()) && !value.trim().is_empty())
        .collect::<Vec<_>>();
    if !extra_assignments.is_empty() {
        merged.push(String::new());
        merged.push("# Preserved existing variables".to_owned());
        for (key, value) in extra_assignments {
            merged.push(format!("{key}={value}"));
        }
    }

    format!("{}\n", merged.join("\n"))
}
