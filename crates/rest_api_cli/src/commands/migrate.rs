use anyhow::{Context, Result, bail};
use colored::Colorize;
use rest_macro_core::auth::{
    AuthDbBackend, auth_claim_migration_sql, auth_management_migration_sql, auth_migration_sql,
};
use rest_macro_core::authorization::{
    AUTHORIZATION_RUNTIME_ASSIGNMENT_EVENT_TABLE, AUTHORIZATION_RUNTIME_ASSIGNMENT_TABLE,
    authorization_runtime_migration_sql,
};
use rest_macro_core::compiler;
use rest_macro_core::db::{DbExecutor, DbPool, query, query_scalar};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::{
    collections::{BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
};

use crate::commands::db::connect_database;
use crate::commands::schema::{load_filtered_derive_service, load_schema_service};

const MIGRATIONS_TABLE: &str = "_vsr_migrations";
const BUILTIN_AUTH_MIGRATION: &str = "0000_builtin_auth.sql";
const BUILTIN_AUTH_MANAGEMENT_MIGRATION: &str = "0001_builtin_auth_management.sql";
const BUILTIN_AUTH_CLAIM_MIGRATION: &str = "0002_builtin_auth_claims.sql";
const BUILTIN_AUTHZ_RUNTIME_MIGRATION: &str = "0003_builtin_authz_runtime.sql";

pub fn generate_migration(input: &Path, output: &Path, force: bool) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "migration file already exists at {} (use --force to overwrite)",
            output.display()
        );
    }

    let service = compiler::load_service_from_path(input)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .with_context(|| format!("failed to load service definition from {}", input.display()))?;
    let sql = compiler::render_service_migration_sql(&service)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .context("failed to render migration SQL")?;

    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    fs::write(output, sql)
        .with_context(|| format!("failed to write migration to {}", output.display()))?;

    println!(
        "{} {}",
        "Generated migration:".green().bold(),
        output.display()
    );

    Ok(())
}

pub fn generate_derive_migration(
    input: &Path,
    output: &Path,
    force: bool,
    exclude_tables: &[String],
) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "migration file already exists at {} (use --force to overwrite)",
            output.display()
        );
    }

    let service = load_filtered_derive_service(input, exclude_tables)?;
    let sql = compiler::render_service_migration_sql(&service)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .context("failed to render derive migration SQL")?;

    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    fs::write(output, sql)
        .with_context(|| format!("failed to write migration to {}", output.display()))?;

    println!(
        "{} {}",
        "Generated derive migration:".green().bold(),
        output.display()
    );

    Ok(())
}

pub fn generate_auth_migration(
    database_url: &str,
    config_path: Option<&Path>,
    output: &Path,
    force: bool,
) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "migration file already exists at {} (use --force to overwrite)",
            output.display()
        );
    }

    let backend = AuthDbBackend::from_database_url(database_url)
        .ok_or_else(|| anyhow::anyhow!("unsupported database URL scheme"))?;
    let mut parts = vec![
        auth_migration_sql(backend),
        auth_management_migration_sql(backend),
    ];
    if let Some(path) = config_path {
        let service = compiler::load_service_from_path(path)
            .map_err(|error| anyhow::anyhow!(error.to_string()))
            .with_context(|| {
                format!("failed to load service definition from {}", path.display())
            })?;
        let claim_sql = auth_claim_migration_sql(backend, &service.security.auth);
        if !normalize_sql(&claim_sql).is_empty() {
            parts.push(claim_sql);
        }
    }
    let sql = parts.join("\n");

    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    fs::write(output, sql)
        .with_context(|| format!("failed to write migration to {}", output.display()))?;

    println!(
        "{} {}",
        "Generated auth migration:".green().bold(),
        output.display()
    );

    Ok(())
}

pub fn generate_authz_migration(database_url: &str, output: &Path, force: bool) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "migration file already exists at {} (use --force to overwrite)",
            output.display()
        );
    }

    let backend = AuthDbBackend::from_database_url(database_url)
        .ok_or_else(|| anyhow::anyhow!("unsupported database URL scheme"))?;
    let sql = authorization_runtime_migration_sql(backend);

    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    fs::write(output, sql)
        .with_context(|| format!("failed to write migration to {}", output.display()))?;

    println!(
        "{} {}",
        "Generated authz migration:".green().bold(),
        output.display()
    );

    Ok(())
}

pub fn check_migration(input: &Path, existing: &Path) -> Result<()> {
    let service = compiler::load_service_from_path(input)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .with_context(|| format!("failed to load service definition from {}", input.display()))?;
    let generated = compiler::render_service_migration_sql(&service)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .context("failed to render migration SQL")?;
    let existing_sql = fs::read_to_string(existing)
        .with_context(|| format!("failed to read {}", existing.display()))?;

    if normalize_sql(&generated) != normalize_sql(&existing_sql) {
        bail!(
            "migration drift detected between {} and {}",
            input.display(),
            existing.display()
        );
    }

    println!(
        "{} {}",
        "Migration is up to date:".green().bold(),
        existing.display()
    );

    Ok(())
}

pub fn check_derive_migration(
    input: &Path,
    existing: &Path,
    exclude_tables: &[String],
) -> Result<()> {
    let service = load_filtered_derive_service(input, exclude_tables)?;
    let generated = compiler::render_service_migration_sql(&service)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .context("failed to render derive migration SQL")?;
    let existing_sql = fs::read_to_string(existing)
        .with_context(|| format!("failed to read {}", existing.display()))?;

    if normalize_sql(&generated) != normalize_sql(&existing_sql) {
        bail!(
            "derive migration drift detected between {} and {}",
            input.display(),
            existing.display()
        );
    }

    println!(
        "{} {}",
        "Derive migration is up to date:".green().bold(),
        existing.display()
    );

    Ok(())
}

pub fn generate_diff_migration(
    previous: &Path,
    next: &Path,
    output: &Path,
    force: bool,
    exclude_tables: &[String],
) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "migration file already exists at {} (use --force to overwrite)",
            output.display()
        );
    }

    let previous_service = load_schema_service(previous, exclude_tables)?;
    let next_service = load_schema_service(next, exclude_tables)?;
    let sql = compiler::render_service_diff_migration_sql(&previous_service, &next_service)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .context("failed to render additive diff migration SQL")?;

    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    fs::write(output, sql)
        .with_context(|| format!("failed to write migration to {}", output.display()))?;

    println!(
        "{} {}",
        "Generated diff migration:".green().bold(),
        output.display()
    );

    Ok(())
}

pub async fn inspect_live_schema(
    database_url: &str,
    config_path: Option<&Path>,
    input: &Path,
    exclude_tables: &[String],
) -> Result<()> {
    let service = load_schema_service(input, exclude_tables)?;
    let pool = connect_pool(database_url, config_path).await?;
    let backend = detect_runtime_backend(&pool).await?;

    let mut issues = Vec::new();
    for resource in &service.resources {
        let live = inspect_table_schema(&pool, backend, &resource.table_name).await?;
        let Some(live) = live else {
            issues.push(format!("missing table `{}`", resource.table_name));
            continue;
        };

        for field in &resource.fields {
            let field_name = field.name();
            let Some(column) = live.columns.get(&field_name) else {
                issues.push(format!(
                    "missing column `{}` on `{}`",
                    field_name, resource.table_name
                ));
                continue;
            };

            let expected_type = if field.is_id {
                match backend {
                    AuthDbBackend::Sqlite => "INTEGER".to_owned(),
                    AuthDbBackend::Postgres | AuthDbBackend::Mysql => "BIGINT".to_owned(),
                }
            } else {
                field.sql_type.clone()
            };
            if normalize_sql_type(&column.sql_type, backend) != expected_type {
                issues.push(format!(
                    "column `{}` on `{}` has type `{}` but `{}` was expected",
                    field_name, resource.table_name, column.sql_type, expected_type
                ));
            }

            if field.is_id && !column.primary_key {
                issues.push(format!(
                    "column `{}` on `{}` is not a primary key",
                    field_name, resource.table_name
                ));
            }

            let expected_nullable = if field.is_id
                || matches!(
                    field.generated,
                    compiler::GeneratedValue::CreatedAt | compiler::GeneratedValue::UpdatedAt
                ) {
                false
            } else {
                compiler::is_optional_type(&field.ty)
            };
            if column.nullable != expected_nullable {
                let expected = if expected_nullable {
                    "nullable"
                } else {
                    "not nullable"
                };
                issues.push(format!(
                    "column `{}` on `{}` has wrong nullability; expected {}",
                    field_name, resource.table_name, expected
                ));
            }

            if matches!(
                field.generated,
                compiler::GeneratedValue::CreatedAt | compiler::GeneratedValue::UpdatedAt
            ) && !generated_default_matches_field(field, column.default_expression.as_deref())
            {
                issues.push(format!(
                    "column `{}` on `{}` is missing the expected generated temporal default",
                    field_name, resource.table_name
                ));
            }

            if let Some(relation) = &field.relation {
                let Some(live_relation) = live.relations.get(&field_name) else {
                    issues.push(format!(
                        "missing foreign key for column `{}` on `{}`",
                        field_name, resource.table_name
                    ));
                    continue;
                };

                if live_relation.references_table != relation.references_table
                    || live_relation.references_field != relation.references_field
                {
                    issues.push(format!(
                        "foreign key `{}` on `{}` points to `{}.{}` but `{}.{}` was expected",
                        field_name,
                        resource.table_name,
                        live_relation.references_table,
                        live_relation.references_field,
                        relation.references_table,
                        relation.references_field
                    ));
                }

                if !relation_delete_action_matches(
                    relation.on_delete,
                    live_relation.on_delete.as_deref(),
                ) {
                    let actual = live_relation.on_delete.as_deref().unwrap_or("DEFAULT");
                    let expected = relation
                        .on_delete
                        .map(|action| action.sql())
                        .unwrap_or("DEFAULT");
                    issues.push(format!(
                        "foreign key `{}` on `{}` has ON DELETE `{}` but `{}` was expected",
                        field_name, resource.table_name, actual, expected
                    ));
                }
            }
        }

        for index in required_index_names(resource, &service.resources) {
            if !live.indexes.contains(&index) {
                issues.push(format!(
                    "missing index `{}` on `{}`",
                    index, resource.table_name
                ));
            }
        }
    }

    if issues.is_empty() {
        println!(
            "{} {}",
            "Live database schema matches".green().bold(),
            input.display()
        );
        return Ok(());
    }

    let message = issues
        .into_iter()
        .map(|issue| format!("- {issue}"))
        .collect::<Vec<_>>()
        .join("\n");
    bail!("live schema drift detected:\n{message}");
}

pub async fn apply_migrations(
    database_url: &str,
    config_path: Option<&Path>,
    dir: &Path,
) -> Result<()> {
    let files = migration_files(dir)?;
    if files.is_empty() {
        println!(
            "{} {}",
            "No migration files found in".yellow().bold(),
            dir.display()
        );
        return Ok(());
    }

    let pool = connect_pool(database_url, config_path).await?;
    let backend = detect_runtime_backend(&pool).await?;

    for file in files {
        let name = file
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid migration file name: {}", file.display()))?
            .to_owned();

        let sql = fs::read_to_string(&file)
            .with_context(|| format!("failed to read {}", file.display()))?;
        // Setup historically named the generated baseline after the config file.
        // Accept that name only when both the application record and checksum match.
        if name == "0002_service.sql" && let Some(path) = config_path {
            let original = rendered_migration_name(path);
            if original != name {
                ensure_migrations_table(&pool, backend).await?;
                let digest = hex::encode(Sha256::digest(sql.as_bytes()));
                if checked_migration_applied(&pool, backend, &original, &digest).await? {
                    println!("Skipping identical baseline already applied as {original}");
                    continue;
                }
            }
        }
        match apply_named_migration(&pool, backend, &name, &sql).await? {
            ApplyResult::Skipped => println!("{} {}", "Skipping applied migration".yellow(), name),
            ApplyResult::Applied => println!("{} {}", "Applied migration".green().bold(), name),
        }
    }

    Ok(())
}

pub async fn apply_setup_migrations(database_url: &str, config_path: Option<&Path>) -> Result<()> {
    let Some(config_path) = config_path else {
        return apply_auth_migration(database_url, None).await;
    };
    let service = compiler::load_service_from_path(config_path)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .with_context(|| {
            format!(
                "failed to load service definition from {}",
                config_path.display()
            )
        })?;
    let needs_authz_runtime = !service.authorization.is_empty();

    let migrations_dir = config_path.parent().map(|parent| parent.join("migrations"));

    if let Some(dir) = migrations_dir.as_deref()
        && dir.is_dir()
    {
        let files = migration_files(dir)?;
        if !files.is_empty() {
            let has_bundled_auth = files.iter().any(|path| {
                matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some("0000_auth.sql" | "0001_auth_management.sql")
                )
            });
            if !has_bundled_auth {
                apply_auth_migration(database_url, Some(config_path)).await?;
            }
            if needs_authz_runtime && !migrations_include_authz_runtime(&files)? {
                apply_authz_runtime_migration(database_url, Some(config_path)).await?;
            }
            return apply_migrations(database_url, Some(config_path), dir).await;
        }
    }

    apply_auth_migration(database_url, Some(config_path)).await?;
    if needs_authz_runtime {
        apply_authz_runtime_migration(database_url, Some(config_path)).await?;
    }
    apply_rendered_service_migration(database_url, config_path).await
}

pub async fn apply_auth_migration(database_url: &str, config_path: Option<&Path>) -> Result<()> {
    let pool = connect_pool(database_url, config_path).await?;
    let backend = detect_runtime_backend(&pool).await?;
    for (name, sql) in [
        (BUILTIN_AUTH_MIGRATION, auth_migration_sql(backend)),
        (
            BUILTIN_AUTH_MANAGEMENT_MIGRATION,
            auth_management_migration_sql(backend),
        ),
    ] {
        match apply_named_migration(&pool, backend, name, &sql).await? {
            ApplyResult::Skipped => println!(
                "{} {}",
                "Auth migration already applied".yellow().bold(),
                name
            ),
            ApplyResult::Applied => {
                println!("{} {}", "Applied auth migration".green().bold(), name)
            }
        }
    }

    if let Some(path) = config_path {
        let service = compiler::load_service_from_path(path)
            .map_err(|error| anyhow::anyhow!(error.to_string()))
            .with_context(|| {
                format!("failed to load service definition from {}", path.display())
            })?;
        let sql = auth_claim_migration_sql(backend, &service.security.auth);
        if !normalize_sql(&sql).is_empty() {
            match apply_named_migration(&pool, backend, BUILTIN_AUTH_CLAIM_MIGRATION, &sql).await? {
                ApplyResult::Skipped => println!(
                    "{} {}",
                    "Auth claim migration already applied".yellow().bold(),
                    BUILTIN_AUTH_CLAIM_MIGRATION
                ),
                ApplyResult::Applied => println!(
                    "{} {}",
                    "Applied auth claim migration".green().bold(),
                    BUILTIN_AUTH_CLAIM_MIGRATION
                ),
            }
        }
    }

    Ok(())
}

pub async fn apply_authz_runtime_migration(
    database_url: &str,
    config_path: Option<&Path>,
) -> Result<()> {
    let pool = connect_pool(database_url, config_path).await?;
    let backend = detect_runtime_backend(&pool).await?;
    let sql = authorization_runtime_migration_sql(backend);

    match apply_named_migration(&pool, backend, BUILTIN_AUTHZ_RUNTIME_MIGRATION, &sql).await? {
        ApplyResult::Skipped => println!(
            "{} {}",
            "Authz runtime migration already applied".yellow().bold(),
            BUILTIN_AUTHZ_RUNTIME_MIGRATION
        ),
        ApplyResult::Applied => println!(
            "{} {}",
            "Applied authz runtime migration".green().bold(),
            BUILTIN_AUTHZ_RUNTIME_MIGRATION
        ),
    }

    Ok(())
}

fn migrations_include_authz_runtime(files: &[PathBuf]) -> Result<bool> {
    for path in files {
        let sql = fs::read_to_string(path)
            .with_context(|| format!("failed to read migration file {}", path.display()))?;
        let normalized = normalize_sql(&sql);
        if normalized.contains(&normalize_sql(&format!(
            "CREATE TABLE {AUTHORIZATION_RUNTIME_ASSIGNMENT_TABLE}"
        ))) || normalized.contains(&normalize_sql(&format!(
            "CREATE TABLE {AUTHORIZATION_RUNTIME_ASSIGNMENT_EVENT_TABLE}"
        ))) {
            return Ok(true);
        }
    }

    Ok(false)
}

async fn apply_rendered_service_migration(database_url: &str, config_path: &Path) -> Result<()> {
    let service = compiler::load_service_from_path(config_path)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .with_context(|| {
            format!(
                "failed to load service definition from {}",
                config_path.display()
            )
        })?;
    let sql = compiler::render_service_migration_sql(&service)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .context("failed to render service migration SQL")?;
    if normalize_sql(&sql).is_empty() {
        return Ok(());
    }

    let pool = connect_pool(database_url, Some(config_path)).await?;
    let backend = detect_runtime_backend(&pool).await?;
    let migration_name = rendered_migration_name(config_path);

    match apply_named_migration(&pool, backend, &migration_name, &sql).await? {
        ApplyResult::Skipped => println!(
            "{} {}",
            "Generated service migration already applied"
                .yellow()
                .bold(),
            migration_name
        ),
        ApplyResult::Applied => println!(
            "{} {}",
            "Applied generated service migration".green().bold(),
            migration_name
        ),
    }

    Ok(())
}

fn normalize_sql(sql: &str) -> String {
    sql.replace("\r\n", "\n").trim().to_owned()
}

fn sanitize_migration_stem(value: &str) -> String {
    let sanitized = value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect::<String>();
    if sanitized.is_empty() {
        "service".to_owned()
    } else {
        sanitized
    }
}

fn normalize_sql_type(raw: &str, backend: AuthDbBackend) -> String {
    let value = raw.trim().to_ascii_lowercase();
    if value.contains("bigint") || value.contains("int8") {
        "BIGINT".to_owned()
    } else if value.contains("int") {
        "INTEGER".to_owned()
    } else if value.contains("char")
        || value.contains("text")
        || value.contains("clob")
        || value.is_empty()
    {
        "TEXT".to_owned()
    } else if value.contains("bool") || value == "tinyint" {
        match backend {
            AuthDbBackend::Sqlite | AuthDbBackend::Mysql => "INTEGER".to_owned(),
            AuthDbBackend::Postgres => "BOOLEAN".to_owned(),
        }
    } else if value.contains("real")
        || value.contains("floa")
        || value.contains("doub")
        || value.contains("dec")
        || value.contains("num")
    {
        "REAL".to_owned()
    } else {
        raw.trim().to_ascii_uppercase()
    }
}

async fn inspect_table_schema(
    pool: &DbPool,
    backend: AuthDbBackend,
    table: &str,
) -> Result<Option<LiveTableSchema>> {
    match backend {
        AuthDbBackend::Sqlite => inspect_sqlite_table(pool, table).await,
        AuthDbBackend::Postgres => inspect_postgres_table(pool, table).await,
        AuthDbBackend::Mysql => inspect_mysql_table(pool, table).await,
    }
}

async fn inspect_sqlite_table(pool: &DbPool, table: &str) -> Result<Option<LiveTableSchema>> {
    let exists = query_scalar::<sqlx::Any, i64>(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)",
    )
    .bind(table)
    .fetch_one(pool)
    .await
    .context("failed to inspect sqlite tables")?;
    if exists == 0 {
        return Ok(None);
    }

    let mut schema = LiveTableSchema::default();
    let columns = query(&format!("PRAGMA table_info({})", quote_sqlite_ident(table)))
        .fetch_all(pool)
        .await
        .context("failed to inspect sqlite columns")?;
    for row in columns {
        let name: String = row.try_get("name")?;
        let sql_type: String = row.try_get("type")?;
        let notnull: i64 = row.try_get("notnull")?;
        let pk: i64 = row.try_get("pk")?;
        let default_value: Option<String> = row.try_get("dflt_value")?;
        schema.columns.insert(
            name,
            LiveColumnSchema {
                sql_type,
                nullable: notnull == 0 && pk == 0,
                primary_key: pk != 0,
                default_expression: default_value,
            },
        );
    }

    let indexes = query(&format!("PRAGMA index_list({})", quote_sqlite_ident(table)))
        .fetch_all(pool)
        .await
        .context("failed to inspect sqlite indexes")?;
    for row in indexes {
        let name: String = row.try_get("name")?;
        if !name.starts_with("sqlite_autoindex") {
            schema.indexes.insert(name);
        }
    }

    let foreign_keys = query(&format!(
        "PRAGMA foreign_key_list({})",
        quote_sqlite_ident(table)
    ))
    .fetch_all(pool)
    .await
    .context("failed to inspect sqlite foreign keys")?;
    for row in foreign_keys {
        let seq: i64 = row.try_get("seq")?;
        if seq != 0 {
            continue;
        }

        let column: String = row.try_get("from")?;
        schema.relations.insert(
            column,
            LiveRelationSchema {
                references_table: row.try_get("table")?,
                references_field: row.try_get("to")?,
                on_delete: normalize_live_delete_rule(Some(
                    &row.try_get::<String, _>("on_delete")?,
                )),
            },
        );
    }

    Ok(Some(schema))
}

async fn inspect_postgres_table(pool: &DbPool, table: &str) -> Result<Option<LiveTableSchema>> {
    let columns = query(
        "SELECT column_name, data_type, is_nullable, column_default
         FROM information_schema.columns
         WHERE table_schema = current_schema() AND table_name = $1
         ORDER BY ordinal_position",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .context("failed to inspect postgres columns")?;
    if columns.is_empty() {
        return Ok(None);
    }

    let primary_keys = query(
        "SELECT kcu.column_name
         FROM information_schema.table_constraints tc
         JOIN information_schema.key_column_usage kcu
           ON tc.constraint_name = kcu.constraint_name
          AND tc.table_schema = kcu.table_schema
         WHERE tc.constraint_type = 'PRIMARY KEY'
           AND tc.table_schema = current_schema()
           AND tc.table_name = $1",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .context("failed to inspect postgres primary keys")?;
    let primary_keys = primary_keys
        .into_iter()
        .map(|row| row.get::<String, _>("column_name"))
        .collect::<BTreeSet<_>>();

    let mut schema = LiveTableSchema::default();
    for row in columns {
        let name: String = row.try_get("column_name")?;
        let sql_type: String = row.try_get("data_type")?;
        let nullable: String = row.try_get("is_nullable")?;
        let default_value: Option<String> = row.try_get("column_default")?;
        schema.columns.insert(
            name.clone(),
            LiveColumnSchema {
                sql_type,
                nullable: nullable.eq_ignore_ascii_case("YES"),
                primary_key: primary_keys.contains(&name),
                default_expression: default_value,
            },
        );
    }

    let indexes = query(
        "SELECT indexname FROM pg_indexes WHERE schemaname = current_schema() AND tablename = $1",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .context("failed to inspect postgres indexes")?;
    for row in indexes {
        schema.indexes.insert(row.get::<String, _>("indexname"));
    }

    let relations = query(
        "SELECT
             child_attr.attname AS column_name,
             parent_table.relname AS referenced_table,
             parent_attr.attname AS referenced_column,
             CASE constraint.confdeltype
                 WHEN 'a' THEN 'NO ACTION'
                 WHEN 'r' THEN 'RESTRICT'
                 WHEN 'c' THEN 'CASCADE'
                 WHEN 'n' THEN 'SET NULL'
                 WHEN 'd' THEN 'SET DEFAULT'
             END AS delete_rule
         FROM pg_constraint constraint
         JOIN pg_class child_table
           ON child_table.oid = constraint.conrelid
         JOIN pg_namespace child_namespace
           ON child_namespace.oid = child_table.relnamespace
         JOIN pg_class parent_table
           ON parent_table.oid = constraint.confrelid
         JOIN LATERAL unnest(constraint.conkey) WITH ORDINALITY AS child_cols(attnum, ord)
           ON true
         JOIN LATERAL unnest(constraint.confkey) WITH ORDINALITY AS parent_cols(attnum, ord)
           ON parent_cols.ord = child_cols.ord
         JOIN pg_attribute child_attr
           ON child_attr.attrelid = child_table.oid AND child_attr.attnum = child_cols.attnum
         JOIN pg_attribute parent_attr
           ON parent_attr.attrelid = parent_table.oid AND parent_attr.attnum = parent_cols.attnum
         WHERE constraint.contype = 'f'
           AND child_namespace.nspname = current_schema()
           AND child_table.relname = $1",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .context("failed to inspect postgres foreign keys")?;
    for row in relations {
        let column: String = row.try_get("column_name")?;
        schema.relations.insert(
            column,
            LiveRelationSchema {
                references_table: row.try_get("referenced_table")?,
                references_field: row.try_get("referenced_column")?,
                on_delete: normalize_live_delete_rule(
                    row.try_get::<Option<String>, _>("delete_rule")?.as_deref(),
                ),
            },
        );
    }

    Ok(Some(schema))
}

async fn inspect_mysql_table(pool: &DbPool, table: &str) -> Result<Option<LiveTableSchema>> {
    let columns = query(
        "SELECT column_name, data_type, is_nullable, column_default, column_key, extra
         FROM information_schema.columns
         WHERE table_schema = DATABASE() AND table_name = ?
         ORDER BY ordinal_position",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .context("failed to inspect mysql columns")?;
    if columns.is_empty() {
        return Ok(None);
    }

    let mut schema = LiveTableSchema::default();
    for row in columns {
        let name: String = row.try_get("column_name")?;
        let sql_type: String = row.try_get("data_type")?;
        let nullable: String = row.try_get("is_nullable")?;
        let default_value: Option<String> = row.try_get("column_default")?;
        let column_key: Option<String> = row.try_get("column_key")?;
        let extra: Option<String> = row.try_get("extra")?;
        let default_expression = match (default_value, extra) {
            (Some(default_value), Some(extra)) => Some(format!("{default_value} {extra}")),
            (Some(default_value), None) => Some(default_value),
            (None, Some(extra)) => Some(extra),
            (None, None) => None,
        };

        schema.columns.insert(
            name,
            LiveColumnSchema {
                sql_type,
                nullable: nullable.eq_ignore_ascii_case("YES"),
                primary_key: column_key.as_deref() == Some("PRI"),
                default_expression,
            },
        );
    }

    let indexes = query(
        "SELECT DISTINCT index_name
         FROM information_schema.statistics
         WHERE table_schema = DATABASE() AND table_name = ?",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .context("failed to inspect mysql indexes")?;
    for row in indexes {
        schema.indexes.insert(row.get::<String, _>("index_name"));
    }

    let relations = query(
        "SELECT
             kcu.column_name,
             kcu.referenced_table_name,
             kcu.referenced_column_name,
             rc.delete_rule
         FROM information_schema.key_column_usage kcu
         JOIN information_schema.referential_constraints rc
           ON rc.constraint_schema = kcu.constraint_schema
          AND rc.constraint_name = kcu.constraint_name
         WHERE kcu.table_schema = DATABASE()
           AND kcu.table_name = ?
           AND kcu.referenced_table_name IS NOT NULL",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .context("failed to inspect mysql foreign keys")?;
    for row in relations {
        let column: String = row.try_get("column_name")?;
        schema.relations.insert(
            column,
            LiveRelationSchema {
                references_table: row.try_get("referenced_table_name")?,
                references_field: row.try_get("referenced_column_name")?,
                on_delete: normalize_live_delete_rule(
                    row.try_get::<Option<String>, _>("delete_rule")?.as_deref(),
                ),
            },
        );
    }

    Ok(Some(schema))
}

fn required_index_names(
    resource: &compiler::ResourceSpec,
    resources: &[compiler::ResourceSpec],
) -> BTreeSet<String> {
    let mut indexes = BTreeSet::new();

    for field in &resource.fields {
        if field.relation.is_some() {
            indexes.insert(
                compiler::IndexSpec {
                    fields: vec![field.name()],
                    unique: false,
                }
                .name_for_table(resource.table_name.as_str()),
            );
        }
        if field.unique {
            indexes.insert(
                compiler::IndexSpec {
                    fields: vec![field.name()],
                    unique: true,
                }
                .name_for_table(resource.table_name.as_str()),
            );
        }
    }

    indexes.extend(
        resource
            .policies
            .controlled_filter_fields()
            .into_iter()
            .map(|field| {
                compiler::IndexSpec {
                    fields: vec![field],
                    unique: false,
                }
                .name_for_table(resource.table_name.as_str())
            }),
    );
    indexes.extend(
        exists_target_index_fields(resources)
            .remove(resource.table_name.as_str())
            .into_iter()
            .flatten()
            .map(|field| {
                compiler::IndexSpec {
                    fields: vec![field],
                    unique: false,
                }
                .name_for_table(resource.table_name.as_str())
            }),
    );
    indexes.extend(resource.policies.iter_assignments().map(|(_, policy)| {
        compiler::IndexSpec {
            fields: vec![policy.field.clone()],
            unique: false,
        }
        .name_for_table(resource.table_name.as_str())
    }));
    indexes.extend(
        resource
            .indexes
            .iter()
            .map(|index| index.name_for_table(resource.table_name.as_str())),
    );
    indexes.remove(
        compiler::IndexSpec {
            fields: vec![resource.id_field.clone()],
            unique: false,
        }
        .name_for_table(resource.table_name.as_str())
        .as_str(),
    );
    indexes.remove(
        compiler::IndexSpec {
            fields: vec![resource.id_field.clone()],
            unique: true,
        }
        .name_for_table(resource.table_name.as_str())
        .as_str(),
    );
    indexes
}

fn exists_target_index_fields(
    resources: &[compiler::ResourceSpec],
) -> HashMap<&str, BTreeSet<String>> {
    let mut indexed = HashMap::<&str, BTreeSet<String>>::new();

    for resource in resources {
        for (target_resource, field_name) in resource.policies.exists_index_targets() {
            let Some(target_table) = resources
                .iter()
                .find(|candidate| {
                    candidate.table_name == target_resource
                        || candidate.struct_ident == target_resource
                })
                .map(|resource| resource.table_name.as_str())
            else {
                continue;
            };
            indexed.entry(target_table).or_default().insert(field_name);
        }
    }

    indexed
}

fn default_is_current_timestamp(value: Option<&str>) -> bool {
    value
        .map(|value| {
            let normalized = value.trim().to_ascii_lowercase();
            normalized.contains("current_timestamp")
                || normalized.contains("now()")
                || normalized.contains("utc_timestamp")
                || (normalized.contains("strftime(") && normalized.contains("'now'"))
        })
        .unwrap_or(false)
}

fn default_is_current_date(value: Option<&str>) -> bool {
    value
        .map(|value| {
            let normalized = value.trim().to_ascii_lowercase();
            normalized.contains("current_date")
                || normalized.contains("utc_date")
                || normalized.contains("curdate()")
                || normalized.contains("date('now')")
        })
        .unwrap_or(false)
}

fn default_is_current_time(value: Option<&str>) -> bool {
    value
        .map(|value| {
            let normalized = value.trim().to_ascii_lowercase();
            normalized.contains("current_time")
                || normalized.contains("curtime()")
                || normalized.contains("utc_timestamp")
                || (normalized.contains("strftime(") && normalized.contains("%h:%m:%f"))
                || normalized.contains("to_char(")
        })
        .unwrap_or(false)
}

fn generated_default_matches_field(field: &compiler::FieldSpec, value: Option<&str>) -> bool {
    match compiler::temporal_scalar_kind(&field.ty) {
        Some(compiler::GeneratedTemporalKind::DateTime) => default_is_current_timestamp(value),
        Some(compiler::GeneratedTemporalKind::Date) => default_is_current_date(value),
        Some(compiler::GeneratedTemporalKind::Time) => default_is_current_time(value),
        None => default_is_current_timestamp(value),
    }
}

fn normalize_live_delete_rule(value: Option<&str>) -> Option<String> {
    value.and_then(|value| {
        let normalized = value.trim().replace('_', " ").to_ascii_uppercase();
        if normalized.is_empty() {
            None
        } else {
            Some(normalized)
        }
    })
}

fn relation_delete_action_matches(
    expected: Option<compiler::ReferentialAction>,
    actual: Option<&str>,
) -> bool {
    match expected {
        Some(expected) => actual == Some(expected.sql()),
        None => matches!(actual, None | Some("NO ACTION") | Some("RESTRICT")),
    }
}

fn quote_sqlite_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

#[derive(Default)]
struct LiveTableSchema {
    columns: HashMap<String, LiveColumnSchema>,
    indexes: BTreeSet<String>,
    relations: HashMap<String, LiveRelationSchema>,
}

struct LiveColumnSchema {
    sql_type: String,
    nullable: bool,
    primary_key: bool,
    default_expression: Option<String>,
}

struct LiveRelationSchema {
    references_table: String,
    references_field: String,
    on_delete: Option<String>,
}

fn rendered_migration_name(config: &Path) -> String {
    let stem = config.file_stem().and_then(|s| s.to_str()).unwrap_or("service");
    format!("0002_{}.sql", sanitize_migration_stem(stem))
}

fn migration_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = fs::read_dir(dir)
        .with_context(|| format!("failed to read migration directory {}", dir.display()))?
        .filter_map(|entry| match entry {
            Ok(entry) => Some(entry.path()),
            Err(_) => None,
        })
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("sql"))
        .collect::<Vec<_>>();
    files.sort();
    Ok(files)
}

async fn ensure_migrations_table(pool: &DbPool, backend: AuthDbBackend) -> Result<()> {
    let name_column = match backend {
        AuthDbBackend::Sqlite | AuthDbBackend::Postgres => "TEXT PRIMARY KEY",
        AuthDbBackend::Mysql => "VARCHAR(191) PRIMARY KEY",
    };
    let applied_at_column = match backend {
        AuthDbBackend::Sqlite => "TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP",
        AuthDbBackend::Postgres => "TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP",
        AuthDbBackend::Mysql => "DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)",
    };
    let sql = format!(
        "CREATE TABLE IF NOT EXISTS {} (
            name {},
            applied_at {}
        )",
        MIGRATIONS_TABLE, name_column, applied_at_column
    );
    query(&sql)
        .execute(pool)
        .await
        .context("failed to ensure migration metadata table exists")?;
    query(&format!("CREATE TABLE IF NOT EXISTS _vsr_migration_integrity (name {name_column}, checksum VARCHAR(64) NOT NULL, dirty INTEGER NOT NULL)"))
        .execute(pool).await?;
    query("CREATE TABLE IF NOT EXISTS _vsr_migration_lock (id INTEGER PRIMARY KEY)")
        .execute(pool)
        .await?;
    let insert_lock = match backend {
        AuthDbBackend::Mysql => "INSERT IGNORE INTO _vsr_migration_lock (id) VALUES (1)",
        _ => "INSERT INTO _vsr_migration_lock (id) VALUES (1) ON CONFLICT (id) DO NOTHING",
    };
    query(insert_lock).execute(pool).await?;
    Ok(())
}

async fn migration_applied<E: DbExecutor + ?Sized>(
    pool: &E,
    backend: AuthDbBackend,
    name: &str,
) -> Result<bool> {
    let sql = format!(
        "SELECT COUNT(*) FROM {} WHERE name = {}",
        MIGRATIONS_TABLE,
        placeholder_for_backend(backend, 1)
    );
    let existing_rows = query_scalar::<sqlx::Any, i64>(&sql)
        .bind(name)
        .fetch_one(pool)
        .await
        .context("failed to check migration status")?;
    Ok(existing_rows != 0)
}

async fn connect_pool(database_url: &str, config_path: Option<&Path>) -> Result<DbPool> {
    let pool = connect_database(database_url, config_path)
        .await
        .with_context(|| format!("failed to connect to {}", super::db::database_endpoint(database_url)))?;
    Ok(pool)
}

// Session locks survive MySQL's implicit DDL commits. Never return a lock-owning
// connection to the pool, including on cancellation or an error path.
async fn migration_session_lock(
    pool: &DbPool,
    backend: AuthDbBackend,
) -> Result<Option<sqlx::pool::PoolConnection<sqlx::Any>>> {
    if backend == AuthDbBackend::Sqlite {
        return Ok(None);
    }
    let DbPool::Sqlx { pool, .. } = pool else {
        bail!("unsupported migration backend");
    };
    let mut connection = pool.acquire().await?;
    connection.close_on_drop();
    match backend {
        AuthDbBackend::Postgres => {
            sqlx::query("SET statement_timeout = '30s'")
                .execute(&mut *connection)
                .await?;
            sqlx::query("SELECT pg_advisory_lock(861947326)")
                .execute(&mut *connection)
                .await?;
        }
        AuthDbBackend::Mysql => {
            let acquired: i64 = sqlx::query_scalar(
                "SELECT GET_LOCK(CONCAT('vsr:', LEFT(SHA2(DATABASE(), 256), 60)), 30)",
            )
            .fetch_one(&mut *connection)
            .await?;
            if acquired != 1 {
                bail!("timed out waiting for the database migration lock");
            }
        }
        AuthDbBackend::Sqlite => {}
    }
    Ok(Some(connection))
}

async fn checked_migration_applied<E: DbExecutor + ?Sized>(
    db: &E,
    backend: AuthDbBackend,
    name: &str,
    checksum: &str,
) -> Result<bool> {
    if let Some(row) = query("SELECT checksum, dirty FROM _vsr_migration_integrity WHERE name = ?")
        .bind(name)
        .fetch_optional(db)
        .await?
    {
        if row.try_get::<i64, _>("dirty")? != 0 {
            bail!(
                "migration {name} has an incomplete non-transactional attempt; inspect and repair the database before retrying (see docs/src/migrations.md)"
            );
        }
        let recorded: String = row.try_get("checksum")?;
        if recorded != checksum {
            bail!(
                "checksum mismatch for applied migration {name}; restore the original SQL and create a new migration"
            );
        }
        if !migration_applied(db, backend, name).await? {
            bail!("inconsistent migration metadata for {name}");
        }
        return Ok(true);
    }
    if migration_applied(db, backend, name).await? {
        bail!(
            "migration {name} predates checksum tracking; verify its SQL against the deployed schema, then use `vsr migrate baseline --file <original.sql>` to explicitly trust it"
        );
    }
    Ok(false)
}

/// Explicitly establish a checksum for an already applied legacy migration.
pub async fn baseline_migration(
    database_url: &str,
    config_path: Option<&Path>,
    file: &Path,
) -> Result<()> {
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid migration filename")?;
    let sql = fs::read_to_string(file)?;
    let checksum = hex::encode(Sha256::digest(sql.as_bytes()));
    let pool = connect_pool(database_url, config_path).await?;
    let backend = detect_runtime_backend(&pool).await?;
    let _lock = migration_session_lock(&pool, backend).await?;
    ensure_migrations_table(&pool, backend).await?;
    let tx = pool.begin().await?;
    query("UPDATE _vsr_migration_lock SET id = id WHERE id = 1")
        .execute(&tx)
        .await?;
    if !migration_applied(&tx, backend, name).await? {
        bail!("cannot baseline unapplied migration {name}");
    }
    let tracked = query("SELECT checksum FROM _vsr_migration_integrity WHERE name = ?")
        .bind(name)
        .fetch_optional(&tx)
        .await?;
    if tracked.is_some() {
        bail!("migration {name} already has integrity metadata; baseline cannot overwrite it");
    }
    query("INSERT INTO _vsr_migration_integrity (name, checksum, dirty) VALUES (?, ?, 0)")
        .bind(name)
        .bind(checksum)
        .execute(&tx)
        .await?;
    tx.commit().await?;
    println!(
        "Recorded trusted baseline for {name}; historical SQL was not independently verified."
    );
    Ok(())
}

async fn detect_runtime_backend(pool: &DbPool) -> Result<AuthDbBackend> {
    match pool.sqlx_pool() {
        Some(pool) => {
            let connection = pool.acquire().await?;
            let backend_name = connection.backend_name().to_ascii_lowercase();
            if backend_name.contains("postgres") {
                Ok(AuthDbBackend::Postgres)
            } else if backend_name.contains("mysql") {
                Ok(AuthDbBackend::Mysql)
            } else if backend_name.contains("sqlite") {
                Ok(AuthDbBackend::Sqlite)
            } else {
                bail!("unsupported live database backend `{backend_name}`")
            }
        }
        #[cfg(feature = "turso-local")]
        None => Ok(AuthDbBackend::Sqlite),
        #[cfg(not(feature = "turso-local"))]
        None => bail!("Turso Local migrations require the `turso-local` feature"),
    }
}

async fn apply_named_migration(
    pool: &DbPool,
    backend: AuthDbBackend,
    name: &str,
    sql: &str,
) -> Result<ApplyResult> {
    let _lock = migration_session_lock(pool, backend).await?;
    ensure_migrations_table(pool, backend).await?;
    let checksum = hex::encode(Sha256::digest(sql.as_bytes()));
    if backend == AuthDbBackend::Mysql {
        if checked_migration_applied(pool, backend, name, &checksum).await? {
            return Ok(ApplyResult::Skipped);
        }
        query("INSERT INTO _vsr_migration_integrity (name, checksum, dirty) VALUES (?, ?, 1)")
            .bind(name)
            .bind(&checksum)
            .execute(pool)
            .await?;
        pool.execute_batch(sql).await.with_context(|| {
            format!(
                "migration {name} failed; MySQL DDL may be partially applied and is marked dirty"
            )
        })?;
        let tx = pool.begin().await?;
        query("INSERT INTO _vsr_migrations (name) VALUES (?)")
            .bind(name)
            .execute(&tx)
            .await?;
        query("UPDATE _vsr_migration_integrity SET dirty = 0 WHERE name = ?")
            .bind(name)
            .execute(&tx)
            .await?;
        tx.commit().await?;
        return Ok(ApplyResult::Applied);
    }

    let tx = pool
        .begin()
        .await
        .context("failed to start migration transaction")?;
    // First statement must be a write: SQLite obtains its writer lock before reading
    // status, avoiding a stale read transaction racing another migrator.
    query("UPDATE _vsr_migration_lock SET id = id WHERE id = 1")
        .execute(&tx)
        .await?;
    if checked_migration_applied(&tx, backend, name, &checksum).await? {
        tx.rollback().await?;
        return Ok(ApplyResult::Skipped);
    }

    tx.execute_batch(sql)
        .await
        .with_context(|| format!("failed to apply migration {name}"))?;

    let insert_sql = format!(
        "INSERT INTO {} (name) VALUES ({})",
        MIGRATIONS_TABLE,
        placeholder_for_backend(backend, 1)
    );
    query(&insert_sql)
        .bind(name)
        .execute(&tx)
        .await
        .with_context(|| format!("failed to record migration {name}"))?;
    query("INSERT INTO _vsr_migration_integrity (name, checksum, dirty) VALUES (?, ?, 0)")
        .bind(name)
        .bind(&checksum)
        .execute(&tx)
        .await?;

    tx.commit()
        .await
        .context("failed to commit migration transaction")?;

    Ok(ApplyResult::Applied)
}

fn placeholder_for_backend(backend: AuthDbBackend, index: usize) -> String {
    match backend {
        AuthDbBackend::Postgres => format!("${index}"),
        AuthDbBackend::Sqlite | AuthDbBackend::Mysql => "?".to_owned(),
    }
}

enum ApplyResult {
    Applied,
    Skipped,
}

#[cfg(test)]
#[allow(clippy::await_holding_lock)]
// Legacy environment fixtures; this exception is confined to tests.
#[allow(unsafe_code)]
mod tests {
    async fn check_integrity_and_concurrency(database_url: &str) {
        use super::*;
        let pool = connect_pool(database_url, None).await.unwrap();
        let other = connect_pool(database_url, None).await.unwrap();
        let backend = detect_runtime_backend(&pool).await.unwrap();
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let table = format!("probe_{suffix}");
        let name = format!("probe_{suffix}.sql");
        let sql = format!("CREATE TABLE {table} (id INTEGER PRIMARY KEY)");
        let (a, b) = tokio::join!(
            apply_named_migration(&pool, backend, &name, &sql),
            apply_named_migration(&other, backend, &name, &sql)
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        assert!(matches!(
            (a, b),
            (ApplyResult::Applied, ApplyResult::Skipped)
                | (ApplyResult::Skipped, ApplyResult::Applied)
        ));
        let mismatch =
            apply_named_migration(&pool, backend, &name, &(sql.clone() + "; -- changed")).await;
        assert!(
            mismatch
                .err()
                .unwrap()
                .to_string()
                .contains("checksum mismatch")
        );
        query("UPDATE _vsr_migration_integrity SET dirty = 1 WHERE name = ?")
            .bind(&name)
            .execute(&pool)
            .await
            .unwrap();
        let dirty = apply_named_migration(&pool, backend, &name, &sql).await;
        assert!(dirty.err().unwrap().to_string().contains("incomplete"));
        query("DELETE FROM _vsr_migration_integrity WHERE name = ?")
            .bind(&name)
            .execute(&pool)
            .await
            .unwrap();
        let legacy = apply_named_migration(&pool, backend, &name, &sql).await;
        assert!(
            legacy
                .err()
                .unwrap()
                .to_string()
                .contains("predates checksum")
        );
        let directory = std::env::temp_dir().join(format!("vsr-baseline-{suffix}"));
        fs::create_dir(&directory).unwrap();
        let file = directory.join(&name);
        fs::write(&file, &sql).unwrap();
        baseline_migration(database_url, None, &file).await.unwrap();
        assert!(matches!(
            apply_named_migration(&pool, backend, &name, &sql)
                .await
                .unwrap(),
            ApplyResult::Skipped
        ));
        assert!(baseline_migration(database_url, None, &file).await.is_err());
        fs::remove_dir_all(directory).unwrap();
        query(&format!("DROP TABLE {table}"))
            .execute(&pool)
            .await
            .unwrap();
        let broken_name = format!("broken_{suffix}.sql");
        let create = format!("CREATE TABLE broken_{suffix} (id INTEGER)");
        assert!(
            apply_named_migration(
                &pool,
                backend,
                &broken_name,
                &format!("{create}; INSERT INTO nonexistent_{suffix} VALUES (1)")
            )
            .await
            .is_err()
        );
        let retry = apply_named_migration(&pool, backend, &broken_name, &create).await;
        if backend == AuthDbBackend::Mysql {
            assert!(retry.err().unwrap().to_string().contains("incomplete"));
        } else {
            assert!(matches!(retry.unwrap(), ApplyResult::Applied));
        }
        query(&format!("DROP TABLE broken_{suffix}"))
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sqlite_migrations_detect_drift_and_serialize_independent_runners() {
        let path = std::env::temp_dir().join(format!("vsr-migrations-{}.db", uuid::Uuid::new_v4()));
        check_integrity_and_concurrency(&format!("sqlite:{}?mode=rwc", path.display())).await;
    }

    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL/MySQL database in VSR_TEST_DATABASE_URL"]
    async fn server_database_migration_integrity_and_concurrency() {
        check_integrity_and_concurrency(
            &std::env::var("VSR_TEST_DATABASE_URL").expect("provide an isolated test database"),
        )
        .await;
    }

    #[tokio::test]
    async fn sqlite_failed_migration_rolls_back_schema_and_tracking() {
        use super::*;
        let path = std::env::temp_dir().join(format!(
            "vsr-migration-rollback-{}.db",
            uuid::Uuid::new_v4()
        ));
        let pool = connect_pool(&format!("sqlite:{}?mode=rwc", path.display()), None)
            .await
            .unwrap();
        let backend = AuthDbBackend::Sqlite;
        assert!(
            apply_named_migration(
                &pool,
                backend,
                "failed.sql",
                "CREATE TABLE rolled_back (id INTEGER); INSERT INTO missing_table VALUES (1)"
            )
            .await
            .is_err()
        );
        assert!(matches!(
            apply_named_migration(
                &pool,
                backend,
                "failed.sql",
                "CREATE TABLE rolled_back (id INTEGER)"
            )
            .await
            .unwrap(),
            ApplyResult::Applied
        ));
    }

    use crate::commands::db::{connect_database, database_url_from_service_config};
    use rest_macro_core::auth::{AuthDbBackend, auth_management_migration_sql, auth_migration_sql};
    use rest_macro_core::authorization::{
        AUTHORIZATION_RUNTIME_ASSIGNMENT_EVENT_TABLE, AUTHORIZATION_RUNTIME_ASSIGNMENT_TABLE,
        authorization_runtime_migration_sql,
    };
    use rest_macro_core::compiler;
    use rest_macro_core::db::query_scalar;
    use sqlx::Row;
    use std::{path::PathBuf, sync::Mutex};

    use super::{
        BUILTIN_AUTH_MANAGEMENT_MIGRATION, BUILTIN_AUTH_MIGRATION, BUILTIN_AUTHZ_RUNTIME_MIGRATION,
        apply_auth_migration, apply_migrations, apply_setup_migrations, check_derive_migration,
        generate_authz_migration, generate_derive_migration, generate_diff_migration,
        inspect_live_schema, migration_files, normalize_sql_type, required_index_names,
    };

    fn env_lock() -> &'static Mutex<()> {
        crate::test_support::env_lock()
    }

    fn fixture_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    fn eon_path(path: &std::path::Path) -> String {
        path.to_string_lossy().replace('\\', "/")
    }

    #[test]
    fn normalize_sql_type_maps_boolean_by_backend() {
        assert_eq!(
            normalize_sql_type("BOOLEAN", AuthDbBackend::Sqlite),
            "INTEGER"
        );
        assert_eq!(normalize_sql_type("bool", AuthDbBackend::Mysql), "INTEGER");
        assert_eq!(
            normalize_sql_type("boolean", AuthDbBackend::Postgres),
            "BOOLEAN"
        );
        assert_eq!(
            normalize_sql_type("tinyint", AuthDbBackend::Mysql),
            "INTEGER"
        );
    }

    #[test]
    fn migration_files_only_returns_sorted_sql_files() {
        let root = std::env::temp_dir().join("migration_files_only_sql");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("temp dir should exist");
        std::fs::write(root.join("002_second.sql"), "").expect("sql file should be written");
        std::fs::write(root.join("001_first.sql"), "").expect("sql file should be written");
        std::fs::write(root.join("notes.txt"), "").expect("non-sql file should be written");

        let files = migration_files(&root).expect("migration files should load");
        let names = files
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect::<Vec<_>>();

        assert_eq!(names, vec!["001_first.sql", "002_second.sql"]);
    }

    #[test]
    fn required_index_names_include_declared_unique_and_composite_indexes() {
        let service = compiler::load_service_from_path(&fixture_path("unique_indexes_api.eon"))
            .expect("fixture should parse");
        let resource = &service.resources[0];
        let names = required_index_names(resource, &service.resources);

        assert!(names.contains("uidx_workspace_slug"));
        assert!(names.contains("uidx_workspace_tenant_id_slug"));
        assert!(names.contains("idx_workspace_status_published_at"));
    }

    #[test]
    fn generate_authz_migration_writes_runtime_assignment_table_sql() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_generate_authz_migration_{stamp}"));
        let output = root.join("0002_authz.sql");

        std::fs::create_dir_all(&root).expect("temp dir should exist");
        generate_authz_migration("sqlite::memory:", &output, false)
            .expect("authz migration should generate");

        let sql = std::fs::read_to_string(&output).expect("authz migration should be readable");
        assert!(sql.contains(&format!(
            "CREATE TABLE {AUTHORIZATION_RUNTIME_ASSIGNMENT_TABLE}"
        )));
        assert!(sql.contains("target_kind"));
        assert!(sql.contains("scope_value"));
    }

    #[tokio::test]
    async fn apply_migrations_executes_sql_and_records_state() {
        sqlx::any::install_default_drivers();

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_apply_migrations_{stamp}"));
        let database_path = root.join("app.db");
        let database_url = format!("sqlite:{}?mode=rwc", database_path.display());

        std::fs::create_dir_all(&root).expect("temp dir should exist");
        std::fs::write(
            root.join("001_init.sql"),
            "CREATE TABLE widget (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);\n\
             CREATE INDEX idx_widget_name ON widget (name);\n",
        )
        .expect("migration should be written");

        apply_migrations(&database_url, None, &root)
            .await
            .expect("migrations should apply");
        apply_migrations(&database_url, None, &root)
            .await
            .expect("reapplying should skip existing migrations");

        let pool = sqlx::AnyPool::connect(&database_url)
            .await
            .expect("database should connect");
        let table_exists = sqlx::query_scalar::<_, i64>(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'widget')",
        )
        .fetch_one(&pool)
        .await
        .expect("table lookup should succeed");
        assert_ne!(table_exists, 0);

        let applied = sqlx::query("SELECT name FROM _vsr_migrations ORDER BY name")
            .fetch_all(&pool)
            .await
            .expect("migration rows should exist");
        let names = applied
            .into_iter()
            .map(|row| row.get::<String, _>("name"))
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["001_init.sql"]);
    }

    #[tokio::test]
    async fn apply_auth_migration_creates_user_table_once() {
        sqlx::any::install_default_drivers();

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_apply_auth_migration_{stamp}"));
        let database_path = root.join("app.db");
        let database_url = format!("sqlite:{}?mode=rwc", database_path.display());

        std::fs::create_dir_all(&root).expect("temp dir should exist");

        apply_auth_migration(&database_url, None)
            .await
            .expect("auth migration should apply");
        apply_auth_migration(&database_url, None)
            .await
            .expect("reapplying should skip existing auth migration");

        let pool = sqlx::AnyPool::connect(&database_url)
            .await
            .expect("database should connect");
        let user_table_exists = sqlx::query_scalar::<_, i64>(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'user')",
        )
        .fetch_one(&pool)
        .await
        .expect("table lookup should succeed");
        assert_ne!(user_table_exists, 0);

        let applied = sqlx::query("SELECT name FROM _vsr_migrations ORDER BY name")
            .fetch_all(&pool)
            .await
            .expect("migration rows should exist");
        let names = applied
            .into_iter()
            .map(|row| row.get::<String, _>("name"))
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            vec![BUILTIN_AUTH_MIGRATION, BUILTIN_AUTH_MANAGEMENT_MIGRATION]
        );
    }

    #[tokio::test]
    async fn apply_setup_migrations_renders_service_schema_when_no_migrations_dir_exists() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_setup_rendered_service_{stamp}"));
        let schema = root.join("setup_rendered.eon");
        let database_path = root.join("var/data/setup_rendered.db");
        let database_url = format!("sqlite:{}?mode=rwc", database_path.display());

        if let Some(parent) = database_path.parent() {
            std::fs::create_dir_all(parent).expect("database dir should exist");
        }
        std::fs::write(
            &schema,
            format!(
                r#"module: "setup_rendered"
database: {{
    engine: {{
        kind: TursoLocal
        path: "{}"
    }}
}}
resources: [
    {{
        name: "Note"
        fields: [
            {{ name: "id", type: I64, id: true }}
            {{ name: "title", type: String }}
        ]
    }}
]
"#,
                eon_path(&database_path),
            ),
        )
        .expect("schema should be written");

        apply_setup_migrations(&database_url, Some(&schema))
            .await
            .expect("setup migrations should apply");

        let pool = connect_database(&database_url, Some(&schema))
            .await
            .expect("database should connect");
        let user_table_exists = query_scalar::<sqlx::Any, i64>(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'user')",
        )
        .fetch_one(&pool)
        .await
        .expect("user table lookup should succeed");
        let note_table_exists = query_scalar::<sqlx::Any, i64>(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'note')",
        )
        .fetch_one(&pool)
        .await
        .expect("resource table lookup should succeed");
        assert_ne!(user_table_exists, 0);
        assert_ne!(note_table_exists, 0);
    }

    #[tokio::test]
    async fn apply_setup_migrations_generates_auth_claim_columns_from_service_config() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var(
                "TURSO_ENCRYPTION_KEY",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            );
        }

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_setup_claim_columns_{stamp}"));
        std::fs::create_dir_all(&root).expect("temp root should exist");
        let schema = root.join("auth_claims_api.eon");
        std::fs::copy(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures/auth_claims_api.eon"),
            &schema,
        )
        .expect("fixture should copy");

        let database_url =
            database_url_from_service_config(&schema).expect("database url should resolve");
        apply_setup_migrations(&database_url, Some(&schema))
            .await
            .expect("setup migrations should apply");

        let pool = connect_database(&database_url, Some(&schema))
            .await
            .expect("database should connect");
        let user_columns = query_scalar::<sqlx::Any, i64>(
            "SELECT COUNT(*) FROM pragma_table_info('user') WHERE name IN ('tenant_scope', 'claim_workspace_id', 'is_staff', 'plan')",
        )
        .fetch_one(&pool)
        .await
        .expect("claim column lookup should succeed");
        assert_eq!(user_columns, 4);

        let claim_migration_applied = query_scalar::<sqlx::Any, i64>(
            "SELECT EXISTS(SELECT 1 FROM _vsr_migrations WHERE name = '0002_builtin_auth_claims.sql')",
        )
        .fetch_one(&pool)
        .await
        .expect("claim migration status should be queryable");
        assert_ne!(claim_migration_applied, 0);

        unsafe {
            std::env::remove_var("TURSO_ENCRYPTION_KEY");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn apply_setup_migrations_generates_runtime_authz_tables_from_service_config() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var(
                "TURSO_ENCRYPTION_KEY",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            );
        }
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_setup_authz_runtime_{stamp}"));
        std::fs::create_dir_all(&root).expect("temp root should exist");
        let schema = root.join("authz_management_api.eon");
        std::fs::copy(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures/authz_management_api.eon"),
            &schema,
        )
        .expect("fixture should copy");
        let database_url =
            database_url_from_service_config(&schema).expect("database url should resolve");

        apply_setup_migrations(&database_url, Some(&schema))
            .await
            .expect("setup migrations should apply");

        let pool = connect_database(&database_url, Some(&schema))
            .await
            .expect("database should connect");
        let authz_table_exists = query_scalar::<sqlx::Any, i64>(&format!(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '{AUTHORIZATION_RUNTIME_ASSIGNMENT_TABLE}')"
        ))
        .fetch_one(&pool)
        .await
        .expect("authz runtime table lookup should succeed");
        let authz_event_table_exists = query_scalar::<sqlx::Any, i64>(&format!(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '{AUTHORIZATION_RUNTIME_ASSIGNMENT_EVENT_TABLE}')"
        ))
        .fetch_one(&pool)
        .await
        .expect("authz runtime event table lookup should succeed");
        let authz_migration_applied = query_scalar::<sqlx::Any, i64>(&format!(
            "SELECT EXISTS(SELECT 1 FROM _vsr_migrations WHERE name = '{BUILTIN_AUTHZ_RUNTIME_MIGRATION}')"
        ))
        .fetch_one(&pool)
        .await
        .expect("authz runtime migration status should be queryable");

        assert_ne!(authz_table_exists, 0);
        assert_ne!(authz_event_table_exists, 0);
        assert_ne!(authz_migration_applied, 0);

        unsafe {
            std::env::remove_var("TURSO_ENCRYPTION_KEY");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn apply_setup_migrations_uses_bundled_migrations_when_present() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_setup_bundled_service_{stamp}"));
        let schema = root.join("bundle_service.eon");
        let migrations = root.join("migrations");
        let database_path = root.join("var/data/bundle_service.db");
        let database_url = format!("sqlite:{}?mode=rwc", database_path.display());

        std::fs::create_dir_all(&migrations).expect("migrations dir should exist");
        if let Some(parent) = database_path.parent() {
            std::fs::create_dir_all(parent).expect("database dir should exist");
        }
        std::fs::write(
            &schema,
            format!(
                r#"module: "bundle_service"
database: {{
    engine: {{
        kind: TursoLocal
        path: "{}"
    }}
}}
resources: [
    {{
        name: "Opportunity"
        fields: [
            {{ name: "id", type: I64, id: true }}
            {{ name: "title", type: String }}
        ]
    }}
]
"#,
                eon_path(&database_path),
            ),
        )
        .expect("schema should be written");
        std::fs::write(
            migrations.join("0000_auth.sql"),
            auth_migration_sql(AuthDbBackend::Sqlite),
        )
        .expect("auth migration should be written");
        std::fs::write(
            migrations.join("0001_auth_management.sql"),
            auth_management_migration_sql(AuthDbBackend::Sqlite),
        )
        .expect("auth management migration should be written");
        super::generate_migration(&schema, &migrations.join("0002_service.sql"), false)
            .expect("service migration should generate");

        apply_setup_migrations(&database_url, Some(&schema))
            .await
            .expect("setup migrations should apply");

        let pool = connect_database(&database_url, Some(&schema))
            .await
            .expect("database should connect");
        let user_table_exists = query_scalar::<sqlx::Any, i64>(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'user')",
        )
        .fetch_one(&pool)
        .await
        .expect("user table lookup should succeed");
        let opportunity_table_exists = query_scalar::<sqlx::Any, i64>(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'opportunity')",
        )
        .fetch_one(&pool)
        .await
        .expect("resource table lookup should succeed");
        assert_ne!(user_table_exists, 0);
        assert_ne!(opportunity_table_exists, 0);
    }

    #[tokio::test]
    async fn apply_setup_migrations_skips_built_in_authz_when_bundled_authz_migration_exists() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_setup_bundled_authz_{stamp}"));
        let schema = root.join("bundle_authz_service.eon");
        let migrations = root.join("migrations");
        let database_path = root.join("var/data/bundle_authz_service.db");
        let database_url = format!("sqlite:{}?mode=rwc", database_path.display());

        std::fs::create_dir_all(&migrations).expect("migrations dir should exist");
        if let Some(parent) = database_path.parent() {
            std::fs::create_dir_all(parent).expect("database dir should exist");
        }
        std::fs::write(
            &schema,
            format!(
                r#"module: "bundle_authz_service"
authorization: {{
    management_api: {{
        mount: "/authz/runtime"
    }}
    scopes: {{
        Family: {{
            description: "Family scope"
        }}
    }}
    permissions: {{
        FamilyRead: {{
            actions: ["Read"]
            resources: ["Opportunity"]
            scopes: ["Family"]
        }}
    }}
}}
database: {{
    engine: {{
        kind: TursoLocal
        path: "{}"
    }}
}}
resources: [
    {{
        name: "Opportunity"
        fields: [
            {{ name: "id", type: I64, id: true }}
            {{ name: "family_id", type: I64 }}
            {{ name: "title", type: String }}
        ]
    }}
]
"#,
                eon_path(&database_path),
            ),
        )
        .expect("schema should be written");
        std::fs::write(
            migrations.join("0000_auth.sql"),
            auth_migration_sql(AuthDbBackend::Sqlite),
        )
        .expect("auth migration should be written");
        std::fs::write(
            migrations.join("0001_auth_management.sql"),
            auth_management_migration_sql(AuthDbBackend::Sqlite),
        )
        .expect("auth management migration should be written");
        std::fs::write(
            migrations.join("0002_runtime_authz.sql"),
            authorization_runtime_migration_sql(AuthDbBackend::Sqlite),
        )
        .expect("authz migration should be written");
        super::generate_migration(&schema, &migrations.join("0003_service.sql"), false)
            .expect("service migration should generate");

        apply_setup_migrations(&database_url, Some(&schema))
            .await
            .expect("setup migrations should apply");

        let pool = connect_database(&database_url, Some(&schema))
            .await
            .expect("database should connect");
        let bundled_authz_applied = query_scalar::<sqlx::Any, i64>(
            "SELECT COUNT(*) FROM _vsr_migrations WHERE name = '0002_runtime_authz.sql'",
        )
        .fetch_one(&pool)
        .await
        .expect("bundled authz migration status should be queryable");
        let builtin_authz_applied = query_scalar::<sqlx::Any, i64>(&format!(
            "SELECT COUNT(*) FROM _vsr_migrations WHERE name = '{BUILTIN_AUTHZ_RUNTIME_MIGRATION}'"
        ))
        .fetch_one(&pool)
        .await
        .expect("builtin authz migration status should be queryable");
        assert_eq!(bundled_authz_applied, 1);
        assert_eq!(builtin_authz_applied, 0);
    }

    #[test]
    fn generate_and_check_derive_migration_support_excluded_tables() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_generate_derive_{stamp}"));
        let src_dir = root.join("src");
        let output = root.join("0001_resources.sql");

        std::fs::create_dir_all(&src_dir).expect("temp dir should exist");
        std::fs::write(
            src_dir.join("models.rs"),
            r#"
            use very_simple_rest::prelude::*;

            #[derive(Debug, Clone, Serialize, Deserialize, FromRow, RestApi)]
            #[rest_api(table = "user", id = "id", db = "sqlite")]
            struct User {
                id: Option<i64>,
                email: String,
                password_hash: String,
                role: String,
            }

            #[derive(Debug, Clone, Serialize, Deserialize, FromRow, RestApi)]
            #[rest_api(table = "post", id = "id", db = "sqlite")]
            struct Post {
                id: Option<i64>,
                title: String,
            }
            "#,
        )
        .expect("source file should be written");

        generate_derive_migration(&src_dir, &output, false, &["user".to_owned()])
            .expect("derive migration should generate");

        let sql = std::fs::read_to_string(&output).expect("migration file should exist");
        assert!(sql.contains("CREATE TABLE post"));
        assert!(!sql.contains("CREATE TABLE user"));

        check_derive_migration(&src_dir, &output, &["user".to_owned()])
            .expect("derive migration should match");
    }

    #[test]
    fn generate_diff_migration_emits_additive_changes_only() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_generate_diff_{stamp}"));
        let previous = root.join("owned_api.eon");
        let next = root.join("owned_api_v2.eon");
        let output = root.join("0002_additive.sql");
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");

        std::fs::create_dir_all(&root).expect("temp dir should exist");
        std::fs::copy(fixtures.join("owned_api.eon"), &previous).expect("previous schema copied");
        std::fs::copy(fixtures.join("owned_api_v2.eon"), &next).expect("next schema copied");

        generate_diff_migration(&previous, &next, &output, false, &[])
            .expect("diff migration should generate");

        let sql = std::fs::read_to_string(&output).expect("diff migration should exist");
        assert!(sql.contains("ALTER TABLE owned_post ADD COLUMN subtitle TEXT;"));
        assert!(sql.contains("CREATE TABLE audit_log"));
    }

    #[tokio::test]
    async fn inspect_live_schema_accepts_matching_sqlite_schema() {
        sqlx::any::install_default_drivers();

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_inspect_live_match_{stamp}"));
        let schema = root.join("owned_api.eon");
        let migrations = root.join("migrations");
        let output = migrations.join("0001_owned.sql");
        let database_path = root.join("app.db");
        let database_url = format!("sqlite:{}?mode=rwc", database_path.display());
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");

        std::fs::create_dir_all(&migrations).expect("temp dir should exist");
        std::fs::copy(fixtures.join("owned_api.eon"), &schema).expect("schema should copy");

        super::generate_migration(&schema, &output, false).expect("migration should generate");
        apply_migrations(&database_url, None, &migrations)
            .await
            .expect("migration should apply");

        inspect_live_schema(&database_url, None, &schema, &[])
            .await
            .expect("live schema should match");
    }

    #[tokio::test]
    async fn inspect_live_schema_reports_missing_live_objects() {
        sqlx::any::install_default_drivers();

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_inspect_live_drift_{stamp}"));
        let previous = root.join("owned_api.eon");
        let next = root.join("owned_api_v2.eon");
        let migrations = root.join("migrations");
        let output = migrations.join("0001_owned.sql");
        let database_path = root.join("app.db");
        let database_url = format!("sqlite:{}?mode=rwc", database_path.display());
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");

        std::fs::create_dir_all(&migrations).expect("temp dir should exist");
        std::fs::copy(fixtures.join("owned_api.eon"), &previous).expect("schema should copy");
        std::fs::copy(fixtures.join("owned_api_v2.eon"), &next).expect("schema should copy");

        super::generate_migration(&previous, &output, false).expect("migration should generate");
        apply_migrations(&database_url, None, &migrations)
            .await
            .expect("migration should apply");

        let error = inspect_live_schema(&database_url, None, &next, &[])
            .await
            .expect_err("live schema drift should be reported");
        let message = error.to_string();
        assert!(message.contains("missing column `subtitle`"));
        assert!(message.contains("missing table `audit_log`"));
    }

    #[tokio::test]
    async fn inspect_live_schema_accepts_matching_sqlite_relation_actions() {
        sqlx::any::install_default_drivers();

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_inspect_live_rel_match_{stamp}"));
        let schema = root.join("cascade_api.eon");
        let migrations = root.join("migrations");
        let output = migrations.join("0001_cascade.sql");
        let database_path = root.join("app.db");
        let database_url = format!("sqlite:{}?mode=rwc", database_path.display());
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");

        std::fs::create_dir_all(&migrations).expect("temp dir should exist");
        std::fs::copy(fixtures.join("cascade_api.eon"), &schema).expect("schema should copy");

        super::generate_migration(&schema, &output, false).expect("migration should generate");
        apply_migrations(&database_url, None, &migrations)
            .await
            .expect("migration should apply");

        inspect_live_schema(&database_url, None, &schema, &[])
            .await
            .expect("live schema should match");
    }

    #[tokio::test]
    async fn inspect_live_schema_reports_relation_delete_drift() {
        sqlx::any::install_default_drivers();

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_inspect_live_rel_drift_{stamp}"));
        let schema = root.join("cascade_api.eon");
        let database_path = root.join("app.db");
        let database_url = format!("sqlite:{}?mode=rwc", database_path.display());
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");

        std::fs::create_dir_all(&root).expect("temp dir should exist");
        std::fs::copy(fixtures.join("cascade_api.eon"), &schema).expect("schema should copy");

        let pool = sqlx::AnyPool::connect(&database_url)
            .await
            .expect("database should connect");
        sqlx::raw_sql(
            r#"
            CREATE TABLE parent (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL
            );

            CREATE TABLE child (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                parent_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                FOREIGN KEY (parent_id) REFERENCES parent(id)
            );
            "#,
        )
        .execute(&pool)
        .await
        .expect("schema should apply");

        let error = inspect_live_schema(&database_url, None, &schema, &[])
            .await
            .expect_err("live relation drift should be reported");
        let message = error.to_string();
        assert!(message.contains("foreign key `parent_id` on `child` has ON DELETE `NO ACTION`"));
        assert!(message.contains("`CASCADE` was expected"));
    }

    #[tokio::test]
    async fn apply_migrations_uses_turso_local_config_path() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_apply_turso_local_{stamp}"));
        let schema = root.join("turso_local_api.eon");
        let migrations = root.join("migrations");
        let output = migrations.join("0001_turso_local.sql");
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");

        std::fs::create_dir_all(&migrations).expect("temp dir should exist");
        std::fs::copy(fixtures.join("turso_local_api.eon"), &schema).expect("schema should copy");

        super::generate_migration(&schema, &output, false).expect("migration should generate");
        let database_url =
            database_url_from_service_config(&schema).expect("service database url should resolve");

        apply_migrations(&database_url, Some(&schema), &migrations)
            .await
            .expect("migration should apply through the Turso local adapter");

        let pool = connect_database(&database_url, Some(&schema))
            .await
            .expect("database should connect through the Turso local adapter");
        let table_exists = query_scalar::<sqlx::Any, i64>(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'note')",
        )
        .fetch_one(&pool)
        .await
        .expect("table lookup should succeed");
        assert_ne!(table_exists, 0);
    }

    #[tokio::test]
    async fn apply_migrations_uses_encrypted_turso_local_config_path() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vsr_apply_turso_local_encrypted_{stamp}"));
        let schema = root.join("turso_local_encrypted_api.eon");
        let migrations = root.join("migrations");
        let output = migrations.join("0001_turso_local_encrypted.sql");
        let database_path = root.join("var/data/turso_local_encrypted.db");
        let env_var = format!("VSR_TURSO_ENCRYPTED_KEY_{stamp}");
        let key = "d1bbfda4f589dc9daaf004fe21111e00dc00c98237102f5c7002a5669fc76327";

        std::fs::create_dir_all(&migrations).expect("temp dir should exist");
        if let Some(parent) = database_path.parent() {
            std::fs::create_dir_all(parent).expect("database dir should exist");
        }
        unsafe {
            std::env::set_var(&env_var, key);
        }
        std::fs::write(
            &schema,
            format!(
                r#"module: "turso_local_encrypted_runtime"
database: {{
    engine: {{
        kind: TursoLocal
        path: "{}"
        encryption_key_env: "{}"
    }}
}}
resources: [
    {{
        name: "SecretNote"
        fields: [
            {{ name: "id", type: I64, id: true }}
            {{ name: "title", type: String }}
        ]
    }}
]
"#,
                eon_path(&database_path),
                env_var,
            ),
        )
        .expect("schema should be written");

        super::generate_migration(&schema, &output, false).expect("migration should generate");
        let database_url =
            database_url_from_service_config(&schema).expect("service database url should resolve");

        apply_auth_migration(&database_url, Some(&schema))
            .await
            .expect("auth migration should apply through the encrypted Turso local adapter");
        apply_migrations(&database_url, Some(&schema), &migrations)
            .await
            .expect("migration should apply through the encrypted Turso local adapter");

        let pool = connect_database(&database_url, Some(&schema))
            .await
            .expect("database should connect through the encrypted Turso local adapter");
        let user_table_exists = query_scalar::<sqlx::Any, i64>(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'user')",
        )
        .fetch_one(&pool)
        .await
        .expect("user table lookup should succeed");
        let secret_note_exists = query_scalar::<sqlx::Any, i64>(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'secret_note')",
        )
        .fetch_one(&pool)
        .await
        .expect("resource table lookup should succeed");
        assert_ne!(user_table_exists, 0);
        assert_ne!(secret_note_exists, 0);

        unsafe {
            std::env::remove_var(&env_var);
        }
    }
}
