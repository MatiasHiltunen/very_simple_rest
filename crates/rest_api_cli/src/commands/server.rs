mod outputs;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::Duration;

use brotli::CompressorWriter;
use colored::Colorize;
use flate2::{Compression, write::GzEncoder};
use rest_macro_core::auth::{
    AuthDbBackend, AuthEmailProvider, auth_jwt_signing_secret_ref, auth_management_migration_sql,
    auth_migration_sql,
};
use rest_macro_core::compiler::{
    self, BuildArtifactPathConfig, BuildCacheCleanupStrategy, BuildLtoMode, DbBackend,
    OpenApiSpecOptions, ServiceSpec,
};
use rest_macro_core::database::{
    DatabaseEngine, service_base_dir_from_config_path, sqlite_url_for_path,
};
use rest_macro_core::security::DEFAULT_ANON_CLIENT_KEY_ENV;
use rest_macro_core::tls::{
    DEFAULT_TLS_CERT_PATH, DEFAULT_TLS_CERT_PATH_ENV, DEFAULT_TLS_KEY_PATH,
    DEFAULT_TLS_KEY_PATH_ENV,
};
use syn::{parse_str, parse2};
use uuid::Uuid;

use crate::commands::client;
use crate::error::{Error, Result};

const LOCAL_DEP_PATH_ENV: &str = "VSR_LOCAL_DEP_PATH";
const REPO_GIT_URL: &str = "https://github.com/MatiasHiltunen/very_simple_rest.git";
const RELEASE_TAG_PREFIX: &str = "vsra-v";
const CARGO_BUILD_RETRY_DELAYS_MS: &[u64] = &[200, 500, 1_000];
const BUILD_ARTIFACT_DIR_SUFFIX: &str = ".bundle";
const DEFAULT_BUILD_CACHE_DIR: &str = ".vsr-build";
const PRECOMPRESSED_BROTLI_SUFFIX: &str = ".br";
const PRECOMPRESSED_GZIP_SUFFIX: &str = ".gz";
const BROTLI_BUFFER_SIZE: usize = 4096;
const BROTLI_QUALITY: u32 = 5;
const BROTLI_LGWIN: u32 = 22;

struct BuildCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

pub fn emit_server_project(
    input: &Path,
    output_dir: &Path,
    package_name: Option<String>,
    include_builtin_auth: bool,
    force: bool,
) -> Result<()> {
    let emitted = emit_server_project_inner(
        input,
        output_dir,
        package_name,
        include_builtin_auth,
        force,
        false,
    )?;
    println!(
        "{} {}",
        "Generated server project:".green().bold(),
        emitted.project_dir.display()
    );
    Ok(())
}

pub fn expand_server_code(input: &Path, output: Option<&Path>, force: bool) -> Result<PathBuf> {
    let resolved_output = resolve_expanded_output_path(input, output);
    let absolute_output = if resolved_output.is_absolute() {
        resolved_output
    } else {
        std::env::current_dir()
            .map_err(Error::Io)?
            .join(resolved_output)
    };

    let absolute_input = if input.is_absolute() {
        input.to_path_buf()
    } else {
        std::env::current_dir().map_err(Error::Io)?.join(input)
    };

    prepare_output_file(&absolute_output, force)?;
    let runtime_crate = parse_str("very_simple_rest")
        .map_err(|error| Error::Unknown(format!("invalid runtime crate path: {error}")))?;
    let tokens =
        compiler::expand_service_from_path(&absolute_input, runtime_crate).map_err(|error| {
            Error::Config(format!(
                "failed to expand `{}` into generated Rust: {error}",
                absolute_input.display()
            ))
        })?;
    let parsed = parse2::<syn::File>(tokens).map_err(|error| {
        Error::Unknown(format!(
            "compiler expansion for `{}` did not parse as a Rust file: {error}",
            absolute_input.display()
        ))
    })?;
    let rendered = prettyplease::unparse(&parsed);
    write_file(&absolute_output, &rendered)?;
    println!(
        "{} {}",
        "Generated expanded server code:".green().bold(),
        absolute_output.display()
    );
    Ok(absolute_output)
}

#[allow(clippy::too_many_arguments)]
pub fn build_server_binary_with_defaults(
    input: &Path,
    output: Option<&Path>,
    package_name: Option<String>,
    build_dir: Option<PathBuf>,
    include_builtin_auth: bool,
    release: bool,
    target: Option<String>,
    keep_build_dir: bool,
    force: bool,
) -> Result<PathBuf> {
    let service = compiler::load_service_from_path(input)
        .map_err(|error| Error::Config(format!("failed to load `{}`: {error}", input.display())))?;
    let resolved_output =
        resolve_binary_output_path(input, &service, output, package_name.as_deref())?;
    let resolved_package_name = resolve_generated_package_name(input, package_name.as_deref())?;
    let build_root = resolve_build_cache_root(
        input,
        &service,
        &resolved_package_name,
        build_dir.as_deref(),
    )?;
    let bundle_output =
        resolve_bundle_output_path(input, &service, &resolved_output, output.is_some())?;

    let managed = output.is_none();
    let refresh = managed && outputs::unchanged(&build_root, &resolved_output, &bundle_output);
    let force = force || refresh;
    if !force
        && (resolved_output.symlink_metadata().is_ok() || bundle_output.symlink_metadata().is_ok())
    {
        return Err(Error::Config(
            "build output already exists or was edited (pass --force to replace it)".into(),
        ));
    }
    let keep_receipt = managed
        && (keep_build_dir
            || !matches!(
                service.build.artifacts.cache.cleanup,
                BuildCacheCleanupStrategy::RemoveOnSuccess
            ));
    build_server_binary_from_resolved(
        input,
        &resolved_output,
        &bundle_output,
        &build_root,
        service.build.artifacts.cache.cleanup,
        package_name,
        include_builtin_auth,
        release,
        target,
        keep_build_dir,
        force,
    )?;
    if keep_receipt {
        outputs::remember(&build_root, &resolved_output, &bundle_output).map_err(Error::Io)?;
    }
    Ok(resolved_output)
}

#[allow(clippy::too_many_arguments)]
pub fn build_server_binary(
    input: &Path,
    output: &Path,
    package_name: Option<String>,
    build_dir: Option<PathBuf>,
    include_builtin_auth: bool,
    release: bool,
    target: Option<String>,
    keep_build_dir: bool,
    force: bool,
) -> Result<()> {
    let service = compiler::load_service_from_path(input)
        .map_err(|error| Error::Config(format!("failed to load `{}`: {error}", input.display())))?;
    let resolved_package_name = resolve_generated_package_name(input, package_name.as_deref())?;
    let output = resolve_absolute_path(output)?;
    if output.exists() && !force {
        return Err(Error::Config(format!(
            "output binary already exists: {} (pass --force to overwrite)",
            output.display()
        )));
    }

    let build_root = resolve_build_cache_root(
        input,
        &service,
        &resolved_package_name,
        build_dir.as_deref(),
    )?;
    let bundle_output = build_artifact_dir(&output)?;

    build_server_binary_from_resolved(
        input,
        &output,
        &bundle_output,
        &build_root,
        service.build.artifacts.cache.cleanup,
        package_name,
        include_builtin_auth,
        release,
        target,
        keep_build_dir,
        force,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_server_binary_from_resolved(
    input: &Path,
    output: &Path,
    bundle_output: &Path,
    build_root: &Path,
    cache_cleanup: BuildCacheCleanupStrategy,
    package_name: Option<String>,
    include_builtin_auth: bool,
    release: bool,
    target: Option<String>,
    keep_build_dir: bool,
    force: bool,
) -> Result<()> {
    if matches!(cache_cleanup, BuildCacheCleanupStrategy::CleanBeforeBuild) && build_root.exists() {
        fs::remove_dir_all(build_root).map_err(Error::Io)?;
    }

    let project_dir = build_root.join("project");
    let target_dir = build_root.join("target");

    println!(
        "{} {}",
        "Using build cache in".cyan().bold(),
        build_root.display()
    );
    println!(
        "{} {}",
        "Generating temporary server project in".cyan().bold(),
        project_dir.display()
    );
    let emitted = emit_server_project_inner(
        input,
        &project_dir,
        package_name,
        include_builtin_auth,
        true,
        true,
    )?;

    println!(
        "{} {}",
        "Running cargo build in".cyan().bold(),
        emitted.project_dir.display()
    );
    let output_result = run_generated_project_build(
        &emitted.project_dir,
        &target_dir,
        release,
        target.as_deref(),
    )?;
    if !output_result.status.success() {
        let stdout = String::from_utf8_lossy(&output_result.stdout);
        let stderr = String::from_utf8_lossy(&output_result.stderr);
        return Err(Error::Unknown(format!(
            "cargo build failed for generated server project\nstdout:\n{stdout}\nstderr:\n{stderr}"
        )));
    }

    let profile_dir = if release { "release" } else { "debug" };
    let mut binary_path = target_dir;
    if let Some(target) = &target {
        binary_path = binary_path.join(target);
    }
    binary_path = binary_path
        .join(profile_dir)
        .join(binary_file_name(&emitted.package_name));

    if !binary_path.exists() {
        return Err(Error::Unknown(format!(
            "cargo build succeeded but the binary was not found at {}",
            binary_path.display()
        )));
    }

    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent).map_err(Error::Io)?;
    }
    println!(
        "{} {}",
        "Copying built binary to".cyan().bold(),
        output.display()
    );
    // Replace the executable atomically. This avoids truncating a linked file
    // and lets an already running instance retain its original executable.
    let binary = tempfile::NamedTempFile::new_in(output.parent().unwrap_or_else(|| Path::new(".")))
        .map_err(Error::Io)?;
    fs::copy(&binary_path, binary.path()).map_err(Error::Io)?;
    println!(
        "{} {}",
        "Exporting runtime artifacts next to".cyan().bold(),
        bundle_output.display()
    );
    let artifact_dir =
        export_generated_runtime_artifacts(&emitted.project_dir, bundle_output, force)?;
    binary
        .persist(output)
        .map_err(|error| Error::Io(error.error))?;

    if keep_build_dir {
        println!(
            "{} {}",
            "Preserved generated project cache in".cyan().bold(),
            project_dir.display()
        );
    } else if matches!(cache_cleanup, BuildCacheCleanupStrategy::RemoveOnSuccess)
        && build_root.exists()
    {
        fs::remove_dir_all(build_root).map_err(Error::Io)?;
    }

    client::generate_automated_typescript_client_for_build(input)
        .map_err(|error| Error::Unknown(error.to_string()))?;

    println!(
        "{} {}",
        "Built server binary:".green().bold(),
        output.display()
    );
    println!(
        "{} {}",
        "Exported runtime artifacts:".green().bold(),
        artifact_dir.display()
    );

    Ok(())
}

pub fn clean_build_cache(input: Option<&Path>, build_dir: Option<&Path>) -> Result<PathBuf> {
    let cache_root = resolve_clean_build_cache_root(input, build_dir)?;
    if !cache_root.exists() {
        println!(
            "{} {}",
            "No build cache found at".yellow().bold(),
            cache_root.display()
        );
        return Ok(cache_root);
    }

    fs::remove_dir_all(&cache_root).map_err(Error::Io)?;
    println!(
        "{} {}",
        "Removed build cache:".green().bold(),
        cache_root.display()
    );
    Ok(cache_root)
}

struct EmittedProject {
    project_dir: PathBuf,
    package_name: String,
}

fn emit_server_project_inner(
    input: &Path,
    output_dir: &Path,
    package_name: Option<String>,
    include_builtin_auth: bool,
    force: bool,
    reuse_existing_project: bool,
) -> Result<EmittedProject> {
    let service = compiler::load_service_from_path(input)
        .map_err(|error| Error::Config(format!("failed to load `{}`: {error}", input.display())))?;
    let backend = detect_backend(&service)?;
    ensure_auth_is_compatible(&service, include_builtin_auth)?;
    ensure_database_engine_is_compatible(&service, backend)?;

    let package_name = resolve_generated_package_name(input, package_name.as_deref())?;
    let eon_file_name = input
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("service.eon")
        .to_owned();

    if reuse_existing_project {
        prepare_cached_project_dir(output_dir)?;
        remove_stale_root_eon_files(output_dir, &eon_file_name)?;
        remove_stale_generated_migrations(output_dir, include_builtin_auth)?;
    } else {
        prepare_output_dir(output_dir, force)?;
    }

    let mut input_content = fs::read_to_string(input).map_err(Error::Io)?;
    let migration_sql = compiler::render_service_migration_sql(&service)
        .map_err(|error| Error::Config(format!("failed to render migration SQL: {error}")))?;
    let openapi_json = compiler::render_service_openapi_json(
        &service,
        &OpenApiSpecOptions::new(package_name.clone(), "1.0.0", "/api")
            .with_builtin_auth(include_builtin_auth),
    )
    .map_err(|error| Error::Config(format!("failed to render OpenAPI JSON: {error}")))?;
    let module_name = service.module_ident.to_string();

    fs::create_dir_all(output_dir.join("src")).map_err(Error::Io)?;
    fs::create_dir_all(output_dir.join("migrations")).map_err(Error::Io)?;

    write_file_if_changed(
        &output_dir.join("Cargo.toml"),
        &render_cargo_toml(&package_name, &service, backend)?,
    )?;
    write_generated_cargo_config(output_dir, &service)?;
    if let Some(workflow) = &service.workflow {
        if !include_builtin_auth {
            return Err(Error::Config("workflow requires built-in auth".into()));
        }
        let root = service_base_dir_from_config_path(input);
        // The build project is self-contained. Private sources are embedded in
        // the executable, never exported into the public asset bundle.
        let mut document =
            vsr_schema_doc::parse_eon_document(&input_content).map_err(Error::Config)?;
        let target = document
            .workflow
            .as_mut()
            .ok_or_else(|| Error::Config("missing workflow".to_owned()))?;
        for (source, path, output) in [
            (&workflow.script, &mut target.script, "src/workflow.js"),
            (&workflow.data, &mut target.data, "src/workflow.json"),
            (&workflow.asset, &mut target.asset, "src/workflow.bin"),
        ] {
            let bytes = fs::read(root.join(source)).map_err(Error::Io)?;
            let dest = output_dir.join(output);
            if fs::read(&dest).ok().as_deref() != Some(&bytes) {
                fs::write(dest, bytes).map_err(Error::Io)?;
            }
            *path = output.to_owned();
        }
        input_content = vsr_schema_doc::render_canonical_eon(&document).map_err(Error::Config)?;
    }
    let generated_include_path = format!("../{eon_file_name}");
    write_file_if_changed(
        &output_dir.join("src/generated.rs"),
        &render_generated_module(&service, &generated_include_path)?,
    )?;
    write_file_if_changed(
        &output_dir.join("src/main.rs"),
        &render_main_rs(&service, &module_name, include_builtin_auth),
    )?;
    write_file_if_changed(&output_dir.join(&eon_file_name), &input_content)?;
    write_file_if_changed(
        &output_dir.join(".env.example"),
        &render_env_example(&service, backend, include_builtin_auth),
    )?;
    write_file_if_changed(
        &output_dir.join(".gitignore"),
        "target/\n.env\ncerts/\n*.db\n*.db-shm\n*.db-wal\n",
    )?;
    write_file_if_changed(
        &output_dir.join("README.md"),
        &render_project_readme(&package_name, &service, backend, include_builtin_auth),
    )?;
    write_file_if_changed(&output_dir.join("openapi.json"), &openapi_json)?;
    copy_configured_static_dirs(input, output_dir, &service)?;
    copy_configured_tls_files(input, output_dir, &service)?;
    if include_builtin_auth {
        write_file_if_changed(
            &output_dir.join("migrations/0000_auth.sql"),
            &auth_migration_sql(auth_backend(backend)),
        )?;
        write_file_if_changed(
            &output_dir.join("migrations/0001_auth_management.sql"),
            &auth_management_migration_sql(auth_backend(backend)),
        )?;
    }
    let authored = input
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("migrations");
    let generated_dir = output_dir.join("migrations");
    let mut migration_names = std::collections::BTreeSet::new();
    if authored.is_dir() {
        for entry in fs::read_dir(authored).map_err(Error::Io)? {
            let entry = entry.map_err(Error::Io)?;
            if entry.path().extension().and_then(|ext| ext.to_str()) == Some("sql")
                && entry.file_type().map_err(Error::Io)?.is_file()
            {
                let contents = fs::read_to_string(entry.path()).map_err(Error::Io)?;
                let target = generated_dir.join(entry.file_name());
                if target.exists() && fs::read_to_string(&target).map_err(Error::Io)? != contents {
                    return Err(Error::Config(format!(
                        "migration {} differs in the existing build directory; use a fresh build directory",
                        target.display()
                    )));
                }
                write_file_if_changed(&target, &contents)?;
                migration_names.insert(entry.file_name());
            }
        }
    }
    if migration_names.is_empty() {
        let name = if include_builtin_auth {
            "0002_service.sql"
        } else {
            "0001_service.sql"
        };
        write_file_if_changed(&generated_dir.join(name), &migration_sql)?;
        migration_names.insert(name.into());
    }
    if include_builtin_auth {
        migration_names.extend(["0000_auth.sql".into(), "0001_auth_management.sql".into()]);
    }
    for entry in fs::read_dir(&generated_dir).map_err(Error::Io)? {
        let entry = entry.map_err(Error::Io)?;
        if entry.path().extension().and_then(|ext| ext.to_str()) == Some("sql")
            && !migration_names.contains(&entry.file_name())
        {
            return Err(Error::Config(format!(
                "unexpected cached migration {}; use a fresh build directory",
                entry.path().display()
            )));
        }
    }

    Ok(EmittedProject {
        project_dir: output_dir.to_path_buf(),
        package_name,
    })
}

fn write_file(path: &Path, contents: &str) -> Result<()> {
    fs::write(path, contents).map_err(Error::Io)
}

fn write_file_if_changed(path: &Path, contents: &str) -> Result<()> {
    if matches!(fs::read_to_string(path), Ok(existing) if existing == contents) {
        return Ok(());
    }
    write_file(path, contents)
}

fn write_generated_cargo_config(output_dir: &Path, service: &ServiceSpec) -> Result<()> {
    let config_path = output_dir.join(".cargo/config.toml");
    if let Some(config) = render_cargo_config_toml(service) {
        if let Some(parent) = config_path.parent() {
            fs::create_dir_all(parent).map_err(Error::Io)?;
        }
        write_file_if_changed(&config_path, &config)?;
    } else if config_path.exists() {
        fs::remove_file(&config_path).map_err(Error::Io)?;
    }

    let cargo_dir = output_dir.join(".cargo");
    if cargo_dir.exists()
        && fs::read_dir(&cargo_dir)
            .map_err(Error::Io)?
            .next()
            .transpose()
            .map_err(Error::Io)?
            .is_none()
    {
        fs::remove_dir(&cargo_dir).map_err(Error::Io)?;
    }

    Ok(())
}

fn export_generated_runtime_artifacts(
    project_dir: &Path,
    artifact_dir: &Path,
    force: bool,
) -> Result<PathBuf> {
    prepare_output_dir(artifact_dir, force)?;

    for file_name in [".env.example", "README.md", "openapi.json"] {
        let source = project_dir.join(file_name);
        if source.exists() {
            fs::copy(&source, artifact_dir.join(file_name)).map_err(Error::Io)?;
        }
    }

    let service = load_emitted_service_spec(project_dir)?;
    // The EON of an embedded workflow references build-only files.
    if !service.as_ref().is_some_and(|s| s.workflow.is_some()) {
        for entry in fs::read_dir(project_dir).map_err(Error::Io)? {
            let entry = entry.map_err(Error::Io)?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("eon") {
                fs::copy(&path, artifact_dir.join(entry.file_name())).map_err(Error::Io)?;
            }
        }
    }

    let migrations = project_dir.join("migrations");
    if migrations.exists() {
        copy_dir_recursive(&migrations, &artifact_dir.join("migrations"))?;
    }

    copy_generated_static_artifacts(project_dir, artifact_dir, service.as_ref())?;
    generate_precompressed_static_artifacts(artifact_dir, service.as_ref())?;
    copy_generated_tls_artifacts(project_dir, artifact_dir, service.as_ref())?;

    Ok(artifact_dir.to_path_buf())
}

fn copy_generated_static_artifacts(
    project_dir: &Path,
    artifact_dir: &Path,
    service: Option<&ServiceSpec>,
) -> Result<()> {
    let Some(service) = service else {
        return Ok(());
    };

    for relative_dir in configured_static_relative_dirs(service) {
        let source = project_dir.join(&relative_dir);
        if !source.exists() {
            return Err(Error::Config(format!(
                "emitted project is missing copied static dir: {}",
                source.display()
            )));
        }

        copy_dir_recursive(&source, &artifact_dir.join(&relative_dir))?;
    }

    Ok(())
}

fn generate_precompressed_static_artifacts(
    artifact_dir: &Path,
    service: Option<&ServiceSpec>,
) -> Result<()> {
    let Some(service) = service else {
        return Ok(());
    };
    if !service.runtime.compression.static_precompressed {
        return Ok(());
    }

    for relative_dir in configured_static_relative_dirs(service) {
        let static_dir = artifact_dir.join(&relative_dir);
        if !static_dir.exists() {
            return Err(Error::Config(format!(
                "runtime bundle is missing copied static dir for compression: {}",
                static_dir.display()
            )));
        }
        generate_precompressed_static_dir(&static_dir)?;
    }

    Ok(())
}

fn copy_generated_tls_artifacts(
    project_dir: &Path,
    artifact_dir: &Path,
    service: Option<&ServiceSpec>,
) -> Result<()> {
    let Some(service) = service else {
        return Ok(());
    };

    for relative_path in configured_tls_relative_paths(service) {
        let source = project_dir.join(&relative_path);
        if !source.exists() {
            continue;
        }
        copy_runtime_file(&source, &artifact_dir.join(&relative_path), "TLS asset")?;
    }

    Ok(())
}

fn load_emitted_service_spec(project_dir: &Path) -> Result<Option<ServiceSpec>> {
    let mut eon_files = fs::read_dir(project_dir)
        .map_err(Error::Io)?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("eon"))
        .collect::<Vec<_>>();
    eon_files.sort();

    let Some(path) = eon_files.into_iter().next() else {
        return Ok(None);
    };

    compiler::load_service_from_path(&path)
        .map(Some)
        .map_err(|error| {
            Error::Config(format!(
                "failed to reload emitted service from `{}`: {error}",
                path.display()
            ))
        })
}

fn build_artifact_dir(output: &Path) -> Result<PathBuf> {
    let file_name = output
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            Error::Config(format!(
                "output path must end with a file name: {}",
                output.display()
            ))
        })?;
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    Ok(parent.join(format!("{file_name}{BUILD_ARTIFACT_DIR_SUFFIX}")))
}

pub(crate) fn resolve_build_cache_root(
    input: &Path,
    service: &ServiceSpec,
    package_name: &str,
    build_dir: Option<&Path>,
) -> Result<PathBuf> {
    match build_dir {
        Some(dir) => resolve_absolute_path(dir),
        None => {
            let cache_root = resolve_build_cache_root_from_config(input, service)?
                .unwrap_or(default_build_cache_root_for_input(input)?);
            Ok(cache_root
                .join(package_name)
                .join(stable_build_cache_key(input, package_name)?))
        }
    }
}

fn resolve_clean_build_cache_root(
    input: Option<&Path>,
    build_dir: Option<&Path>,
) -> Result<PathBuf> {
    match build_dir {
        Some(dir) => resolve_absolute_path(dir),
        None => match input {
            Some(service_input) => {
                let service = compiler::load_service_from_path(service_input).map_err(|error| {
                    Error::Config(format!(
                        "failed to load `{}`: {error}",
                        service_input.display()
                    ))
                })?;
                let package_name = resolve_generated_package_name(service_input, None)?;
                resolve_build_cache_root(service_input, &service, &package_name, None)
            }
            None => default_build_cache_root(),
        },
    }
}

fn default_build_cache_root() -> Result<PathBuf> {
    Ok(std::env::current_dir()
        .map_err(Error::Io)?
        .join(DEFAULT_BUILD_CACHE_DIR))
}

fn default_build_cache_root_for_input(input: &Path) -> Result<PathBuf> {
    Ok(absolute_service_base_dir(input)?.join(DEFAULT_BUILD_CACHE_DIR))
}

fn stable_build_cache_key(input: &Path, package_name: &str) -> Result<String> {
    let absolute_input = resolve_absolute_path(input)?;
    let canonical_input = absolute_input
        .canonicalize()
        .unwrap_or_else(|_| absolute_input.clone());
    Ok(Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!(
            "vsr-build-cache:{package_name}:{}",
            canonical_input.display()
        )
        .as_bytes(),
    )
    .simple()
    .to_string())
}

fn resolve_absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir().map_err(Error::Io)?.join(path))
    }
}

pub(crate) fn resolve_binary_output_path(
    input: &Path,
    service: &ServiceSpec,
    output: Option<&Path>,
    package_name: Option<&str>,
) -> Result<PathBuf> {
    let package_name = resolve_generated_package_name(input, package_name)?;
    let binary_name = binary_file_name(&package_name);

    match output {
        Some(path) if path.exists() && path.is_dir() => {
            Ok(resolve_absolute_path(path)?.join(binary_name))
        }
        Some(path) => resolve_absolute_path(path),
        None => {
            let configured =
                resolve_build_artifact_path_from_config(input, &service.build.artifacts.binary)?;
            match configured {
                Some(path) if path.exists() && path.is_dir() => Ok(path.join(binary_name)),
                Some(path) => Ok(path),
                None => Ok(absolute_service_base_dir(input)?.join(binary_name)),
            }
        }
    }
}

pub(crate) fn resolve_bundle_output_path(
    input: &Path,
    service: &ServiceSpec,
    binary_output: &Path,
    binary_output_overridden: bool,
) -> Result<PathBuf> {
    if binary_output_overridden {
        return build_artifact_dir(binary_output);
    }

    if let Some(path) =
        resolve_build_artifact_path_from_config(input, &service.build.artifacts.bundle)?
    {
        return Ok(path);
    }

    build_artifact_dir(binary_output)
}

fn resolve_build_cache_root_from_config(
    input: &Path,
    service: &ServiceSpec,
) -> Result<Option<PathBuf>> {
    resolve_build_artifact_path_from_config(
        input,
        &BuildArtifactPathConfig {
            path: service.build.artifacts.cache.root.clone(),
            env: service.build.artifacts.cache.env.clone(),
        },
    )
}

fn resolve_build_artifact_path_from_config(
    input: &Path,
    config: &BuildArtifactPathConfig,
) -> Result<Option<PathBuf>> {
    if let Some(env_name) = config.env.as_deref()
        && let Ok(value) = std::env::var(env_name)
    {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Ok(Some(resolve_config_relative_path(
                input,
                Path::new(trimmed),
            )));
        }
    }

    Ok(config
        .path
        .as_deref()
        .map(|path| resolve_config_relative_path(input, Path::new(path))))
}

fn resolve_config_relative_path(input: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        absolute_service_base_dir(input)
            .unwrap_or_else(|_| service_base_dir_from_config_path(input))
            .join(path)
    }
}

fn absolute_service_base_dir(input: &Path) -> Result<PathBuf> {
    Ok(service_base_dir_from_config_path(&resolve_absolute_path(
        input,
    )?))
}

fn run_generated_project_build(
    project_dir: &Path,
    target_dir: &Path,
    release: bool,
    target: Option<&str>,
) -> Result<BuildCommandOutput> {
    for (attempt, delay_ms) in CARGO_BUILD_RETRY_DELAYS_MS
        .iter()
        .copied()
        .chain(std::iter::once(0))
        .enumerate()
    {
        let mut command = Command::new("cargo");
        command.arg("build");
        if release {
            command.arg("--release");
        }
        if let Some(target) = target {
            command.arg("--target").arg(target);
        }
        command.current_dir(project_dir);
        command.env("CARGO_TARGET_DIR", target_dir);
        command.stdout(Stdio::piped());
        command.stderr(Stdio::piped());

        let mut child = command.spawn().map_err(Error::Io)?;
        let stdout = child.stdout.take().ok_or_else(|| {
            Error::Unknown("cargo build child process did not provide stdout".to_owned())
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            Error::Unknown("cargo build child process did not provide stderr".to_owned())
        })?;
        let stdout_handle = thread::spawn(move || stream_build_pipe(stdout, false));
        let stderr_handle = thread::spawn(move || stream_build_pipe(stderr, true));

        let status = child.wait().map_err(Error::Io)?;
        let stdout = stdout_handle
            .join()
            .map_err(|_| Error::Unknown("cargo build stdout reader thread panicked".to_owned()))?
            .map_err(Error::Io)?;
        let stderr = stderr_handle
            .join()
            .map_err(|_| Error::Unknown("cargo build stderr reader thread panicked".to_owned()))?
            .map_err(Error::Io)?;
        let output = BuildCommandOutput {
            status,
            stdout,
            stderr,
        };
        if output.status.success() {
            return Ok(output);
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if delay_ms == 0 || !is_text_file_busy_failure(&stdout, &stderr) {
            return Ok(output);
        }

        eprintln!(
            "cargo build hit a transient Text file busy error; retrying ({}/{})...",
            attempt + 1,
            CARGO_BUILD_RETRY_DELAYS_MS.len()
        );
        thread::sleep(Duration::from_millis(delay_ms));
    }

    unreachable!("retry loop always returns")
}

fn stream_build_pipe<R: std::io::Read>(reader: R, is_stderr: bool) -> std::io::Result<Vec<u8>> {
    let mut reader = BufReader::new(reader);
    let mut captured = Vec::new();

    loop {
        let mut line = Vec::new();
        let bytes_read = reader.read_until(b'\n', &mut line)?;
        if bytes_read == 0 {
            break;
        }

        captured.extend_from_slice(&line);
        if is_stderr {
            let mut stderr = std::io::stderr();
            stderr.write_all(&line)?;
            stderr.flush()?;
        } else {
            let mut stdout = std::io::stdout();
            stdout.write_all(&line)?;
            stdout.flush()?;
        }
    }

    Ok(captured)
}

fn is_text_file_busy_failure(stdout: &str, stderr: &str) -> bool {
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    combined.contains("text file busy")
        || combined.contains("os error 26")
        || combined.contains("etxtbsy")
}

fn copy_configured_static_dirs(
    input: &Path,
    output_dir: &Path,
    service: &ServiceSpec,
) -> Result<()> {
    let service_root = input.parent().unwrap_or_else(|| Path::new("."));
    for relative_dir in configured_static_relative_dirs(service) {
        let source = service_root.join(&relative_dir);
        let destination = output_dir.join(&relative_dir);
        if destination.exists() {
            fs::remove_dir_all(&destination).map_err(Error::Io)?;
        }
        copy_dir_recursive(&source, &destination)?;
    }

    Ok(())
}

fn configured_static_relative_dirs(service: &ServiceSpec) -> Vec<PathBuf> {
    let mut copied = Vec::<PathBuf>::new();
    let mut mounts = service.static_mounts.iter().collect::<Vec<_>>();
    mounts.sort_by_key(|mount| Path::new(&mount.source_dir).components().count());

    for mount in mounts {
        let relative_dir = PathBuf::from(&mount.source_dir);
        if copied
            .iter()
            .any(|existing| relative_dir.starts_with(existing))
        {
            continue;
        }
        copied.push(relative_dir);
    }

    copied
}

fn copy_configured_tls_files(input: &Path, output_dir: &Path, service: &ServiceSpec) -> Result<()> {
    let service_root = input.parent().unwrap_or_else(|| Path::new("."));

    for relative_path in configured_tls_relative_paths(service) {
        let source = service_root.join(&relative_path);
        if !source.exists() {
            continue;
        }
        copy_runtime_file(&source, &output_dir.join(&relative_path), "TLS asset")?;
    }

    Ok(())
}

fn configured_tls_relative_paths(service: &ServiceSpec) -> Vec<PathBuf> {
    let mut paths = Vec::<PathBuf>::new();

    for path in [
        service.tls.cert_path.as_deref(),
        service.tls.key_path.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let candidate = Path::new(path);
        if candidate.is_absolute() {
            continue;
        }

        let relative = candidate.to_path_buf();
        if !paths.iter().any(|existing| existing == &relative) {
            paths.push(relative);
        }
    }

    paths
}

fn copy_runtime_file(source: &Path, destination: &Path, label: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(source).map_err(Error::Io)?;
    if metadata.file_type().is_symlink() {
        return Err(Error::Config(format!(
            "{label} path contains a symlink and cannot be emitted safely: {}",
            source.display()
        )));
    }
    if !metadata.is_file() {
        return Err(Error::Config(format!(
            "{label} path must be a regular file: {}",
            source.display()
        )));
    }
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(Error::Io)?;
    }
    fs::copy(source, destination).map_err(Error::Io)?;
    Ok(())
}

fn copy_dir_recursive(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination).map_err(Error::Io)?;
    for entry in fs::read_dir(source).map_err(Error::Io)? {
        let entry = entry.map_err(Error::Io)?;
        let file_type = entry.file_type().map_err(Error::Io)?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());

        if file_type.is_symlink() {
            return Err(Error::Config(format!(
                "static asset path contains a symlink and cannot be emitted safely: {}",
                source_path.display()
            )));
        }

        if file_type.is_dir() {
            copy_dir_recursive(&source_path, &destination_path)?;
        } else if file_type.is_file() {
            if let Some(parent) = destination_path.parent() {
                fs::create_dir_all(parent).map_err(Error::Io)?;
            }
            fs::copy(&source_path, &destination_path).map_err(Error::Io)?;
        }
    }
    Ok(())
}

fn generate_precompressed_static_dir(source: &Path) -> Result<()> {
    for entry in fs::read_dir(source).map_err(Error::Io)? {
        let entry = entry.map_err(Error::Io)?;
        let file_type = entry.file_type().map_err(Error::Io)?;
        let path = entry.path();

        if file_type.is_symlink() {
            return Err(Error::Config(format!(
                "static asset path contains a symlink and cannot be emitted safely: {}",
                path.display()
            )));
        }

        if file_type.is_dir() {
            generate_precompressed_static_dir(&path)?;
        } else if file_type.is_file() {
            generate_precompressed_companions(&path)?;
        }
    }

    Ok(())
}

fn generate_precompressed_companions(path: &Path) -> Result<()> {
    if !is_precompressible_static_asset(path) {
        return Ok(());
    }

    let contents = fs::read(path).map_err(Error::Io)?;
    write_precompressed_companion_if_missing(
        path,
        PRECOMPRESSED_GZIP_SUFFIX,
        gzip_bytes(&contents)?,
    )?;
    write_precompressed_companion_if_missing(
        path,
        PRECOMPRESSED_BROTLI_SUFFIX,
        brotli_bytes(&contents)?,
    )?;
    Ok(())
}

fn write_precompressed_companion_if_missing(
    path: &Path,
    suffix: &str,
    compressed: Vec<u8>,
) -> Result<()> {
    let companion = precompressed_path(path, suffix);
    if companion.exists() {
        return Ok(());
    }
    fs::write(companion, compressed).map_err(Error::Io)
}

fn precompressed_path(path: &Path, suffix: &str) -> PathBuf {
    let mut companion = path.as_os_str().to_os_string();
    companion.push(suffix);
    PathBuf::from(companion)
}

fn is_precompressible_static_asset(path: &Path) -> bool {
    let Some(extension) = path.extension().and_then(|ext| ext.to_str()) else {
        return false;
    };

    matches!(
        extension.to_ascii_lowercase().as_str(),
        "html"
            | "htm"
            | "css"
            | "js"
            | "mjs"
            | "cjs"
            | "json"
            | "svg"
            | "txt"
            | "xml"
            | "map"
            | "webmanifest"
            | "wasm"
    )
}

fn gzip_bytes(contents: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(contents).map_err(Error::Io)?;
    encoder.finish().map_err(Error::Io)
}

fn brotli_bytes(contents: &[u8]) -> Result<Vec<u8>> {
    let mut compressed = Vec::new();
    {
        let mut writer = CompressorWriter::new(
            &mut compressed,
            BROTLI_BUFFER_SIZE,
            BROTLI_QUALITY,
            BROTLI_LGWIN,
        );
        writer.write_all(contents).map_err(Error::Io)?;
        writer.flush().map_err(Error::Io)?;
    }
    Ok(compressed)
}

fn prepare_output_dir(path: &Path, force: bool) -> Result<()> {
    if path.exists() {
        if !path.is_dir() {
            if force {
                fs::remove_file(path).map_err(Error::Io)?;
            } else {
                return Err(Error::Config(format!(
                    "output path exists and is not a directory: {}",
                    path.display()
                )));
            }
        }

        if path.exists() {
            let has_entries = fs::read_dir(path)
                .map_err(Error::Io)?
                .next()
                .transpose()
                .map_err(Error::Io)?
                .is_some();
            if has_entries {
                if !force {
                    return Err(Error::Config(format!(
                        "output directory already exists and is not empty: {} (pass --force to overwrite)",
                        path.display()
                    )));
                }
                fs::remove_dir_all(path).map_err(Error::Io)?;
            }
        }
    }

    fs::create_dir_all(path).map_err(Error::Io)
}

fn prepare_cached_project_dir(path: &Path) -> Result<()> {
    if path.exists() && !path.is_dir() {
        fs::remove_file(path).map_err(Error::Io)?;
    }
    fs::create_dir_all(path.join("src")).map_err(Error::Io)?;
    fs::create_dir_all(path.join("migrations")).map_err(Error::Io)?;
    Ok(())
}

fn remove_stale_root_eon_files(path: &Path, current_name: &str) -> Result<()> {
    for entry in fs::read_dir(path).map_err(Error::Io)? {
        let entry = entry.map_err(Error::Io)?;
        let entry_path = entry.path();
        if entry_path.extension().and_then(|ext| ext.to_str()) != Some("eon") {
            continue;
        }
        let file_name = entry.file_name();
        if file_name.to_string_lossy() == current_name {
            continue;
        }
        fs::remove_file(entry_path).map_err(Error::Io)?;
    }
    Ok(())
}

fn remove_stale_generated_migrations(path: &Path, include_builtin_auth: bool) -> Result<()> {
    let migrations_dir = path.join("migrations");
    if !migrations_dir.exists() {
        return Ok(());
    }

    let managed_paths = [
        "0000_auth.sql",
        "0001_auth_management.sql",
        "0001_service.sql",
        "0002_service.sql",
    ];
    let retained = if include_builtin_auth {
        [
            "0000_auth.sql",
            "0001_auth_management.sql",
            "0002_service.sql",
        ]
        .into_iter()
        .collect::<Vec<_>>()
    } else {
        ["0001_service.sql"].into_iter().collect::<Vec<_>>()
    };

    for file_name in managed_paths {
        if retained.contains(&file_name) {
            continue;
        }
        let file_path = migrations_dir.join(file_name);
        if file_path.exists() {
            fs::remove_file(file_path).map_err(Error::Io)?;
        }
    }

    Ok(())
}

fn prepare_output_file(path: &Path, force: bool) -> Result<()> {
    if path.exists() {
        if path.is_dir() {
            return Err(Error::Config(format!(
                "output path exists and is a directory: {}",
                path.display()
            )));
        }
        if !force {
            return Err(Error::Config(format!(
                "output file already exists: {} (pass --force to overwrite)",
                path.display()
            )));
        }
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(Error::Io)?;
    }

    Ok(())
}

fn resolve_expanded_output_path(input: &Path, output: Option<&Path>) -> PathBuf {
    match output {
        Some(path) => path.to_path_buf(),
        None => {
            let parent = input.parent().unwrap_or_else(|| Path::new("."));
            let stem = input
                .file_stem()
                .and_then(|value| value.to_str())
                .filter(|value| !value.is_empty())
                .unwrap_or("service");
            parent.join(format!("{stem}.expanded.rs"))
        }
    }
}

fn detect_backend(service: &ServiceSpec) -> Result<DbBackend> {
    let mut backends = service.resources.iter().map(|resource| resource.db);
    let Some(first) = backends.next() else {
        return Err(Error::Config(
            "service config must contain at least one resource".to_owned(),
        ));
    };

    if backends.any(|backend| backend != first) {
        return Err(Error::Config(
            "mixed database backends in one service are not supported by `vsr server`".to_owned(),
        ));
    }

    Ok(first)
}

fn ensure_auth_is_compatible(service: &ServiceSpec, include_builtin_auth: bool) -> Result<()> {
    if !include_builtin_auth {
        return Ok(());
    }

    if service
        .resources
        .iter()
        .any(|resource| resource.table_name == "user")
    {
        return Err(Error::Config(
            "built-in auth is enabled by default and cannot be used when the service already defines a `user` table; re-run with `--without-auth`"
                .to_owned(),
        ));
    }

    Ok(())
}

fn ensure_database_engine_is_compatible(service: &ServiceSpec, backend: DbBackend) -> Result<()> {
    match &service.database.engine {
        DatabaseEngine::Sqlx => Ok(()),
        DatabaseEngine::TursoLocal(engine) => {
            if backend != DbBackend::Sqlite {
                return Err(Error::Config(
                    "database.engine = TursoLocal requires SQLite resources".to_owned(),
                ));
            }
            let _ = engine;
            Ok(())
        }
    }
}

fn render_cargo_toml(
    package_name: &str,
    service: &ServiceSpec,
    backend: DbBackend,
) -> Result<String> {
    let dependency = render_runtime_dependency(service, backend)?;
    let vsr_runtime_dependency = render_vsr_runtime_dependency(service)?;
    let actix_web_dependency = if service.tls.is_enabled() {
        "actix-web = { version = \"4.21\", default-features = false, features = [\"macros\", \"rustls-0_23\"] }"
    } else {
        "actix-web = { version = \"4.21\", default-features = false, features = [\"macros\"] }"
    };
    let release_profile = render_release_profile_toml(service);
    Ok(format!(
        r#"[package]
name = "{package_name}"
version = "0.1.0"
edition = "2024"

[workspace]

[dependencies]
{actix_web_dependency}
tokio = {{ version = "1", features = ["macros", "rt-multi-thread"] }}
dotenvy = "0.15.7"
serde = {{ version = "1", features = ["derive"] }}
garde = {{ version = "=0.23.0", features = ["derive", "full", "rust_decimal"] }}
{dependency}
{vsr_runtime_dependency}
{release_profile}
"#
    ))
}

fn render_release_profile_toml(service: &ServiceSpec) -> String {
    let release = &service.build.release;
    if release.lto.is_none() && release.codegen_units.is_none() && !release.strip_debug_symbols {
        return String::new();
    }

    let mut profile = String::from("\n[profile.release]\n");
    if let Some(lto) = release.lto {
        let value = match lto {
            BuildLtoMode::Thin => "thin",
            BuildLtoMode::Fat => "fat",
        };
        profile.push_str(&format!("lto = \"{value}\"\n"));
    }
    if let Some(codegen_units) = release.codegen_units {
        profile.push_str(&format!("codegen-units = {codegen_units}\n"));
    }
    if release.strip_debug_symbols {
        profile.push_str("strip = \"debuginfo\"\n");
    }
    profile
}

fn render_cargo_config_toml(service: &ServiceSpec) -> Option<String> {
    if !service.build.target_cpu_native {
        return None;
    }

    Some(
        r#"[build]
rustflags = ["-C", "target-cpu=native"]
"#
        .to_owned(),
    )
}

fn render_runtime_dependency(service: &ServiceSpec, backend: DbBackend) -> Result<String> {
    let feature_list = runtime_feature_list(service, backend);

    if let Ok(explicit_path) = std::env::var(LOCAL_DEP_PATH_ENV) {
        return Ok(format!(
            "very_simple_rest = {{ path = \"{}\", default-features = false, features = [{}] }}",
            escape_toml_path(&explicit_path),
            feature_list
        ));
    }

    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if workspace_root.join("Cargo.toml").exists() {
        let canonical = workspace_root.canonicalize().map_err(Error::Io)?;
        return Ok(format!(
            "very_simple_rest = {{ path = \"{}\", default-features = false, features = [{}] }}",
            escape_toml_path(&canonical.display().to_string()),
            feature_list
        ));
    }

    Ok(render_remote_runtime_dependency(
        &feature_list,
        env!("CARGO_PKG_VERSION"),
    ))
}

fn render_remote_runtime_dependency(feature_list: &str, version: &str) -> String {
    format!(
        "very_simple_rest = {{ git = \"{REPO_GIT_URL}\", tag = \"{RELEASE_TAG_PREFIX}{version}\", default-features = false, features = [{feature_list}] }}"
    )
}

fn render_vsr_runtime_dependency(service: &ServiceSpec) -> Result<String> {
    let tls_enabled = service.tls.is_enabled();
    let features = if tls_enabled {
        ", features = [\"application\", \"tls\"]"
    } else {
        ", features = [\"application\"]"
    };

    let source = if let Ok(explicit_path) = std::env::var(LOCAL_DEP_PATH_ENV) {
        let path = Path::new(&explicit_path).join("crates/vsr-runtime");
        format!(
            "path = \"{}\"",
            escape_toml_path(&path.display().to_string())
        )
    } else {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        if workspace_root.join("Cargo.toml").exists() {
            let root = workspace_root.canonicalize().map_err(Error::Io)?;
            let path = root.join("crates/vsr-runtime");
            format!(
                "path = \"{}\"",
                escape_toml_path(&path.display().to_string())
            )
        } else {
            return Ok(render_remote_vsr_runtime_dependency(
                tls_enabled,
                env!("CARGO_PKG_VERSION"),
            ));
        }
    };

    Ok(format!(
        "vsr-runtime = {{ {source}, default-features = false{features} }}"
    ))
}

fn render_remote_vsr_runtime_dependency(tls_enabled: bool, version: &str) -> String {
    let features = if tls_enabled {
        ", features = [\"application\", \"tls\"]"
    } else {
        ", features = [\"application\"]"
    };
    format!(
        "vsr-runtime = {{ git = \"{REPO_GIT_URL}\", tag = \"{RELEASE_TAG_PREFIX}{version}\", default-features = false{features} }}"
    )
}

fn render_main_rs(service: &ServiceSpec, module_name: &str, include_builtin_auth: bool) -> String {
    let (workflow_setup, workflow_route) = if service.workflow.is_some() {
        (
            r#"    let workflow = very_simple_rest::core::workflow::Workflow::open(&pool,
            include_str!("workflow.js").to_owned(), include_str!("workflow.json").to_owned(),
            include_bytes!("workflow.bin").to_vec(), false).await?;
"#,
            "                    .configure(|cfg| very_simple_rest::core::workflow::Workflow::register(cfg, workflow.clone()))\n",
        )
    } else {
        ("", "")
    };
    let auth_config = if include_builtin_auth {
        "                    .configure(|cfg| very_simple_rest::core::auth::auth_api_routes_with_settings_and_limiter(cfg, server_pool.clone(), api_security.auth.clone(), auth_rate_limiter.clone()))\n"
    } else {
        ""
    };
    let public_auth_config = if include_builtin_auth {
        "            .configure(|cfg| very_simple_rest::core::auth::public_auth_discovery_routes_with_settings(cfg, api_security.auth.clone()))\n"
    } else {
        ""
    };
    let has_create_limits = !service.security.rate_limits.create.is_empty();
    let create_limit_data = if has_create_limits {
        ".app_data(auth_rate_limiter.clone())"
    } else {
        ""
    };
    let auth_rate_limit_setup = if include_builtin_auth || has_create_limits {
        "    let auth_rate_limiter = web::Data::new(very_simple_rest::core::auth::AuthRateLimiter::default());\n"
    } else {
        ""
    };
    let public_auth_html_config = if include_builtin_auth {
        "            .configure(|cfg| very_simple_rest::core::auth::register_builtin_auth_html_pages_at(cfg, api_security.auth.clone(), \"/api/auth\"))\n"
    } else {
        ""
    };
    let auth_startup_check = if include_builtin_auth {
        "    very_simple_rest::core::auth::ensure_jwt_secret_configured_with_settings(&api_security.auth)\n        .map_err(|error| std::io::Error::other(format!(\"auth configuration error: {error}\")))?;\n"
    } else {
        ""
    };
    let bind_addr_default = default_bind_addr(service);
    let bundle_dir_setup = if service.tls.is_enabled() {
        "    let bundle_dir = current_exe\n        .as_ref()\n        .and_then(|path| {\n            let parent = path.parent()?;\n            let mut bundle_name = path.file_name()?.to_os_string();\n            bundle_name.push(\".bundle\");\n            Some(parent.join(bundle_name))\n        })\n        .filter(|dir| dir.is_dir());\n"
    } else {
        ""
    };
    let tls_setup = if service.tls.is_enabled() {
        format!(
            "    let tls_base_dir = bundle_dir\n        .clone()\n        .or_else(|| current_exe.as_ref().and_then(|path| path.parent().map(|dir| dir.to_path_buf())))\n        .or_else(|| env::current_dir().ok())\n        .unwrap_or_else(|| PathBuf::from(\".\"));\n    let tls_config = generated::{module_name}::tls();\n    let rustls_config = vsr_runtime::tls::load_rustls_server_config(&tls_config, &tls_base_dir)\n        .map_err(|error| std::io::Error::other(format!(\"TLS configuration error: {{error}}\")))?;\n"
        )
    } else {
        String::new()
    };
    let listener_tls = if service.tls.is_enabled() {
        "Some(rustls_config)"
    } else {
        "None"
    };
    format!(
        r##"use std::env;
use std::path::PathBuf;
use std::time::Instant;

use very_simple_rest::actix_web::dev::Service as _;
use very_simple_rest::prelude::*;
use vsr_runtime::telemetry::{{HttpRequestTelemetry, record_http_request}};

mod generated;

const OPENAPI_JSON: &str = include_str!("../openapi.json");

fn swagger_ui_html() -> &'static str {{
    r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>API Docs</title>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css" />
  <style>
    body {{
      margin: 0;
      background: #101820;
    }}
  </style>
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    window.onload = function() {{
      window.ui = SwaggerUIBundle({{
        url: '/openapi.json',
        dom_id: '#swagger-ui'
      }});
    }};
  </script>
</body>
</html>"#
}}

async fn healthz() -> impl Responder {{
    HttpResponse::Ok()
        .content_type("application/json")
        .body(r#"{{"status":"ok"}}"#)
}}

async fn readyz(pool: web::Data<very_simple_rest::db::DbPool>) -> impl Responder {{
    match very_simple_rest::db::query_scalar::<very_simple_rest::sqlx::Any, i64>("SELECT 1")
        .fetch_one(pool.get_ref())
        .await
    {{
        Ok(_) => HttpResponse::Ok()
            .content_type("application/json")
            .body(r#"{{"status":"ready"}}"#),
        Err(_) => HttpResponse::ServiceUnavailable()
            .content_type("application/json")
            .body(r#"{{"status":"not_ready"}}"#),
    }}
}}

async fn openapi_spec() -> impl Responder {{
    HttpResponse::Ok()
        .content_type("application/json")
        .body(OPENAPI_JSON)
}}

async fn swagger_ui() -> impl Responder {{
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(swagger_ui_html())
}}

#[tokio::main]
async fn main() -> std::io::Result<()> {{
    let _ = dotenvy::dotenv();
    let logging = generated::{module_name}::logging();
    logging.init_env_logger();

    let api_runtime = generated::{module_name}::runtime();
    let api_security = generated::{module_name}::security();
{auth_startup_check}    let current_exe = env::current_exe().ok();
{bundle_dir_setup}
    let database_base_dir = current_exe
        .as_ref()
        .and_then(|path| path.parent().map(|dir| dir.to_path_buf()))
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let database_config = very_simple_rest::core::database::resolve_database_config(
        &generated::{module_name}::database(),
        &database_base_dir,
    );
    let default_database_url = very_simple_rest::core::database::resolve_database_url(
        generated::{module_name}::default_database_url(),
        &database_base_dir,
    );
    let database_url = match env::var("DATABASE_URL") {{
        Ok(url) => url,
        Err(_) => {{
            very_simple_rest::core::database::prepare_database_engine(&database_config)
                .await
                .map_err(|error| std::io::Error::other(format!("database engine bootstrap failed: {{error}}")))?;
            default_database_url
        }}
    }};
    let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| "{bind_addr_default}".to_owned());
    let server_workers = match env::var("VSR_HTTP_WORKERS") {{
        Ok(raw) => {{
            let workers = raw.parse::<usize>().map_err(|error| {{
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("VSR_HTTP_WORKERS must be a positive integer, got `{{raw}}`: {{error}}"),
                )
            }})?;
            if workers == 0 {{
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "VSR_HTTP_WORKERS must be greater than 0",
                ));
            }}
            Some(workers)
        }}
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => {{
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "VSR_HTTP_WORKERS must contain valid UTF-8",
            ));
        }}
    }};

    let pool = very_simple_rest::db::connect_with_config(&database_url, &database_config)
        .await
        .map_err(|error| std::io::Error::other(format!("database connection failed: {{error}}")))?;

{tls_setup}    let api_runtime = api_runtime.clone();
    let api_security = api_security.clone();
    let anon_client_middleware = very_simple_rest::core::security::require_default_anon_client_middleware()
        .map_err(|error| std::io::Error::other(format!("anonymous client configuration error: {{error}}")))?;
    let server_pool = pool.clone();
{workflow_setup}{auth_rate_limit_setup}    let server = vsr_runtime::http::application::bind(&bind_addr, server_workers, {listener_tls}, move || {{
        let api_runtime = api_runtime.clone();
        let api_security = api_security.clone();
        let anon_client_middleware = anon_client_middleware.clone();
        App::new()
            .app_data(web::Data::new(server_pool.clone()))
            {create_limit_data}
            .wrap(Logger::new("%a %U %s %b %T"))
            .wrap_fn(|req, service| {{
                let method = req.method().as_str().to_owned();
                let route = req
                    .match_pattern()
                    .unwrap_or_else(|| "<unmatched>".to_owned());
                let started_at = Instant::now();
                let future = service.call(req);
                async move {{
                    let response = future.await?;
                    record_http_request(&HttpRequestTelemetry::new(
                        method.as_str(),
                        route.as_str(),
                        response.status().as_u16(),
                        started_at.elapsed().as_secs_f64() * 1000.0,
                    ));
                    Ok(response)
                }}
            }})
            .wrap(very_simple_rest::core::runtime::compression_middleware(&api_runtime))
            .wrap(very_simple_rest::core::security::cors_middleware(&api_security))
            .wrap(very_simple_rest::core::security::security_headers_middleware(&api_security))
            .route("/healthz", web::get().to(healthz))
            .route("/readyz", web::get().to(readyz))
            .route("/openapi.json", web::get().to(openapi_spec))
            .route("/docs", web::get().to(swagger_ui))
{public_auth_config}{public_auth_html_config}            .service(
                scope("/api")
                    .wrap(anon_client_middleware.clone())
{auth_config}{workflow_route}                    .configure(|cfg| generated::{module_name}::configure(cfg, server_pool.clone()))
            )
            .configure(generated::{module_name}::configure_static)
    }}).await?;
    server.server.await
}}
"##
    )
}

fn render_generated_module(service: &ServiceSpec, include_path: &str) -> Result<String> {
    // A standalone artifact must not read assets or write uploads in its build checkout.
    let mut service = service.clone();
    for mount in &mut service.static_mounts {
        mount.resolved_dir.clear();
    }
    for backend in &mut service.storage.backends {
        backend.resolved_root_dir.clone_from(&backend.root_dir);
    }
    let runtime_crate = parse_str("very_simple_rest")
        .map_err(|error| Error::Unknown(format!("invalid runtime crate path: {error}")))?;
    let tokens = compiler::expand_service(&service, runtime_crate, include_path)
        .map_err(|error| Error::Config(format!("failed to expand service module: {error}")))?;
    let parsed = parse2::<syn::File>(tokens).map_err(|error| {
        Error::Unknown(format!(
            "compiler expansion did not parse as a Rust file: {error}"
        ))
    })?;
    Ok(prettyplease::unparse(&parsed))
}

fn default_bind_addr(service: &ServiceSpec) -> &'static str {
    if service.tls.is_enabled() {
        "127.0.0.1:8443"
    } else {
        "127.0.0.1:8080"
    }
}

fn render_env_example(
    service: &ServiceSpec,
    backend: DbBackend,
    include_builtin_auth: bool,
) -> String {
    let mut auth_block = render_auth_env_example(service, include_builtin_auth);
    if service.workflow.is_some() {
        auth_block.push_str("# Required independent workflow signing and encryption secret (32+ random bytes)\n# VSR_WORKFLOW_KEY_FILE=/run/secrets/workflow_key\n");
    }
    let engine_block = match &service.database.engine {
        DatabaseEngine::Sqlx => String::new(),
        DatabaseEngine::TursoLocal(engine) => {
            let encryption_block = engine
                .encryption_key
                .as_ref()
                .and_then(|secret| secret.env_binding_name())
                .map(|var| {
                    format!(
                        "{var}=change-me-hex-key\n# Or mount a secret file and set {var}_FILE=/run/secrets/{var}\n"
                    )
                })
                .unwrap_or_default();
            format!(
                "# Local Turso bootstrap will initialize `{}` before the runtime connects.\n{}",
                engine.path, encryption_block
            )
        }
    };
    let tls_block = render_tls_env_example(service);
    let security_block = render_security_env_example(service);
    let logging_env_var = &service.logging.filter_env;
    let logging_default_filter = &service.logging.default_filter;

    format!(
        "{}DATABASE_URL={}\nBIND_ADDR={}\n{}{}{}{}={}\n",
        engine_block,
        default_database_url(service, backend),
        default_bind_addr(service),
        tls_block,
        auth_block,
        security_block,
        logging_env_var,
        logging_default_filter
    )
}

fn render_auth_env_example(service: &ServiceSpec, include_builtin_auth: bool) -> String {
    let anon_client_comment = format!(
        "# Anonymous client key automatically attached by generated clients\n{DEFAULT_ANON_CLIENT_KEY_ENV}=change-me\n# Or mount a secret file and set {DEFAULT_ANON_CLIENT_KEY_ENV}_FILE=/run/secrets/{DEFAULT_ANON_CLIENT_KEY_ENV}\n"
    );
    let jwt_secret_var = auth_jwt_signing_secret_ref(&service.security.auth)
        .and_then(|secret| secret.env_binding_name())
        .unwrap_or("JWT_SECRET");
    let jwt_comment = if service
        .security
        .auth
        .jwt
        .as_ref()
        .is_some_and(|jwt| !jwt.algorithm.is_symmetric())
    {
        format!(
            "# Required when built-in auth is enabled\n# Prefer a PEM file and set {jwt_secret_var}_FILE=/run/secrets/{jwt_secret_var}\n# {jwt_secret_var}=-----BEGIN PRIVATE KEY-----...\n"
        )
    } else if include_builtin_auth {
        format!(
            "# Required when built-in auth is enabled\n{jwt_secret_var}=change-me\n# Or mount a secret file and set {jwt_secret_var}_FILE=/run/secrets/{jwt_secret_var}\n"
        )
    } else {
        format!("# {jwt_secret_var}=change-me-if-you-enable-built-in-auth\n")
    };

    let verification_keys = service
        .security
        .auth
        .jwt
        .as_ref()
        .map(|jwt| {
            jwt.verification_keys
                .iter()
                .filter_map(|key| {
                    key.key.env_binding_name().map(|var| {
                        format!(
                            "# JWT verification key `{}`\n# Prefer a PEM file and set {var}_FILE=/run/secrets/{var}\n# {var}=-----BEGIN PUBLIC KEY-----...\n",
                            key.kid
                        )
                    })
                })
                .collect::<String>()
        })
        .unwrap_or_default();

    let bootstrap = if include_builtin_auth {
        "# Optional built-in auth bootstrap values\n# ADMIN_EMAIL=admin@example.com\n# ADMIN_PASSWORD=change-me\n# ADMIN_TENANT_ID=1\n"
    } else {
        ""
    };

    format!(
        "{}{}{}{}{}",
        anon_client_comment,
        jwt_comment,
        verification_keys,
        render_auth_email_env_example(service),
        bootstrap
    )
}

fn render_tls_env_example(service: &ServiceSpec) -> String {
    if !service.tls.is_enabled() {
        return String::new();
    }

    let cert_path = service
        .tls
        .cert_path
        .as_deref()
        .unwrap_or(DEFAULT_TLS_CERT_PATH);
    let key_path = service
        .tls
        .key_path
        .as_deref()
        .unwrap_or(DEFAULT_TLS_KEY_PATH);
    let cert_path_env = service
        .tls
        .cert_path_env
        .as_deref()
        .unwrap_or(DEFAULT_TLS_CERT_PATH_ENV);
    let key_path_env = service
        .tls
        .key_path_env
        .as_deref()
        .unwrap_or(DEFAULT_TLS_KEY_PATH_ENV);

    format!(
        "# Rustls TLS is enabled for HTTPS + HTTP/2\n# Generate local certs with `vsr tls self-signed`\n# {cert_path_env}={cert_path}\n# {key_path_env}={key_path}\n"
    )
}

fn render_auth_email_env_example(service: &ServiceSpec) -> String {
    let Some(email) = service.security.auth.email.as_ref() else {
        return String::new();
    };

    match &email.provider {
        AuthEmailProvider::Resend { api_key, .. } => api_key
            .env_binding_name()
            .map(|var| {
                format!(
                    "# Built-in auth email delivery via Resend\n{var}=change-me\n# Or mount a secret file and set {var}_FILE=/run/secrets/{var}\n"
                )
            })
            .unwrap_or_default(),
        AuthEmailProvider::Smtp { connection_url } => connection_url
            .env_binding_name()
            .map(|var| {
                format!(
                    "# Built-in auth email delivery via SMTP/lettre\n{var}=smtp://user:password@smtp.example.com:587\n# Or mount a secret file and set {var}_FILE=/run/secrets/{var}\n"
                )
            })
            .unwrap_or_default(),
    }
}

fn render_project_readme(
    package_name: &str,
    service: &ServiceSpec,
    backend: DbBackend,
    include_builtin_auth: bool,
) -> String {
    let jwt_secret_var = auth_jwt_signing_secret_ref(&service.security.auth)
        .and_then(|secret| secret.env_binding_name())
        .unwrap_or("JWT_SECRET");
    let auth_note = if include_builtin_auth {
        format!(
            "The generated project includes built-in auth/account routes plus `migrations/0000_auth.sql` and `migrations/0001_auth_management.sql`. Set `{jwt_secret_var}` before starting the server.\n"
        )
    } else {
        "The generated project does not include built-in auth/account routes by default.\n"
            .to_owned()
    };
    let openapi_note = if include_builtin_auth {
        "The OpenAPI document also includes the built-in auth/account routes, with `/auth/me` grouped under `Account` in Swagger.\n\n"
    } else {
        "\n"
    };
    let database_note = match &service.database.engine {
        DatabaseEngine::Sqlx => "Runtime engine: `Sqlx`.\n\n".to_owned(),
        DatabaseEngine::TursoLocal(engine) => {
            let encryption_note = engine
                .encryption_key
                .as_ref()
                .and_then(|secret| secret.env_binding_name())
                .map(|var| {
                    format!(
                        "Local encryption is enabled. Set `{var}` to a 64-character hex key before starting the server.\n"
                    )
                })
                .unwrap_or_default();
            format!(
                "Runtime engine: `TursoLocal` bootstrapping `{}` before the runtime connects to the SQLite-compatible database file.\n{}\
\n",
                engine.path, encryption_note
            )
        }
    };
    let tls_note = render_project_tls_note(service);
    let build_note = render_project_build_note(service);
    let security_note = render_project_security_note(service);
    let logging_note = render_project_logging_note(service);
    let run_hint = if service.tls.is_enabled() {
        "cargo run\n# Then open https://127.0.0.1:8443\n"
    } else {
        "cargo run\n# Then open http://127.0.0.1:8080\n"
    };

    format!(
        "# {package_name}\n\nGenerated by `vsr server emit`.\n\n\
Backend: `{}`\n\n\
{}\
{}\
{}\
{}\
{}\
{}\n\
The generated server serves `openapi.json` at `/openapi.json` and Swagger UI at `/docs`.\n\
{}\
Apply the SQL files in `migrations/` before starting the server, then run:\n\n\
```bash\n\
cp .env.example .env\n\
{run_hint}```\n",
        backend_feature_name(backend),
        database_note,
        tls_note,
        build_note,
        logging_note,
        security_note,
        auth_note,
        openapi_note
    )
}

fn render_project_tls_note(service: &ServiceSpec) -> String {
    if !service.tls.is_enabled() {
        return String::new();
    }

    let cert_path = service
        .tls
        .cert_path
        .as_deref()
        .unwrap_or(DEFAULT_TLS_CERT_PATH);
    let key_path = service
        .tls
        .key_path
        .as_deref()
        .unwrap_or(DEFAULT_TLS_KEY_PATH);
    let cert_path_env = service
        .tls
        .cert_path_env
        .as_deref()
        .unwrap_or(DEFAULT_TLS_CERT_PATH_ENV);
    let key_path_env = service
        .tls
        .key_path_env
        .as_deref()
        .unwrap_or(DEFAULT_TLS_KEY_PATH_ENV);

    format!(
        "Transport: Rustls TLS is enabled for HTTPS + HTTP/2.\nCompiled certificate defaults: `{cert_path}` and `{key_path}`.\nOverride them with `{cert_path_env}` and `{key_path_env}`, or run `vsr tls self-signed` to generate local certs.\n"
    )
}

fn render_security_env_example(service: &ServiceSpec) -> String {
    let mut block = String::new();

    if let Some(var_name) = &service.security.cors.origins_env {
        block.push_str("# Security overrides\n");
        block.push_str(&format!(
            "# {var_name}=http://localhost:3000,http://127.0.0.1:3000\n"
        ));
    }

    if let Some(var_name) = &service.security.trusted_proxies.proxies_env {
        if block.is_empty() {
            block.push_str("# Security overrides\n");
        }
        block.push_str(&format!("# {var_name}=127.0.0.1,::1\n"));
    }

    if !block.is_empty() {
        block.push('\n');
    }

    block
}

fn render_project_security_note(service: &ServiceSpec) -> String {
    let mut features = Vec::new();

    if service.security.requests.json_max_bytes.is_some() {
        features.push("JSON request body limits");
    }
    if !service.security.cors.origins.is_empty() || service.security.cors.origins_env.is_some() {
        features.push("CORS policy");
    }
    if !service.security.trusted_proxies.proxies.is_empty()
        || service.security.trusted_proxies.proxies_env.is_some()
    {
        features.push("trusted-proxy IP resolution");
    }
    if service.security.rate_limits.login.is_some()
        || service.security.rate_limits.register.is_some()
    {
        features.push("built-in auth rate limits");
    }
    if service.security.headers != Default::default() {
        features.push("security response headers");
    }
    if service.security.auth != Default::default() {
        features.push("built-in auth JWT settings");
    }

    let mut note = String::new();
    if !features.is_empty() {
        note.push_str(&format!(
            "Compiled security defaults: {}.\n",
            features.join(", ")
        ));
    }

    let mut env_vars = Vec::new();
    if let Some(var_name) = &service.security.cors.origins_env {
        env_vars.push(var_name.as_str());
    }
    if let Some(var_name) = &service.security.trusted_proxies.proxies_env {
        env_vars.push(var_name.as_str());
    }

    if !env_vars.is_empty() {
        note.push_str(&format!(
            "Optional security env vars surfaced in `.env.example`: `{}`.\n\n",
            env_vars.join("`, `")
        ));
    } else if !note.is_empty() {
        note.push('\n');
    }

    note
}

fn render_project_logging_note(service: &ServiceSpec) -> String {
    let timestamp = match service.logging.timestamp {
        rest_macro_core::logging::LogTimestampPrecision::None => "no timestamps",
        rest_macro_core::logging::LogTimestampPrecision::Seconds => "second timestamps",
        rest_macro_core::logging::LogTimestampPrecision::Millis => "millisecond timestamps",
        rest_macro_core::logging::LogTimestampPrecision::Micros => "microsecond timestamps",
        rest_macro_core::logging::LogTimestampPrecision::Nanos => "nanosecond timestamps",
    };
    format!(
        "Compiled logging defaults: `{}` falls back to `{}` with {}.\n",
        service.logging.filter_env, service.logging.default_filter, timestamp
    )
}

fn render_project_build_note(service: &ServiceSpec) -> String {
    let mut features = Vec::new();

    if let Some(lto) = service.build.release.lto {
        let label = match lto {
            BuildLtoMode::Thin => "thin LTO",
            BuildLtoMode::Fat => "fat LTO",
        };
        features.push(label.to_owned());
    }
    if let Some(codegen_units) = service.build.release.codegen_units {
        features.push(format!("codegen-units = {codegen_units}"));
    }
    if service.build.release.strip_debug_symbols {
        features.push("strip debug symbols".to_owned());
    }

    let mut note = String::new();
    if !features.is_empty() {
        note.push_str(&format!(
            "Compiled release build defaults: {}.\n",
            features.join(", ")
        ));
    }
    if service.build.target_cpu_native {
        note.push_str(
            "Compiled build target defaults: local `target-cpu=native` is enabled through `.cargo/config.toml`; use it only when building and running on the same machine class.\n",
        );
    }
    if !note.is_empty() {
        note.push('\n');
    }

    note
}

fn backend_feature_name(backend: DbBackend) -> &'static str {
    match backend {
        DbBackend::Sqlite => "sqlite",
        DbBackend::Postgres => "postgres",
        DbBackend::Mysql => "mysql",
    }
}

fn auth_backend(backend: DbBackend) -> AuthDbBackend {
    match backend {
        DbBackend::Sqlite => AuthDbBackend::Sqlite,
        DbBackend::Postgres => AuthDbBackend::Postgres,
        DbBackend::Mysql => AuthDbBackend::Mysql,
    }
}

fn runtime_feature_list(service: &ServiceSpec, backend: DbBackend) -> String {
    let mut features = vec![format!("\"{}\"", backend_feature_name(backend))];
    if matches!(service.database.engine, DatabaseEngine::TursoLocal(_)) {
        features.push("\"turso-local\"".to_owned());
    }
    if service.workflow.is_some() {
        features.push("\"workflow\"".into());
    }
    if service.security.auth.email.is_some() {
        features.push("\"auth-email\"".to_owned());
    }
    if !service.storage.is_empty() {
        features.push("\"storage-local\"".to_owned());
    }
    features.join(", ")
}

#[cfg(test)]
mod runtime_feature_list_tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    fn load_fixture_service(name: &str) -> ServiceSpec {
        compiler::load_service_from_path(&fixture_path(name)).expect("fixture service should load")
    }

    #[test]
    fn generated_cargo_features_include_auth_email_when_configured() {
        let service = load_fixture_service("auth_management_api.eon");
        let cargo_toml = render_cargo_toml("auth-email-server", &service, DbBackend::Sqlite)
            .expect("Cargo.toml should render");

        assert!(cargo_toml.contains("\"auth-email\""));
        assert!(cargo_toml.contains("vsr-runtime = {"));
    }

    #[test]
    fn generated_cargo_features_include_storage_local_when_configured() {
        let service = load_fixture_service("storage_upload_api.eon");
        let cargo_toml = render_cargo_toml("storage-server", &service, DbBackend::Sqlite)
            .expect("Cargo.toml should render");

        assert!(cargo_toml.contains("\"storage-local\""));
    }
}

pub(crate) fn resolve_generated_package_name(
    input: &Path,
    package_name: Option<&str>,
) -> Result<String> {
    if let Some(package_name) = package_name {
        return Ok(sanitize_package_name(package_name));
    }

    if let Some(stem) = input
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.trim().is_empty())
    {
        return Ok(sanitize_package_name(stem));
    }

    let service = compiler::load_service_from_path(input)
        .map_err(|error| Error::Config(format!("failed to load `{}`: {error}", input.display())))?;
    Ok(sanitize_package_name(&service.module_ident.to_string()))
}

fn default_database_url(service: &ServiceSpec, backend: DbBackend) -> String {
    match &service.database.engine {
        DatabaseEngine::TursoLocal(engine) => sqlite_url_for_path(&engine.path),
        DatabaseEngine::Sqlx => match backend {
            DbBackend::Sqlite => "sqlite:app.db?mode=rwc".to_owned(),
            DbBackend::Postgres => "postgres://postgres:postgres@127.0.0.1/app".to_owned(),
            DbBackend::Mysql => "mysql://root:password@127.0.0.1/app".to_owned(),
        },
    }
}

fn sanitize_package_name(value: &str) -> String {
    let mut sanitized = value
        .chars()
        .map(|ch| match ch {
            'a'..='z' | '0'..='9' => ch,
            'A'..='Z' => ch.to_ascii_lowercase(),
            '_' | '-' | ' ' => '-',
            _ => '-',
        })
        .collect::<String>();

    while sanitized.contains("--") {
        sanitized = sanitized.replace("--", "-");
    }

    sanitized = sanitized.trim_matches('-').to_owned();

    if sanitized.is_empty() {
        return "vsr-eon-server".to_owned();
    }

    if sanitized
        .chars()
        .next()
        .map(|ch| ch.is_ascii_digit())
        .unwrap_or(false)
    {
        format!("vsr-{sanitized}")
    } else {
        sanitized
    }
}

fn escape_toml_path(path: &str) -> String {
    let normalized = if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = path.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        path.to_owned()
    };
    normalized.replace('\\', "\\\\")
}

fn binary_file_name(package_name: &str) -> String {
    if cfg!(windows) {
        format!("{package_name}.exe")
    } else {
        package_name.to_owned()
    }
}

#[cfg(test)]
// Legacy environment fixtures; this exception is confined to tests.
#[allow(unsafe_code)]
mod tests {
    use super::{
        DEFAULT_BUILD_CACHE_DIR, binary_file_name, build_artifact_dir, build_server_binary,
        clean_build_cache, compiler, emit_server_project, expand_server_code,
        export_generated_runtime_artifacts, is_text_file_busy_failure, resolve_absolute_path,
        resolve_binary_output_path, resolve_build_cache_root, resolve_bundle_output_path,
        resolve_clean_build_cache_root, resolve_expanded_output_path,
        resolve_generated_package_name, sanitize_package_name, stable_build_cache_key,
    };
    use crate::commands::db::database_url_from_service_config;
    use crate::commands::setup::run_setup;
    use crate::commands::tls::generate_self_signed_certificate;
    use brotli::Decompressor;
    use flate2::read::GzDecoder;
    use reqwest::blocking::Client;
    use serde_json::{Value, json};
    use std::fs;
    use std::io::Read;
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use uuid::Uuid;

    fn fixture_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    fn example_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples")
            .join(name)
    }

    fn test_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/server_tests")
            .join(Uuid::new_v4().to_string())
    }

    fn generated_project_cargo_target_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/server_tests/generated-project-target")
    }

    fn read_to_string(path: &Path) -> String {
        fs::read_to_string(path).expect("generated file should be readable")
    }

    fn read_gzip_to_string(path: &Path) -> String {
        let bytes = fs::read(path).expect("gzip file should be readable");
        let mut decoder = GzDecoder::new(&bytes[..]);
        let mut decoded = String::new();
        decoder
            .read_to_string(&mut decoded)
            .expect("gzip file should decode");
        decoded
    }

    fn read_brotli_to_string(path: &Path) -> String {
        let bytes = fs::read(path).expect("brotli file should be readable");
        let mut decoder = Decompressor::new(&bytes[..], 4096);
        let mut decoded = String::new();
        decoder
            .read_to_string(&mut decoded)
            .expect("brotli file should decode");
        decoded
    }

    fn snapshot_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/snapshots/server_expand")
            .join(name)
    }

    fn visibility_prefix(visibility: &syn::Visibility) -> &'static str {
        match visibility {
            syn::Visibility::Public(_) => "pub ",
            _ => "",
        }
    }

    fn summarize_impl_self_ty(ty: &syn::Type) -> String {
        match ty {
            syn::Type::Path(type_path) => type_path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>()
                .join("::"),
            _ => "Self".to_owned(),
        }
    }

    fn push_item_snapshot(lines: &mut Vec<String>, indent: usize, item: &syn::Item) {
        let prefix = "  ".repeat(indent);
        match item {
            syn::Item::Mod(item_mod) => {
                lines.push(format!(
                    "{prefix}{}mod {}",
                    visibility_prefix(&item_mod.vis),
                    item_mod.ident
                ));
                if let Some((_, items)) = &item_mod.content {
                    for item in items {
                        push_item_snapshot(lines, indent + 1, item);
                    }
                }
            }
            syn::Item::Fn(item_fn) => {
                lines.push(format!(
                    "{prefix}{}fn {}",
                    visibility_prefix(&item_fn.vis),
                    item_fn.sig.ident
                ));
            }
            syn::Item::Struct(item_struct) => {
                lines.push(format!(
                    "{prefix}{}struct {}",
                    visibility_prefix(&item_struct.vis),
                    item_struct.ident
                ));
            }
            syn::Item::Enum(item_enum) => {
                lines.push(format!(
                    "{prefix}{}enum {}",
                    visibility_prefix(&item_enum.vis),
                    item_enum.ident
                ));
            }
            syn::Item::Type(item_type) => {
                lines.push(format!(
                    "{prefix}{}type {}",
                    visibility_prefix(&item_type.vis),
                    item_type.ident
                ));
            }
            syn::Item::Const(item_const) => {
                lines.push(format!(
                    "{prefix}{}const {}",
                    visibility_prefix(&item_const.vis),
                    item_const.ident
                ));
            }
            syn::Item::Impl(item_impl) => {
                lines.push(format!(
                    "{prefix}impl {}",
                    summarize_impl_self_ty(&item_impl.self_ty)
                ));
                for impl_item in &item_impl.items {
                    if let syn::ImplItem::Fn(method) = impl_item {
                        lines.push(format!(
                            "{}{}fn {}",
                            "  ".repeat(indent + 1),
                            visibility_prefix(&method.vis),
                            method.sig.ident
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    fn expanded_code_summary(rendered: &str) -> String {
        let file = syn::parse_file(rendered).expect("expanded output should parse");
        let mut lines = Vec::new();
        for item in &file.items {
            push_item_snapshot(&mut lines, 0, item);
        }
        lines.join("\n") + "\n"
    }

    fn assert_text_snapshot(snapshot: &Path, actual: &str) {
        if std::env::var_os("VSR_UPDATE_SNAPSHOTS").is_some() {
            if let Some(parent) = snapshot.parent() {
                fs::create_dir_all(parent).expect("snapshot parent should be creatable");
            }
            fs::write(snapshot, actual).expect("snapshot should be writable");
            return;
        }

        let expected = fs::read_to_string(snapshot).unwrap_or_else(|error| {
            panic!(
                "snapshot {} is missing or unreadable: {error}. Re-run with VSR_UPDATE_SNAPSHOTS=1 to create it.",
                snapshot.display()
            )
        });
        let expected = normalize_snapshot_text(&expected);
        let actual = normalize_snapshot_text(actual);
        assert_eq!(
            expected,
            actual,
            "snapshot mismatch at {}",
            snapshot.display()
        );
    }

    fn normalize_snapshot_text(value: &str) -> String {
        value
            .replace("\r\n", "\n")
            .trim_end_matches('\n')
            .to_owned()
    }

    fn assert_expanded_output_matches_snapshot(input: &Path, snapshot_name: &str, root: &Path) {
        let output_name = snapshot_name.trim_end_matches(".txt").to_owned() + ".expanded.rs";
        let output = root.join(output_name);
        expand_server_code(input, Some(&output), false).expect("server expansion should succeed");
        let rendered = read_to_string(&output);
        let summary = expanded_code_summary(&rendered);
        assert_text_snapshot(&snapshot_path(snapshot_name), &summary);
    }

    fn run_generated_project_rustc(project_dir: &Path, target_dir: &Path) {
        let mut command = Command::new("cargo");
        // Deny warnings on generated code, not every path dependency. Workspace
        // dependency lint debt is separately checked by the workspace Clippy job.
        command.args(["rustc", "--", "-D", "warnings"]);
        command.current_dir(project_dir);
        command.env("CARGO_TARGET_DIR", target_dir);
        let output = command
            .output()
            .expect("generated rustc should run successfully");
        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            panic!(
                "generated rustc failed for {}\nstdout:\n{}\nstderr:\n{}",
                project_dir.display(),
                stdout,
                stderr
            );
        }
    }

    fn run_generated_project_cargo_clippy(project_dir: &Path, target_dir: &Path) {
        let mut command = Command::new("cargo");
        command.args(["clippy", "--no-deps", "--", "-D", "warnings"]);
        command.current_dir(project_dir);
        command.env("CARGO_TARGET_DIR", target_dir);
        let output = command
            .output()
            .expect("generated cargo clippy should run successfully");
        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            panic!(
                "generated cargo clippy failed for {}\nstdout:\n{}\nstderr:\n{}",
                project_dir.display(),
                stdout,
                stderr
            );
        }
    }

    fn assert_generated_project_is_warning_clean(input: &Path, package_name: &str, root: &Path) {
        let project_dir = root.join(package_name);
        emit_server_project(
            input,
            &project_dir,
            Some(package_name.to_owned()),
            false,
            false,
        )
        .expect("generated server project should emit");

        run_generated_project_rustc(&project_dir, &generated_project_cargo_target_dir());
    }

    fn assert_generated_project_is_clippy_clean(input: &Path, package_name: &str, root: &Path) {
        let project_dir = root.join(package_name);
        emit_server_project(
            input,
            &project_dir,
            Some(package_name.to_owned()),
            false,
            false,
        )
        .expect("generated server project should emit");

        run_generated_project_cargo_clippy(&project_dir, &generated_project_cargo_target_dir());
    }

    fn env_lock() -> &'static Mutex<()> {
        crate::test_support::env_lock()
    }

    fn capture_files(dir: &Path) -> Vec<PathBuf> {
        let mut files = fs::read_dir(dir)
            .expect("capture dir should exist")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .collect::<Vec<_>>();
        files.sort();
        files
    }

    fn extract_token_from_text(text: &str) -> String {
        let start = text
            .find("token=")
            .expect("email should contain a token parameter")
            + "token=".len();
        text[start..]
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
            .collect()
    }

    fn extract_url_from_text(text: &str) -> String {
        let start = text
            .find("http://")
            .or_else(|| text.find("https://"))
            .expect("email should contain an absolute URL");
        text[start..]
            .lines()
            .next()
            .expect("email URL line should exist")
            .trim()
            .to_owned()
    }

    fn path_and_query_from_url(url: &str) -> String {
        let authority_start = url.find("://").map(|index| index + 3).unwrap_or(0);
        let path_start = url[authority_start..]
            .find('/')
            .map(|index| authority_start + index);
        match path_start {
            Some(index) => url[index..].to_owned(),
            None => "/".to_owned(),
        }
    }

    fn token_from_capture(path: &Path) -> String {
        let body = read_to_string(path);
        let payload: Value = serde_json::from_str(&body).expect("capture file should be JSON");
        let text_body = payload
            .get("text_body")
            .and_then(Value::as_str)
            .expect("capture payload should contain text_body");
        extract_token_from_text(text_body)
    }

    fn url_from_capture(path: &Path) -> String {
        let body = read_to_string(path);
        let payload: Value = serde_json::from_str(&body).expect("capture file should be JSON");
        let text_body = payload
            .get("text_body")
            .and_then(Value::as_str)
            .expect("capture payload should contain text_body");
        extract_url_from_text(text_body)
    }

    fn free_bind_addr() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral port should bind");
        let addr = listener
            .local_addr()
            .expect("listener address should resolve");
        drop(listener);
        format!("127.0.0.1:{}", addr.port())
    }

    fn wait_for_http_ready(client: &Client, url: &str, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        let mut last_error = None;

        while Instant::now() < deadline {
            match client.get(url).send() {
                Ok(response) if response.status().is_success() => return Ok(()),
                Ok(response) => {
                    last_error = Some(format!("server responded with {}", response.status()));
                }
                Err(error) => {
                    last_error = Some(error.to_string());
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        Err(last_error.unwrap_or_else(|| "server never became ready".to_owned()))
    }

    fn send_with_transient_retry(
        mut request: impl FnMut() -> reqwest::blocking::RequestBuilder,
    ) -> Result<reqwest::blocking::Response, String> {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut last_error = None;

        while Instant::now() < deadline {
            match request().send() {
                Ok(response) => return Ok(response),
                Err(error) if error.is_request() || error.is_connect() || error.is_timeout() => {
                    last_error = Some(format!("{error:?}"));
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(error) => return Err(format!("{error:?}")),
            }
        }

        Err(last_error.unwrap_or_else(|| "request did not complete".to_owned()))
    }

    fn wait_for_capture_count(dir: &Path, expected: usize, timeout: Duration) -> Vec<PathBuf> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let files = capture_files(dir);
            if files.len() >= expected {
                return files;
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        panic!(
            "expected at least {expected} captured emails in {}, found {}",
            dir.display(),
            capture_files(dir).len()
        );
    }

    struct SpawnedBinary {
        child: Child,
        stdout_log: PathBuf,
        stderr_log: PathBuf,
    }

    impl SpawnedBinary {
        fn new(child: Child, stdout_log: PathBuf, stderr_log: PathBuf) -> Self {
            Self {
                child,
                stdout_log,
                stderr_log,
            }
        }

        fn logs(&self) -> String {
            let stdout = fs::read_to_string(&self.stdout_log).unwrap_or_default();
            let stderr = fs::read_to_string(&self.stderr_log).unwrap_or_default();
            format!(
                "stdout:\n{stdout}\n\nstderr:\n{stderr}\nlog files:\n- {}\n- {}",
                self.stdout_log.display(),
                self.stderr_log.display()
            )
        }

        fn stop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    impl Drop for SpawnedBinary {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn bridgeboard_http_client() -> Client {
        Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(10))
            .default_headers({
                let mut headers = reqwest::header::HeaderMap::new();
                headers.insert(
                    reqwest::header::HeaderName::from_static(
                        rest_macro_core::security::DEFAULT_ANON_CLIENT_HEADER_NAME,
                    ),
                    reqwest::header::HeaderValue::from_static(
                        rest_macro_core::security::DEFAULT_ANON_CLIENT_FALLBACK_KEY,
                    ),
                );
                headers
            })
            .build()
            .expect("http client should build")
    }

    fn spawn_bridgeboard_binary(
        output: &Path,
        root: &Path,
        bind_addr: &str,
        jwt_secret: &str,
        turso_key: &str,
        capture_dir: &Path,
        stdout_log: &Path,
        stderr_log: &Path,
    ) -> SpawnedBinary {
        let stdout = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(stdout_log)
            .expect("stdout log should open");
        let stderr = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(stderr_log)
            .expect("stderr log should open");
        let child = Command::new(output)
            .current_dir(root)
            .env("BIND_ADDR", bind_addr)
            .env("VSR_HTTP_WORKERS", "1")
            .env("JWT_SECRET", jwt_secret)
            .env("TURSO_ENCRYPTION_KEY", turso_key)
            .env("VSR_AUTH_EMAIL_CAPTURE_DIR", capture_dir)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("built binary should start");
        SpawnedBinary::new(child, stdout_log.to_path_buf(), stderr_log.to_path_buf())
    }

    #[test]
    fn sanitize_package_name_normalizes_values() {
        assert_eq!(
            sanitize_package_name("Commerce Bench API"),
            "commerce-bench-api"
        );
        assert_eq!(sanitize_package_name("9service"), "vsr-9service");
        assert_eq!(sanitize_package_name("___"), "vsr-eon-server");
    }

    #[test]
    fn resolve_binary_output_path_defaults_to_input_directory() {
        let input = fixture_path("blog_api.eon");
        let service = compiler::load_service_from_path(&input).expect("service should load");
        let resolved = resolve_binary_output_path(&input, &service, None, None)
            .expect("default output should resolve");
        assert_eq!(
            resolved,
            input
                .parent()
                .expect("fixture should have parent")
                .join(binary_file_name("blog-api"))
        );
    }

    #[test]
    fn resolve_binary_output_path_places_binary_inside_existing_directory() {
        let input = fixture_path("blog_api.eon");
        let service = compiler::load_service_from_path(&input).expect("service should load");
        let root = test_root();
        fs::create_dir_all(&root).expect("output directory should exist");
        let resolved = resolve_binary_output_path(&input, &service, Some(&root), None)
            .expect("directory output should resolve");
        assert_eq!(
            resolved,
            resolve_absolute_path(&root)
                .expect("directory should resolve")
                .join(binary_file_name("blog-api"))
        );
    }

    #[test]
    fn resolve_generated_package_name_defaults_to_input_file_stem() {
        let resolved = resolve_generated_package_name(&example_path("todo_app/todo_app.eon"), None)
            .expect("default package name should resolve");
        assert_eq!(resolved, "todo-app");
    }

    #[test]
    fn resolve_build_cache_root_is_stable_for_same_service_and_package() {
        let input = fixture_path("blog_api.eon");
        let service = compiler::load_service_from_path(&input).expect("service should load");
        let first = resolve_build_cache_root(&input, &service, "blog-api", None)
            .expect("build cache root should resolve");
        let second = resolve_build_cache_root(&input, &service, "blog-api", None)
            .expect("build cache root should resolve");

        assert_eq!(first, second);
        assert!(
            first.starts_with(
                input
                    .parent()
                    .expect("fixture should have parent")
                    .join(".vsr-build")
                    .join("blog-api")
            )
        );
    }

    #[test]
    fn resolve_binary_output_path_uses_build_config_relative_to_input() {
        let root = test_root().join("binary-config");
        fs::create_dir_all(&root).expect("test root should exist");
        let input = root.join("service.eon");
        fs::write(
            &input,
            r#"
module: "build_output_demo"
build: {
    artifacts: {
        binary: {
            path: "dist/custom-api"
        }
    }
}
resources: [
    {
        name: "Post"
        fields: [{ name: "id", type: I64 }]
    }
]
"#,
        )
        .expect("service should write");

        let service = compiler::load_service_from_path(&input).expect("service should load");
        let resolved =
            resolve_binary_output_path(&input, &service, None, None).expect("path should resolve");
        assert_eq!(resolved, root.join("dist/custom-api"));
    }

    #[test]
    fn resolve_binary_output_path_prefers_declared_env_override() {
        let _lock = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        let root = test_root().join("binary-env");
        fs::create_dir_all(&root).expect("test root should exist");
        let input = root.join("service.eon");
        fs::write(
            &input,
            r#"
module: "build_output_env_demo"
build: {
    artifacts: {
        binary: {
            path: "dist/fallback-api"
            env: "CMS_BINARY_PATH"
        }
    }
}
resources: [
    {
        name: "Post"
        fields: [{ name: "id", type: I64 }]
    }
]
"#,
        )
        .expect("service should write");

        unsafe {
            std::env::set_var("CMS_BINARY_PATH", "env/custom-api");
        }
        let service = compiler::load_service_from_path(&input).expect("service should load");
        let resolved =
            resolve_binary_output_path(&input, &service, None, None).expect("path should resolve");
        assert_eq!(resolved, root.join("env/custom-api"));
        unsafe {
            std::env::remove_var("CMS_BINARY_PATH");
        }
    }

    #[test]
    fn resolve_build_cache_root_uses_build_config_relative_to_input() {
        let root = test_root().join("cache-config");
        fs::create_dir_all(&root).expect("test root should exist");
        let input = root.join("service.eon");
        fs::write(
            &input,
            r#"
module: "build_cache_demo"
build: {
    artifacts: {
        cache: {
            root: "build-cache"
        }
    }
}
resources: [
    {
        name: "Post"
        fields: [{ name: "id", type: I64 }]
    }
]
"#,
        )
        .expect("service should write");

        let service = compiler::load_service_from_path(&input).expect("service should load");
        let resolved = resolve_build_cache_root(&input, &service, "build-cache-demo", None)
            .expect("cache root should resolve");
        assert!(
            resolved.starts_with(root.join("build-cache").join("build-cache-demo")),
            "{}",
            resolved.display()
        );
    }

    #[test]
    fn resolve_bundle_output_path_uses_config_when_binary_is_not_overridden() {
        let root = test_root().join("bundle-config");
        fs::create_dir_all(&root).expect("test root should exist");
        let input = root.join("service.eon");
        fs::write(
            &input,
            r#"
module: "bundle_demo"
build: {
    artifacts: {
        bundle: {
            path: "dist/site.bundle"
        }
    }
}
resources: [
    {
        name: "Post"
        fields: [{ name: "id", type: I64 }]
    }
]
"#,
        )
        .expect("service should write");

        let service = compiler::load_service_from_path(&input).expect("service should load");
        let binary_output = root.join("bundle-demo");
        let resolved = resolve_bundle_output_path(&input, &service, &binary_output, false)
            .expect("bundle should resolve");
        assert_eq!(resolved, root.join("dist/site.bundle"));
    }

    #[test]
    fn resolve_bundle_output_path_follows_explicit_binary_output() {
        let root = test_root().join("bundle-cli-override");
        fs::create_dir_all(&root).expect("test root should exist");
        let input = root.join("service.eon");
        fs::write(
            &input,
            r#"
module: "bundle_override_demo"
build: {
    artifacts: {
        bundle: {
            path: "dist/ignored.bundle"
        }
    }
}
resources: [
    {
        name: "Post"
        fields: [{ name: "id", type: I64 }]
    }
]
"#,
        )
        .expect("service should write");

        let service = compiler::load_service_from_path(&input).expect("service should load");
        let binary_output = root.join("bin/override-api");
        let resolved = resolve_bundle_output_path(&input, &service, &binary_output, true)
            .expect("bundle should resolve");
        assert_eq!(resolved, root.join("bin/override-api.bundle"));
    }

    #[test]
    fn clean_build_cache_removes_explicit_cache_dir() {
        let root = test_root().join("build-cache");
        fs::create_dir_all(root.join("project")).expect("cache project dir should be created");
        fs::create_dir_all(root.join("target")).expect("cache target dir should be created");
        fs::write(
            root.join("project/Cargo.toml"),
            "[package]\nname = \"demo\"\n",
        )
        .expect("cache project file should be created");

        let removed = clean_build_cache(None, Some(&root)).expect("build cache should be removed");
        assert_eq!(removed, root);
        assert!(!removed.exists(), "cache root should be removed");
    }

    #[test]
    fn resolve_clean_build_cache_root_uses_service_input() {
        let root = test_root().join("clean-service-cache");
        fs::create_dir_all(&root).expect("test root should exist");
        let input = root.join("service.eon");
        fs::write(
            &input,
            r#"
module: "clean_demo"
resources: [
    {
        name: "Post"
        fields: [{ name: "id", type: I64 }]
    }
]
"#,
        )
        .expect("service should write");

        let resolved = resolve_clean_build_cache_root(Some(&input), None)
            .expect("service clean cache should resolve");
        let package_name =
            resolve_generated_package_name(&input, None).expect("package name should resolve");
        assert_eq!(
            resolved,
            root.join(DEFAULT_BUILD_CACHE_DIR)
                .join(&package_name)
                .join(stable_build_cache_key(&input, &package_name).expect("cache key"))
        );
    }

    #[test]
    fn text_file_busy_classifier_matches_cargo_error_output() {
        assert!(is_text_file_busy_failure(
            "",
            "Caused by:\n  Text file busy (os error 26)\n",
        ));
        assert!(is_text_file_busy_failure("", "process failed with ETXTBSY"));
        assert!(!is_text_file_busy_failure(
            "",
            "error: linker `cc` not found"
        ));
    }

    #[test]
    fn emit_server_project_writes_project_files() {
        let root = test_root();
        emit_server_project(
            &fixture_path("blog_api.eon"),
            &root,
            Some("blog-server".to_owned()),
            false,
            false,
        )
        .expect("server project should emit");

        assert!(root.join("Cargo.toml").exists());
        assert!(root.join("src/main.rs").exists());
        assert!(root.join("src/generated.rs").exists());
        assert!(root.join("blog_api.eon").exists());
        assert!(root.join("openapi.json").exists());
        assert!(root.join("migrations/0001_service.sql").exists());

        let main_rs = read_to_string(&root.join("src/main.rs"));
        assert!(main_rs.contains("mod generated;"));
        assert!(!main_rs.contains("auth_rate_limiter"));
        assert!(!main_rs.contains("rest_api_from_eon!("));
        assert!(main_rs.contains("generated::blog_api::security()"));
        assert!(main_rs.contains("generated::blog_api::runtime()"));
        assert!(main_rs.contains("resolve_database_config("));
        assert!(main_rs.contains("&generated::blog_api::database()"));
        assert!(main_rs.contains("resolve_database_url("));
        assert!(main_rs.contains("prepare_database_engine(&database_config)"));
        assert!(main_rs.contains("generated::blog_api::configure"));
        assert!(main_rs.contains("compression_middleware"));
        assert!(main_rs.contains("cors_middleware"));
        assert!(main_rs.contains("security_headers_middleware"));
        assert!(main_rs.contains(".route(\"/healthz\""));
        assert!(main_rs.contains(".route(\"/readyz\""));
        assert!(main_rs.contains("record_http_request"));
        assert!(main_rs.contains(".route(\"/openapi.json\""));
        assert!(main_rs.contains(".route(\"/docs\""));

        let generated = read_to_string(&root.join("src/generated.rs"));
        assert!(generated.contains("pub mod blog_api"));
        assert!(generated.contains("include_str!(\"../blog_api.eon\")"));

        let cargo_toml = read_to_string(&root.join("Cargo.toml"));
        assert!(cargo_toml.contains("name = \"blog-server\""));
        let runtime_dependency = cargo_toml
            .lines()
            .find(|line| line.starts_with("very_simple_rest = "))
            .expect("generated project should depend on very_simple_rest");
        assert!(runtime_dependency.contains("\"sqlite\", \"turso-local\""));
        assert!(!runtime_dependency.contains("\"macros\""));

        let migration = read_to_string(&root.join("migrations/0001_service.sql"));
        assert!(migration.contains("CREATE TABLE post"));
        assert!(migration.contains("CREATE TABLE comment"));

        let env_example = read_to_string(&root.join(".env.example"));
        assert!(env_example.contains("sqlite:var/data/blog_api.db?mode=rwc"));
        assert!(env_example.contains("Local Turso bootstrap"));
        assert!(env_example.contains("TURSO_ENCRYPTION_KEY=change-me-hex-key"));

        let openapi = read_to_string(&root.join("openapi.json"));
        assert!(openapi.contains("\"openapi\": \"3.0.3\""));
        assert!(openapi.contains("\"/post\""));
        assert!(!openapi.contains("\"/auth/login\""));
    }

    #[test]
    fn expand_server_code_writes_direct_compiler_output() {
        let output = test_root().join("expanded.rs");
        expand_server_code(&fixture_path("blog_api.eon"), Some(&output), false)
            .expect("server expansion should succeed");

        let expanded = read_to_string(&output);
        assert!(expanded.contains("pub mod blog_api"));
        assert!(expanded.contains("include_str!"));
        assert!(expanded.contains("pub fn configure"));
    }

    #[test]
    fn expand_server_code_rejects_existing_output_without_force() {
        let output = test_root().join("expanded.rs");
        fs::create_dir_all(output.parent().expect("output should have a parent"))
            .expect("output parent should be creatable");
        fs::write(&output, "// existing").expect("existing output file should be writable");

        let error = expand_server_code(&fixture_path("blog_api.eon"), Some(&output), false)
            .expect_err("expansion should reject existing files without --force");
        assert!(
            error.to_string().contains("output file already exists"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn expand_server_code_defaults_output_next_to_input() {
        let root = test_root();
        fs::create_dir_all(&root).expect("test root should be creatable");
        let input = root.join("demo-api.eon");
        fs::copy(fixture_path("blog_api.eon"), &input).expect("fixture should copy");

        let output =
            expand_server_code(&input, None, false).expect("default expansion should work");
        assert_eq!(output, root.join("demo-api.expanded.rs"));
        assert!(output.exists(), "default output file should exist");
    }

    #[test]
    fn expand_server_code_blog_matches_snapshot() {
        let root = test_root();
        assert_expanded_output_matches_snapshot(
            &fixture_path("blog_api.eon"),
            "blog_api_summary.txt",
            &root,
        );
    }

    #[test]
    fn expand_server_code_cms_matches_snapshot() {
        let root = test_root();
        let cms = root.join("cms");
        // Expansion resolves both the static directories and the SPA index.
        let dist = cms.join("web/dist");
        fs::create_dir_all(dist.join("assets")).expect("static fixture should exist");
        fs::copy(example_path("cms/web/index.html"), dist.join("index.html"))
            .expect("CMS index should copy");
        let input = cms.join("api.eon");
        fs::copy(example_path("cms/api.eon"), &input).expect("CMS config should copy");
        assert_expanded_output_matches_snapshot(&input, "cms_api_summary.txt", &root);
    }

    #[test]
    fn resolve_expanded_output_path_defaults_to_stem_expanded_rs() {
        let input = Path::new("configs/api.eon");
        assert_eq!(
            resolve_expanded_output_path(input, None),
            PathBuf::from("configs/api.expanded.rs")
        );
    }

    #[test]
    fn emit_server_project_defaults_package_name_to_input_file_stem() {
        let root = test_root();
        emit_server_project(
            &example_path("todo_app/todo_app.eon"),
            &root,
            None,
            true,
            false,
        )
        .expect("server project should emit");

        let cargo_toml = read_to_string(&root.join("Cargo.toml"));
        assert!(cargo_toml.contains("name = \"todo-app\""));

        let main_rs = read_to_string(&root.join("src/main.rs"));
        assert!(main_rs.contains("&generated::todo_app_api::database()"));
    }

    #[test]
    fn emit_server_project_includes_auth_migration_when_requested() {
        let root = test_root();
        emit_server_project(
            &fixture_path("blog_api.eon"),
            &root,
            Some("auth-blog-server".to_owned()),
            true,
            false,
        )
        .expect("server project should emit");

        assert!(root.join("migrations/0000_auth.sql").exists());
        assert!(root.join("migrations/0001_auth_management.sql").exists());
        assert!(root.join("migrations/0002_service.sql").exists());
        let main_rs = read_to_string(&root.join("src/main.rs"));
        assert!(
            main_rs.contains(
                "very_simple_rest::core::auth::auth_api_routes_with_settings_and_limiter"
            )
        );
        let limiter_setup = main_rs
            .find("let auth_rate_limiter = web::Data::new(")
            .unwrap();
        let worker_factory = main_rs
            .find("let server = vsr_runtime::http::application::bind(")
            .unwrap();
        assert!(
            limiter_setup < worker_factory,
            "all workers must share one budget"
        );
        assert!(main_rs.contains("auth_rate_limiter.clone()"));
        assert!(
            main_rs.contains(
                "very_simple_rest::core::auth::public_auth_discovery_routes_with_settings"
            )
        );
        assert!(
            main_rs.contains(
                "very_simple_rest::core::auth::ensure_jwt_secret_configured_with_settings"
            )
        );
        let openapi = read_to_string(&root.join("openapi.json"));
        assert!(openapi.contains("\"/auth/login\""));
        assert!(openapi.contains("\"Account\""));
        assert!(openapi.contains("\"/auth/password-reset/request\""));
    }

    #[test]
    fn emit_server_project_surfaces_security_env_overrides() {
        let root = test_root();
        emit_server_project(
            &fixture_path("security_api.eon"),
            &root,
            Some("security-server".to_owned()),
            true,
            false,
        )
        .expect("security server project should emit");

        let env_example = read_to_string(&root.join(".env.example"));
        assert!(env_example.contains("# CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000"));
        assert!(env_example.contains("# TRUSTED_PROXIES=127.0.0.1,::1"));
        assert!(env_example.contains("JWT_SECRET=change-me"));
        assert!(env_example.contains("APP_LOG=debug,sqlx=warn"));

        let readme = read_to_string(&root.join("README.md"));
        assert!(readme.contains("Compiled logging defaults:"));
        assert!(readme.contains("Compiled security defaults:"));
        assert!(readme.contains("Optional security env vars surfaced in `.env.example`"));
        assert!(env_example.contains("TURSO_ENCRYPTION_KEY=change-me-hex-key"));

        let main_rs = read_to_string(&root.join("src/main.rs"));
        assert!(main_rs.contains("let logging = generated::security_api::logging();"));
        assert!(main_rs.contains("logging.init_env_logger();"));
    }

    #[test]
    fn emit_server_project_wires_rustls_tls_when_configured() {
        let root = test_root();
        emit_server_project(
            &fixture_path("tls_api.eon"),
            &root,
            Some("tls-server".to_owned()),
            false,
            false,
        )
        .expect("tls-enabled server project should emit");

        let main_rs = read_to_string(&root.join("src/main.rs"));
        assert!(main_rs.contains("let tls_config = generated::tls_api::tls();"));
        assert!(main_rs.contains("vsr_runtime::tls::load_rustls_server_config"));
        assert!(main_rs.contains("load_rustls_server_config(&tls_config, &tls_base_dir)"));
        assert!(
            main_rs.contains("application::bind(&bind_addr, server_workers, Some(rustls_config)")
        );

        let cargo_toml = read_to_string(&root.join("Cargo.toml"));
        assert!(
            cargo_toml.contains("actix-web = { version = \"4.21\", default-features = false, features = [\"macros\", \"rustls-0_23\"] }")
        );
        assert!(cargo_toml.contains("vsr-runtime = {"));
        assert!(
            cargo_toml.contains("default-features = false, features = [\"application\", \"tls\"]")
        );

        let env_example = read_to_string(&root.join(".env.example"));
        assert!(env_example.contains("BIND_ADDR=127.0.0.1:8443"));
        assert!(env_example.contains("# TLS_CERT_PATH=certs/dev-cert.pem"));
        assert!(env_example.contains("# TLS_KEY_PATH=certs/dev-key.pem"));

        let readme = read_to_string(&root.join("README.md"));
        assert!(readme.contains("Rustls TLS is enabled"));
        assert!(readme.contains("vsr tls self-signed"));
    }

    #[test]
    fn emit_server_project_copies_configured_static_directories() {
        let root = test_root();
        emit_server_project(
            &fixture_path("static_site_api.eon"),
            &root,
            Some("static-site-server".to_owned()),
            false,
            false,
        )
        .expect("server project should emit");

        let main_rs = read_to_string(&root.join("src/main.rs"));
        assert!(main_rs.contains(".configure(generated::static_site_api::configure_static)"));
        assert!(root.join("static_site/index.html").exists());
        assert!(root.join("static_site/assets/app.js").exists());
    }

    #[test]
    fn emit_server_project_wires_turso_local_bootstrap() {
        let root = test_root();
        emit_server_project(
            &fixture_path("turso_local_api.eon"),
            &root,
            Some("turso-local-server".to_owned()),
            false,
            false,
        )
        .expect("server project should emit");

        let main_rs = read_to_string(&root.join("src/main.rs"));
        assert!(main_rs.contains("&generated::turso_local_api::database()"));
        assert!(main_rs.contains("prepare_database_engine(&database_config)"));
        assert!(main_rs.contains("generated::turso_local_api::default_database_url()"));

        let cargo_toml = read_to_string(&root.join("Cargo.toml"));
        assert!(cargo_toml.contains("\"sqlite\", \"turso-local\""));

        let env_example = read_to_string(&root.join(".env.example"));
        assert!(env_example.contains("sqlite:var/data/turso_local.db?mode=rwc"));
        assert!(env_example.contains("Local Turso bootstrap"));
    }

    #[test]
    fn emit_server_project_wires_build_profile_overrides_from_eon() {
        let root = test_root();
        emit_server_project(
            &fixture_path("build_config_api.eon"),
            &root,
            Some("build-config-server".to_owned()),
            false,
            false,
        )
        .expect("build-config server project should emit");

        let cargo_toml = read_to_string(&root.join("Cargo.toml"));
        assert!(cargo_toml.contains("[profile.release]"));
        assert!(cargo_toml.contains("lto = \"thin\""));
        assert!(cargo_toml.contains("codegen-units = 1"));
        assert!(cargo_toml.contains("strip = \"debuginfo\""));

        let cargo_config = read_to_string(&root.join(".cargo/config.toml"));
        assert!(cargo_config.contains("target-cpu=native"));

        let readme = read_to_string(&root.join("README.md"));
        assert!(readme.contains(
            "Compiled release build defaults: thin LTO, codegen-units = 1, strip debug symbols."
        ));
        assert!(readme.contains("target-cpu=native"));
    }

    #[test]
    fn emit_server_project_wires_encrypted_turso_local_bootstrap() {
        let root = test_root();
        emit_server_project(
            &fixture_path("turso_local_encrypted_api.eon"),
            &root,
            Some("turso-local-encrypted-server".to_owned()),
            false,
            false,
        )
        .expect("encrypted turso local server project should emit");

        let main_rs = read_to_string(&root.join("src/main.rs"));
        assert!(main_rs.contains("&generated::turso_local_encrypted_api::database()"));
        assert!(main_rs.contains("prepare_database_engine(&database_config)"));

        let cargo_toml = read_to_string(&root.join("Cargo.toml"));
        assert!(cargo_toml.contains("\"sqlite\", \"turso-local\""));

        let env_example = read_to_string(&root.join(".env.example"));
        assert!(env_example.contains("TURSO_ENCRYPTION_KEY=change-me-hex-key"));
        assert!(env_example.contains("Local Turso bootstrap"));

        let readme = read_to_string(&root.join("README.md"));
        assert!(readme.contains("Local encryption is enabled."));
        assert!(readme.contains("TURSO_ENCRYPTION_KEY"));
    }

    #[test]
    fn emit_server_project_rejects_builtin_auth_for_service_owned_user_table() {
        let root = test_root();
        let error = emit_server_project(
            &fixture_path("user_table_api.eon"),
            &root,
            Some("user-table-server".to_owned()),
            true,
            false,
        )
        .expect_err("default built-in auth should reject a service-owned user table");

        assert!(
            error.to_string().contains("re-run with `--without-auth`"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn emit_server_project_can_opt_out_of_builtin_auth_for_service_owned_user_table() {
        let root = test_root();
        emit_server_project(
            &fixture_path("user_table_api.eon"),
            &root,
            Some("user-table-server".to_owned()),
            false,
            false,
        )
        .expect("service-owned user table should emit when built-in auth is disabled");

        assert!(root.join("migrations/0001_service.sql").exists());
        assert!(!root.join("migrations/0000_auth.sql").exists());

        let openapi = read_to_string(&root.join("openapi.json"));
        assert!(!openapi.contains("\"/auth/login\""));
    }

    #[test]
    fn emit_server_project_surfaces_auth_email_env_hints() {
        let root = test_root();
        emit_server_project(
            &fixture_path("auth_management_api.eon"),
            &root,
            Some("auth-management-server".to_owned()),
            true,
            false,
        )
        .expect("auth management server project should emit");

        let env_example = read_to_string(&root.join(".env.example"));
        assert!(env_example.contains("RESEND_API_KEY=change-me"));
        assert!(env_example.contains("RESEND_API_KEY_FILE=/run/secrets/RESEND_API_KEY"));

        let openapi = read_to_string(&root.join("openapi.json"));
        assert!(openapi.contains("\"/auth/account/password\""));
        assert!(openapi.contains("\"/auth/admin/users/{id}/verification\""));
    }

    #[test]
    fn export_generated_runtime_artifacts_writes_sidecar_bundle() {
        let root = test_root();
        let project_dir = root.join("project");
        let migrations = project_dir.join("migrations");
        fs::create_dir_all(&migrations).expect("project migrations directory should exist");
        fs::write(project_dir.join(".env.example"), "JWT_SECRET=change-me\n")
            .expect("env example should write");
        fs::write(project_dir.join("README.md"), "# Generated\n").expect("readme should write");
        fs::write(project_dir.join("openapi.json"), "{ }\n").expect("openapi should write");
        fs::write(
            project_dir.join("service.eon"),
            fs::read_to_string(fixture_path("blog_api.eon")).expect("fixture should read"),
        )
        .expect("eon should write");
        fs::write(migrations.join("0000_auth.sql"), "-- auth\n").expect("migration should write");
        fs::write(
            migrations.join("0001_auth_management.sql"),
            "-- auth management\n",
        )
        .expect("management migration should write");

        let output = root.join("dist/api-server");
        let bundle_output = build_artifact_dir(&output).expect("artifact dir should resolve");
        let artifact_dir = export_generated_runtime_artifacts(&project_dir, &bundle_output, false)
            .expect("runtime artifacts should export");

        assert_eq!(artifact_dir, bundle_output);
        assert!(artifact_dir.join(".env.example").exists());
        assert!(artifact_dir.join("README.md").exists());
        assert!(artifact_dir.join("openapi.json").exists());
        assert!(artifact_dir.join("service.eon").exists());
        assert!(artifact_dir.join("migrations/0000_auth.sql").exists());
        assert!(
            artifact_dir
                .join("migrations/0001_auth_management.sql")
                .exists()
        );
    }

    #[test]
    fn export_generated_runtime_artifacts_copies_static_dirs_into_bundle() {
        let root = test_root();
        let project_dir = root.join("project");
        emit_server_project(
            &fixture_path("static_site_api.eon"),
            &project_dir,
            Some("static-site-server".to_owned()),
            false,
            false,
        )
        .expect("server project should emit");

        let output = root.join("dist/static-site-server");
        let bundle_output = build_artifact_dir(&output).expect("artifact dir should resolve");
        let artifact_dir = export_generated_runtime_artifacts(&project_dir, &bundle_output, false)
            .expect("runtime artifacts should export");

        assert!(artifact_dir.join("static_site/index.html").exists());
        assert!(artifact_dir.join("static_site/assets/app.js").exists());
        assert!(!artifact_dir.join("static_site/index.html.gz").exists());
        assert!(!artifact_dir.join("static_site/index.html.br").exists());
        assert!(!artifact_dir.join("static_site/assets/app.js.gz").exists());
        assert!(!artifact_dir.join("static_site/assets/app.js.br").exists());
    }

    #[test]
    fn export_generated_runtime_artifacts_generates_precompressed_static_dirs_into_bundle() {
        let root = test_root();
        let project_dir = root.join("project");
        emit_server_project(
            &fixture_path("static_site_precompressed_api.eon"),
            &project_dir,
            Some("static-site-precompressed-server".to_owned()),
            false,
            false,
        )
        .expect("server project should emit");

        let output = root.join("dist/static-site-precompressed-server");
        let bundle_output = build_artifact_dir(&output).expect("artifact dir should resolve");
        let artifact_dir = export_generated_runtime_artifacts(&project_dir, &bundle_output, false)
            .expect("runtime artifacts should export");

        let index_html = artifact_dir.join("static_site/index.html");
        let app_js = artifact_dir.join("static_site/assets/app.js");

        assert_eq!(
            read_gzip_to_string(&artifact_dir.join("static_site/index.html.gz")),
            read_to_string(&index_html)
        );
        assert_eq!(
            read_brotli_to_string(&artifact_dir.join("static_site/index.html.br")),
            read_to_string(&index_html)
        );
        assert_eq!(
            read_gzip_to_string(&artifact_dir.join("static_site/assets/app.js.gz")),
            read_to_string(&app_js)
        );
        assert_eq!(
            read_brotli_to_string(&artifact_dir.join("static_site/assets/app.js.br")),
            read_to_string(&app_js)
        );
    }

    #[test]
    fn export_generated_runtime_artifacts_copies_tls_files_into_bundle() {
        let root = test_root();
        let source = root.join("source");
        fs::create_dir_all(&source).expect("source dir should exist");
        let config_path = source.join("service.eon");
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

        generate_self_signed_certificate(Some(&config_path), None, None, &[], false)
            .expect("self-signed certs should generate");

        let project_dir = root.join("project");
        emit_server_project(
            &config_path,
            &project_dir,
            Some("tls-service-server".to_owned()),
            false,
            false,
        )
        .expect("tls server project should emit");

        assert!(project_dir.join("certs/dev-cert.pem").exists());
        assert!(project_dir.join("certs/dev-key.pem").exists());

        let output = root.join("dist/tls-service-server");
        let bundle_output = build_artifact_dir(&output).expect("artifact dir should resolve");
        let artifact_dir = export_generated_runtime_artifacts(&project_dir, &bundle_output, false)
            .expect("runtime artifacts should export");

        assert!(artifact_dir.join("certs/dev-cert.pem").exists());
        assert!(artifact_dir.join("certs/dev-key.pem").exists());
    }

    #[test]
    fn build_server_binary_bridgeboard_supports_clean_room_e2e() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        let root = test_root();
        let dist_dir = root.join("dist");
        fs::create_dir_all(&dist_dir).expect("dist dir should exist");

        let output = dist_dir.join(binary_file_name("bridgeboard"));
        build_server_binary(
            &example_path("bridgeboard/bridgeboard.eon"),
            &output,
            None,
            Some(root.join("build")),
            true,
            false,
            None,
            false,
            false,
        )
        .expect("bridgeboard binary should build");

        let artifact_dir = build_artifact_dir(&output).expect("artifact dir should resolve");
        let bundle_eon = artifact_dir.join("bridgeboard.eon");
        let database_url = database_url_from_service_config(&bundle_eon)
            .expect("bundle config should resolve a database url");
        assert_eq!(database_url, "sqlite:var/data/bridgeboard.db?mode=rwc");

        let capture_dir = root.join("capture");
        fs::create_dir_all(&capture_dir).expect("capture dir should exist");
        let jwt_secret = "bridgeboard-e2e-secret";
        let turso_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        unsafe {
            std::env::set_var("JWT_SECRET", jwt_secret);
            std::env::set_var("TURSO_ENCRYPTION_KEY", turso_key);
            std::env::set_var("VSR_AUTH_EMAIL_CAPTURE_DIR", &capture_dir);
            std::env::set_var("ADMIN_EMAIL", "admin@example.com");
            std::env::set_var("ADMIN_PASSWORD", "password123");
        }

        tokio::runtime::Runtime::new()
            .expect("tokio runtime should initialize")
            .block_on(run_setup(
                &database_url,
                Some(&bundle_eon),
                true,
                false,
                false,
            ))
            .expect("setup should initialize the bridgeboard database");

        assert!(
            dist_dir.join("var/data/bridgeboard.db").exists(),
            "setup should create the bundle-relative bridgeboard database"
        );
        assert!(
            !dist_dir.join("app.db").exists(),
            "setup should not create a stray app.db alongside the built binary"
        );

        let bind_addr = free_bind_addr();
        let base_url = format!("https://{bind_addr}");
        let stdout_log = root.join("bridgeboard.stdout.log");
        let stderr_log = root.join("bridgeboard.stderr.log");
        let _ = fs::remove_file(&stdout_log);
        let _ = fs::remove_file(&stderr_log);
        let mut server = spawn_bridgeboard_binary(
            &output,
            &root,
            &bind_addr,
            jwt_secret,
            turso_key,
            &capture_dir,
            &stdout_log,
            &stderr_log,
        );

        let mut client = bridgeboard_http_client();
        if let Err(error) =
            wait_for_http_ready(&client, &format!("{base_url}/"), Duration::from_secs(30))
        {
            panic!(
                "bridgeboard binary never became ready: {error}\n{}",
                server.logs()
            );
        }

        let root_response = client
            .get(format!("{base_url}/"))
            .send()
            .expect("root page should load");
        assert!(root_response.status().is_success());
        let root_body = root_response.text().expect("root page body should read");
        assert!(root_body.contains("Bridgeboard"));

        let app_js_response = client
            .get(format!("{base_url}/app.js"))
            .send()
            .expect("app.js should load");
        assert!(app_js_response.status().is_success());

        let public_catalog_response = client
            .get(format!("{base_url}/api/organization"))
            .send()
            .expect("organization list should load");
        assert!(public_catalog_response.status().is_success());
        let public_catalog: Value = public_catalog_response
            .json()
            .expect("organization list should decode");
        assert_eq!(public_catalog.get("total").and_then(Value::as_i64), Some(0));

        let admin_login_response = client
            .post(format!("{base_url}/api/auth/login"))
            .json(&json!({
                "email": "admin@example.com",
                "password": "password123",
            }))
            .send()
            .expect("admin login should succeed");
        assert_eq!(admin_login_response.status(), reqwest::StatusCode::OK);
        let admin_login: Value = admin_login_response
            .json()
            .expect("admin login response should decode");
        let admin_token = admin_login
            .get("token")
            .and_then(Value::as_str)
            .expect("admin login should return a token")
            .to_owned();

        let create_org_response = client
            .post(format!("{base_url}/api/organization"))
            .bearer_auth(&admin_token)
            .json(&json!({
                "slug": "nordic-bridge",
                "name": "Nordic Bridge Institute",
                "country": "Finland",
                "city": "Oulu",
                "website_url": "https://bridge.example",
                "contact_email": "hello@bridge.example",
                "collaboration_stage": "Open call",
                "summary": "Coordinates cross-border thesis work between applied research labs and regional industry partners."
            }))
            .send()
            .expect("organization create should succeed");
        assert_eq!(create_org_response.status(), reqwest::StatusCode::CREATED);
        let organization_location = create_org_response
            .headers()
            .get("Location")
            .and_then(|value| value.to_str().ok())
            .expect("organization create should expose a location")
            .to_owned();
        let organization: Value = create_org_response
            .json()
            .expect("organization create response should decode");
        let organization_id = organization
            .get("id")
            .and_then(Value::as_i64)
            .expect("organization create should return an id");
        assert_eq!(
            organization_location,
            format!("/api/organization/{organization_id}")
        );

        let register_response = client
            .post(format!("{base_url}/api/auth/register"))
            .json(&json!({
                "email": "alice@example.com",
                "password": "password123",
            }))
            .send()
            .expect("user registration should succeed");
        assert_eq!(register_response.status(), reqwest::StatusCode::CREATED);

        let captured = wait_for_capture_count(&capture_dir, 1, Duration::from_secs(10));
        let verification_token = token_from_capture(&captured[0]);

        let verify_response = client
            .post(format!("{base_url}/api/auth/verify-email"))
            .json(&json!({ "token": verification_token }))
            .send()
            .expect("email verification should succeed");
        assert_eq!(verify_response.status(), reqwest::StatusCode::NO_CONTENT);

        let user_login_response = client
            .post(format!("{base_url}/api/auth/login"))
            .json(&json!({
                "email": "alice@example.com",
                "password": "password123",
            }))
            .send()
            .expect("verified user login should succeed");
        assert_eq!(user_login_response.status(), reqwest::StatusCode::OK);

        let password_reset_response = client
            .post(format!("{base_url}/api/auth/password-reset/request"))
            .json(&json!({
                "email": "alice@example.com",
            }))
            .send()
            .expect("password reset request should succeed");
        assert_eq!(
            password_reset_response.status(),
            reqwest::StatusCode::ACCEPTED
        );

        let captured = wait_for_capture_count(&capture_dir, 2, Duration::from_secs(10));
        let reset_capture = captured
            .iter()
            .find(|path| url_from_capture(path).contains("/password-reset#token="))
            .expect("reset email should be captured");
        let reset_token = token_from_capture(reset_capture);
        let reset_url = url_from_capture(reset_capture);
        let reset_path_and_query = path_and_query_from_url(&reset_url);
        assert!(
            reset_path_and_query.starts_with("/api/auth/password-reset#token="),
            "unexpected reset link path: {reset_path_and_query}"
        );

        let reset_page_response = client
            .get(format!("{base_url}{reset_path_and_query}"))
            .send()
            .expect("password reset page should load");
        assert_eq!(reset_page_response.status(), reqwest::StatusCode::OK);
        let reset_page_body = reset_page_response
            .text()
            .expect("password reset page body should read");
        assert!(reset_page_body.contains("Choose A New Password"));

        server.stop();
        server = spawn_bridgeboard_binary(
            &output,
            &root,
            &bind_addr,
            jwt_secret,
            turso_key,
            &capture_dir,
            &stdout_log,
            &stderr_log,
        );
        client = bridgeboard_http_client();
        if let Err(error) =
            wait_for_http_ready(&client, &format!("{base_url}/"), Duration::from_secs(30))
        {
            panic!(
                "bridgeboard binary did not restart before password reset confirmation: {error}\n{}",
                server.logs()
            );
        }

        let confirm_reset_response = client
            .post(format!("{base_url}/api/auth/password-reset/confirm"))
            .json(&json!({
                "token": reset_token,
                "new_password": "password456",
            }))
            .send()
            .expect("password reset confirmation should succeed");
        assert_eq!(
            confirm_reset_response.status(),
            reqwest::StatusCode::NO_CONTENT
        );

        server.stop();
        server = spawn_bridgeboard_binary(
            &output,
            &root,
            &bind_addr,
            jwt_secret,
            turso_key,
            &capture_dir,
            &stdout_log,
            &stderr_log,
        );
        client = bridgeboard_http_client();
        if let Err(error) =
            wait_for_http_ready(&client, &format!("{base_url}/"), Duration::from_secs(30))
        {
            panic!(
                "bridgeboard binary did not restart after password reset confirmation: {error}\n{}",
                server.logs()
            );
        }

        let old_password_login_response = client
            .post(format!("{base_url}/api/auth/login"))
            .json(&json!({
                "email": "alice@example.com",
                "password": "password123",
            }))
            .send()
            .expect("old password login response should return");
        assert_eq!(
            old_password_login_response.status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        let _ = old_password_login_response
            .text()
            .expect("old password login body should drain");

        let user_login_response = match send_with_transient_retry(|| {
            client
                .post(format!("{base_url}/api/auth/login"))
                .json(&json!({
                    "email": "alice@example.com",
                    "password": "password456",
                }))
        }) {
            Ok(response) => response,
            Err(first_error) => {
                server.stop();
                server = spawn_bridgeboard_binary(
                    &output,
                    &root,
                    &bind_addr,
                    jwt_secret,
                    turso_key,
                    &capture_dir,
                    &stdout_log,
                    &stderr_log,
                );
                client = bridgeboard_http_client();
                if let Err(error) =
                    wait_for_http_ready(&client, &format!("{base_url}/"), Duration::from_secs(30))
                {
                    panic!(
                        "bridgeboard binary did not restart after reset-login error: {first_error}; readiness error: {error}\n{}",
                        server.logs()
                    );
                }
                send_with_transient_retry(|| {
                    client
                        .post(format!("{base_url}/api/auth/login"))
                        .json(&json!({
                            "email": "alice@example.com",
                            "password": "password456",
                        }))
                })
                .unwrap_or_else(|retry_error| {
                    panic!(
                        "login with reset password should succeed after bridgeboard restart: {retry_error}; first error: {first_error}\n{}",
                        server.logs()
                    )
                })
            }
        };
        assert_eq!(user_login_response.status(), reqwest::StatusCode::OK);
        let user_login: Value = user_login_response
            .json()
            .expect("user login response should decode");
        let user_token = user_login
            .get("token")
            .and_then(Value::as_str)
            .expect("reset-password login should return a token")
            .to_owned();

        let create_request_response = client
            .post(format!("{base_url}/api/collaboration_request"))
            .bearer_auth(&user_token)
            .json(&json!({
                "organization_id": organization_id,
                "title": "Applied AI thesis partnership",
                "message": "We want to connect a student team with the organization to shape a shared supervision track around applied AI validation.",
                "status": "submitted",
                "preferred_start_on": "2026-09-15"
            }))
            .send()
            .expect("collaboration request create should succeed");
        assert_eq!(
            create_request_response.status(),
            reqwest::StatusCode::CREATED
        );
        let request_location = create_request_response
            .headers()
            .get("Location")
            .and_then(|value| value.to_str().ok())
            .expect("collaboration request create should expose a location")
            .to_owned();
        let collaboration_request: Value = create_request_response
            .json()
            .expect("collaboration request response should decode");
        let request_id = collaboration_request
            .get("id")
            .and_then(Value::as_i64)
            .expect("collaboration request should include an id");
        assert_eq!(
            collaboration_request
                .get("requester_user_id")
                .and_then(Value::as_i64),
            Some(2)
        );
        assert_eq!(
            request_location,
            format!("/api/collaboration_request/{request_id}")
        );

        let admin_requests_response = client
            .get(format!("{base_url}/api/collaboration_request"))
            .bearer_auth(&admin_token)
            .send()
            .expect("admin should be able to list collaboration requests");
        assert_eq!(admin_requests_response.status(), reqwest::StatusCode::OK);
        let admin_requests: Value = admin_requests_response
            .json()
            .expect("admin collaboration list should decode");
        assert_eq!(admin_requests.get("total").and_then(Value::as_i64), Some(1));

        let portal_response = client
            .get(format!("{base_url}/auth/portal"))
            .send()
            .expect("account portal should load");
        assert_eq!(portal_response.status(), reqwest::StatusCode::OK);
        let portal_body = portal_response.text().expect("portal body should read");
        assert!(portal_body.contains("Bridgeboard Account"));

        let dashboard_response = client
            .get(format!("{base_url}/auth/admin"))
            .bearer_auth(&admin_token)
            .send()
            .expect("admin dashboard should load");
        assert_eq!(dashboard_response.status(), reqwest::StatusCode::OK);

        unsafe {
            std::env::remove_var("JWT_SECRET");
            std::env::remove_var("TURSO_ENCRYPTION_KEY");
            std::env::remove_var("VSR_AUTH_EMAIL_CAPTURE_DIR");
            std::env::remove_var("ADMIN_EMAIL");
            std::env::remove_var("ADMIN_PASSWORD");
        }
    }

    #[test]
    #[ignore]
    fn build_server_binary_compiles_generated_project() {
        let root = test_root();
        let output = root.join("dist/blog-server");
        build_server_binary(
            &fixture_path("blog_api.eon"),
            &output,
            Some("blog-server".to_owned()),
            Some(root.join("build")),
            false,
            false,
            None,
            false,
            false,
        )
        .expect("generated server binary should build");

        assert!(
            output.exists(),
            "binary should exist at {}",
            output.display()
        );
        assert!(
            output
                .parent()
                .expect("binary output should have a parent")
                .join("blog-server.bundle/.env.example")
                .exists()
        );
    }

    #[test]
    #[ignore]
    fn build_server_binary_compiles_encrypted_turso_local_generated_project() {
        let root = test_root();
        let output = root.join("dist/turso-encrypted-server");
        build_server_binary(
            &fixture_path("turso_local_encrypted_api.eon"),
            &output,
            Some("turso-encrypted-server".to_owned()),
            Some(root.join("build")),
            false,
            false,
            None,
            false,
            false,
        )
        .expect("generated encrypted turso local server binary should build");

        assert!(
            output.exists(),
            "binary should exist at {}",
            output.display()
        );
        assert!(
            output
                .parent()
                .expect("binary output should have a parent")
                .join("turso-encrypted-server.bundle/.env.example")
                .exists()
        );
    }

    #[test]
    #[ignore]
    fn emit_server_project_blog_generated_code_is_warning_clean() {
        let root = test_root();
        assert_generated_project_is_warning_clean(
            &fixture_path("blog_api.eon"),
            "blog-warning-clean",
            &root,
        );
    }

    #[test]
    #[ignore]
    fn emit_server_project_cms_generated_code_is_warning_clean() {
        let root = test_root();
        assert_generated_project_is_warning_clean(
            &example_path("cms/api.eon"),
            "cms-generated-project",
            &root,
        );
    }

    #[test]
    #[ignore]
    fn emit_server_project_auth_claims_generated_code_is_warning_clean() {
        let root = test_root();
        assert_generated_project_is_warning_clean(
            &fixture_path("auth_claims_api.eon"),
            "auth-claims-warning-clean",
            &root,
        );
    }

    #[test]
    #[ignore]
    fn emit_server_project_hybrid_runtime_generated_code_is_warning_clean() {
        let root = test_root();
        assert_generated_project_is_warning_clean(
            &fixture_path("hybrid_runtime_api.eon"),
            "hybrid-runtime-warning-clean",
            &root,
        );
    }

    #[test]
    #[ignore]
    fn emit_server_project_many_to_many_generated_code_is_warning_clean() {
        let root = test_root();
        assert_generated_project_is_warning_clean(
            &fixture_path("many_to_many_api.eon"),
            "many-to-many-warning-clean",
            &root,
        );
    }

    #[test]
    #[ignore]
    fn emit_server_project_storage_upload_generated_code_is_warning_clean() {
        let root = test_root();
        assert_generated_project_is_warning_clean(
            &fixture_path("storage_upload_api.eon"),
            "storage-upload-warning-clean",
            &root,
        );
    }

    #[test]
    #[ignore]
    fn emit_server_project_object_fields_generated_code_is_warning_clean() {
        let root = test_root();
        assert_generated_project_is_warning_clean(
            &fixture_path("object_fields_api.eon"),
            "object-fields-warning-clean",
            &root,
        );
    }

    #[test]
    #[ignore]
    fn emit_server_project_enum_fields_generated_code_is_warning_clean() {
        let root = test_root();
        assert_generated_project_is_warning_clean(
            &fixture_path("enum_fields_api.eon"),
            "enum-fields-warning-clean",
            &root,
        );
    }

    #[test]
    #[ignore]
    fn emit_server_project_blog_generated_code_is_clippy_clean() {
        let root = test_root();
        assert_generated_project_is_clippy_clean(
            &fixture_path("blog_api.eon"),
            "blog-clippy-clean",
            &root,
        );
    }

    #[test]
    #[ignore]
    fn emit_server_project_cms_generated_code_is_clippy_clean() {
        let root = test_root();
        assert_generated_project_is_clippy_clean(
            &example_path("cms/api.eon"),
            "cms-clippy-clean",
            &root,
        );
    }

    #[test]
    #[ignore]
    fn emit_server_project_hybrid_runtime_generated_code_is_clippy_clean() {
        let root = test_root();
        assert_generated_project_is_clippy_clean(
            &fixture_path("hybrid_runtime_api.eon"),
            "hybrid-runtime-clippy-clean",
            &root,
        );
    }

    #[test]
    fn remote_emitted_dependencies_pin_release_tag() {
        let runtime = super::render_remote_runtime_dependency("\"sqlite\"", "0.1.11");
        assert_eq!(
            runtime,
            "very_simple_rest = { git = \"https://github.com/MatiasHiltunen/very_simple_rest.git\", tag = \"vsra-v0.1.11\", default-features = false, features = [\"sqlite\"] }"
        );

        let vsr_runtime = super::render_remote_vsr_runtime_dependency(true, "0.1.11");
        assert_eq!(
            vsr_runtime,
            "vsr-runtime = { git = \"https://github.com/MatiasHiltunen/very_simple_rest.git\", tag = \"vsra-v0.1.11\", default-features = false, features = [\"application\", \"tls\"] }"
        );

        let vsr_runtime_plain = super::render_remote_vsr_runtime_dependency(false, "0.1.11");
        assert_eq!(
            vsr_runtime_plain,
            "vsr-runtime = { git = \"https://github.com/MatiasHiltunen/very_simple_rest.git\", tag = \"vsra-v0.1.11\", default-features = false, features = [\"application\"] }"
        );
    }

    #[test]
    fn escape_toml_path_strips_windows_verbatim_prefix() {
        assert_eq!(
            super::escape_toml_path(r"\\?\C:\Users\dev\very_simple_rest"),
            r"C:\\Users\\dev\\very_simple_rest"
        );
        assert_eq!(
            super::escape_toml_path(r"\\?\UNC\server\share\repo"),
            r"\\\\server\\share\\repo"
        );
        assert_eq!(super::escape_toml_path("/tmp/vsr"), "/tmp/vsr");
    }

    #[test]
    #[ignore]
    fn emit_server_project_storage_upload_generated_code_is_clippy_clean() {
        let root = test_root();
        assert_generated_project_is_clippy_clean(
            &fixture_path("storage_upload_api.eon"),
            "storage-upload-clippy-clean",
            &root,
        );
    }
}
