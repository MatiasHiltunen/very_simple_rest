use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env::VarError;
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;

use actix_web::{HttpRequest, HttpResponse, Scope, web};
use anyhow::{Context, anyhow, bail};
use rest_macro_core::auth::{self, UserContext};
use rest_macro_core::authorization::{
    AuthorizationAction, AuthorizationRuntime, AuthorizationScopeBinding,
};
use rest_macro_core::compiler::{
    self, FieldSpec, OpenApiSpecOptions, ResourceSpec, ServiceSpec, default_service_database_url,
    supports_exact_filters, supports_field_sort, supports_range_filters,
};
use rest_macro_core::errors;
use rest_macro_core::security::DEFAULT_MAX_FILTER_IN_VALUES;
use rest_macro_core::static_files::{StaticMount, configure_static_mounts_with_runtime};
#[cfg(feature = "storage-local")]
use rest_macro_core::storage::{
    StorageRegistry, configure_public_mounts_with_runtime, configure_s3_compat_with_runtime,
    configure_upload_endpoints_with_runtime,
};
use serde_json::{Map, Value, json};
use syn::{GenericArgument, PathArguments, Type};
use url::form_urlencoded;
use vsr_runtime::authz::policy::PolicyValueSource;
use vsr_runtime::database::{
    DatabaseConfig, DatabaseEngine, prepare_database_engine, resolve_database_config,
    resolve_database_url, service_base_dir_from_config_path,
};
use vsr_runtime::db::{DbPool, query_scalar};
use vsr_runtime::field::{FieldKind, RuntimeField as DynamicField};
use vsr_runtime::http::Readiness;
use vsr_runtime::http::native_actix::{
    NativeActixServerConfig, bind_native_server, default_bind_addr, workers_from_env,
};
use vsr_runtime::model::{self, DbBackend, StructuredScalarKind};
use vsr_runtime::native_audit::{AuditActor, TransactionalMutation};
use vsr_runtime::native_database::{bind_scalar_query, execute_native_statement, fetch_native_row};
use vsr_runtime::native_list::{ListPlanError, ListScope};
use vsr_runtime::native_mutation::{
    HybridMutationAuthorizer, MutationAction, MutationExecutor, MutationOutcome, MutationPlan,
    MutationPlanError, MutationStatement,
};
use vsr_runtime::native_policy_sql::{
    CreatePlanError, PlanOutcome, PolicyPrincipal, render_condition_with_placeholders,
};
use vsr_runtime::native_read::{
    CollectionRead, ReadGrantAuthorizer, ReadGrantRequest, ReadPrincipal,
};
use vsr_runtime::native_resource::{
    RuntimeActionAssignmentSource as ActionAssignmentSource,
    RuntimeActionUpdateAssignment as ActionUpdateAssignment,
    RuntimeAuditConfig as DynamicAuditConfig, RuntimeCreateFieldRule as CreateFieldRule,
    RuntimeHybridResourceConfig as HybridResourceConfig, RuntimeManyToManyRoute as ManyToManyRoute,
    RuntimeNestedRoute as NestedRoute, RuntimeResource as DynamicResource,
    RuntimeResourceAction as DynamicResourceAction,
    RuntimeResourceActionBehavior as DynamicResourceActionBehavior,
};
use vsr_runtime::native_response::{
    ResponseProjectionError, RuntimeListResponse as ListResponse, project_item, project_list,
};

use vsr_runtime::native_service::RuntimeService;
use vsr_runtime::native_validation::bound_value_from_action_json;
use vsr_runtime::native_write::{
    HybridCreateAuthorizer, HybridCreateRequest, PreparedCreate,
    WriteAssignment as UpdateAssignment, WriteInputError,
};

use super::serve_manager::{self, ServeInstanceContext};

mod neutral_crud;

#[cfg(windows)]
use std::mem::{size_of, zeroed};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    CloseHandle, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0,
};
#[cfg(windows)]
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, INFINITE, OpenProcess, WaitForSingleObject,
};

const DEFAULT_OPENAPI_VERSION: &str = "1.0.0";
const NEUTRAL_CRUD_RESOURCE_ENV: &str = "VSR_EXPERIMENTAL_NEUTRAL_CRUD_RESOURCE";
#[cfg(windows)]
const PARENT_WATCH_ENV: &str = "VSR_WATCH_PARENT_PROCESS";
#[cfg(windows)]
const PROCESS_SYNCHRONIZE_RIGHT: u32 = 0x0010_0000;

pub async fn serve_service(
    input: &Path,
    database_url: &str,
    bind_addr_override: Option<&str>,
    include_builtin_auth: bool,
    managed_context: Option<&ServeInstanceContext>,
) -> anyhow::Result<()> {
    let service = compiler::load_service_from_path(input)
        .map_err(|error| anyhow!(error.to_string()))
        .with_context(|| format!("failed to load service config {}", input.display()))?;
    let backend = detect_backend(&service)?;
    ensure_auth_is_compatible(&service, include_builtin_auth)?;
    ensure_database_engine_is_compatible(&service, backend)?;

    let base_dir = service_base_dir_from_config_path(input);
    let database_config = resolve_database_config(&service.database, &base_dir);
    let resolved_database_url = if database_url == default_service_database_url(&service) {
        resolve_database_url(database_url, &base_dir)
    } else {
        database_url.to_owned()
    };

    let mut logger = service.logging.build_env_logger();
    let _ = logger.try_init();
    install_diagnostic_panic_hook();

    if include_builtin_auth {
        auth::ensure_jwt_secret_configured_with_settings(&service.security.auth)
            .map_err(|error| anyhow!("auth configuration error: {error}"))?;
    }

    prepare_database_engine(&database_config)
        .await
        .map_err(|error| database_engine_bootstrap_error(input, &database_config, &error))?;

    let pool = DbPool::connect_with_config(&resolved_database_url, &database_config)
        .await
        .map_err(|error| anyhow!("database connection failed: {error}"))?;

    if include_builtin_auth {
        auth::validate_auth_claim_mappings(&pool, &service.security.auth)
            .await
            .map_err(|error| anyhow!("auth claim mapping validation failed: {error}"))?;
    }

    let openapi_json = build_openapi_json(&service, include_builtin_auth)?;
    let authorization_model = compiler::compile_service_authorization(&service);
    let neutral_crud_resource = match std::env::var(NEUTRAL_CRUD_RESOURCE_ENV) {
        Ok(name) => Some(name),
        Err(VarError::NotPresent) => None,
        Err(VarError::NotUnicode(_)) => bail!("{NEUTRAL_CRUD_RESOURCE_ENV} is not valid UTF-8"),
    };
    let bind_addr = bind_addr_override
        .map(ToOwned::to_owned)
        .or_else(|| std::env::var("BIND_ADDR").ok())
        .unwrap_or_else(|| default_bind_addr(service.tls.is_enabled()).to_owned());
    let workflow = if let Some(workflow) = &service.workflow {
        if !include_builtin_auth {
            bail!("workflow requires built-in auth");
        }
        Some(
            rest_macro_core::workflow::Workflow::open(
                &pool,
                std::fs::read_to_string(base_dir.join(&workflow.script))?,
                std::fs::read_to_string(base_dir.join(&workflow.data))?,
                std::fs::read(base_dir.join(&workflow.asset))?,
                workflow.local_setup && bind_addr.parse::<std::net::SocketAddr>()
                    .is_ok_and(|addr| addr.ip().is_loopback()),
            )
            .await?,
        )
    } else {
        None
    };
    let mut native = DynamicService::from_spec(
        service,
        openapi_json,
        include_builtin_auth,
        neutral_crud_resource.as_deref(),
    )?;
    native.workflow = workflow;
    let dynamic_service = Arc::new(native);

    let managed_context = managed_context.cloned();

    let state = NativeServeState {
        pool: pool.clone(),
        authorization_runtime: AuthorizationRuntime::new(authorization_model, pool),
        dynamic_service: dynamic_service.clone(),
    };
    let anon_client_middleware =
        rest_macro_core::security::require_default_anon_client_middleware()
            .map_err(|error| anyhow!("anonymous client configuration error: {error}"))?;

    let tls_base_dir = base_dir.clone();
    let tls_config = dynamic_service.tls.clone();
    let rustls_config = if tls_config.is_enabled() {
        Some(
            rest_macro_core::tls::load_rustls_server_config(&tls_config, &tls_base_dir)
                .map_err(|error| anyhow!("TLS configuration error: {error}"))?,
        )
    } else {
        None
    };
    let server_workers = workers_from_env().map_err(anyhow::Error::msg)?;

    let readiness = Readiness::default();
    let readiness_pool = state.pool.clone();
    let readiness_check = Arc::new(move || {
        let probe_pool = readiness_pool.clone();
        Box::pin(async move {
            query_scalar::<sqlx::Any, i64>("SELECT 1")
                .fetch_one(&probe_pool)
                .await
                .is_ok()
        }) as std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>
    });

    let bound = bind_native_server(
        NativeActixServerConfig {
            bind_addr: bind_addr.clone(),
            workers: server_workers,
            tls: rustls_config,
            runtime: dynamic_service.runtime.clone(),
            security: dynamic_service.security.clone(),
            openapi_json: dynamic_service.openapi_json.clone(),
            docs_html: dynamic_service.docs_html.clone(),
            readiness: readiness.clone(),
            readiness_check: Some(readiness_check),
        },
        {
            let dynamic_service = dynamic_service.clone();
            let state = state.clone();
            let anon_client_middleware = anon_client_middleware.clone();
            move |cfg: &mut web::ServiceConfig| {
                let api_runtime = dynamic_service.runtime.clone();
                let api_security = dynamic_service.security.clone();
                cfg.app_data(web::Data::new(state.pool.clone()));
                cfg.app_data(web::Data::new(dynamic_service.clone()));
                cfg.app_data(web::Data::new(state.clone()));

                if dynamic_service.include_builtin_auth {
                    auth::public_auth_discovery_routes_with_settings(
                        cfg,
                        api_security.auth.clone(),
                    );
                    auth::register_builtin_auth_html_pages_at(
                        cfg,
                        api_security.auth.clone(),
                        "/api/auth",
                    );
                }
                cfg.service(
                    build_api_scope(dynamic_service.clone(), state.clone())
                        .wrap(anon_client_middleware.clone()),
                );

                #[cfg(feature = "storage-local")]
                {
                    configure_public_mounts_with_runtime(
                        cfg,
                        dynamic_service.storage_registry.as_ref(),
                        dynamic_service.storage_public_mounts.as_slice(),
                        &api_runtime,
                    );
                    configure_s3_compat_with_runtime(
                        cfg,
                        dynamic_service.storage_registry.as_ref(),
                        dynamic_service.storage_s3_compat.as_ref().as_ref(),
                        &api_runtime,
                    );
                }
                configure_static_mounts_with_runtime(
                    cfg,
                    dynamic_service.static_mounts.as_slice(),
                    &api_runtime,
                );
            }
        },
    )
    .await?;
    readiness.set_ready(true);
    if let Some(context) = managed_context.as_ref() {
        serve_manager::register_running_instance(
            context,
            input,
            &bind_addr,
            &dynamic_service.module_name,
            dynamic_service.tls.is_enabled(),
            include_builtin_auth,
        )?;
    }
    spawn_parent_shutdown_watch(
        bound.handle,
        readiness.clone(),
        parent_watch_enabled(managed_context.as_ref()),
    );
    let server_result = bound.server.await;
    readiness.set_ready(false);
    if let Some(context) = managed_context.as_ref() {
        let _ = serve_manager::unregister_instance(&context.id);
    }
    match &server_result {
        Ok(()) => log::info!("Server stopped"),
        Err(error) => log::error!("Server stopped with error: {error}"),
    }
    server_result?;

    Ok(())
}

fn install_diagnostic_panic_hook() {
    use std::sync::Once;
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let payload = info.payload();
            let message = payload
                .downcast_ref::<&'static str>()
                .copied()
                .map(ToOwned::to_owned)
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "<non-string panic payload>".to_owned());
            let location = info
                .location()
                .map(|loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()))
                .unwrap_or_else(|| "<unknown location>".to_owned());
            let thread = std::thread::current();
            let thread_name = thread.name().unwrap_or("<unnamed>");
            log::error!("vsr panic on thread '{thread_name}' at {location}: {message}");
            eprintln!("[vsr panic] thread='{thread_name}' at {location}: {message}");
            default_hook(info);
        }));
    });
}

fn database_engine_bootstrap_error(
    input: &Path,
    database_config: &DatabaseConfig,
    error: &dyn std::fmt::Display,
) -> anyhow::Error {
    let message = error.to_string();
    if let DatabaseEngine::TursoLocal(engine) = &database_config.engine
        && looks_like_turso_decryption_mismatch(&message)
    {
        return anyhow!(
            "database engine bootstrap failed: {message}\n\
Detected a TursoLocal decryption mismatch for `{}`.\n\
The local database at `{}` was likely created with a different `TURSO_ENCRYPTION_KEY`.\n\
If this local data is disposable, run:\n  vsr reset --input {} --accept-permanent-data-loss\n\
Then start `vsr serve` again. Otherwise restore the matching key or a backup first.",
            input.display(),
            engine.path,
            input.display()
        );
    }

    anyhow!("database engine bootstrap failed: {message}")
}

fn looks_like_turso_decryption_mismatch(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("decryption failed")
        || lower.contains("failed to decrypt")
        || lower.contains("invalid tag")
}

fn spawn_parent_shutdown_watch(
    server_handle: vsr_runtime::http::application::Shutdown,
    readiness: Readiness,
    enabled: bool,
) {
    if !enabled {
        return;
    }

    #[cfg(windows)]
    {
        let Some(parent_pid) = (match current_parent_pid() {
            Ok(Some(parent_pid)) => Some(parent_pid),
            Ok(None) => None,
            Err(error) => {
                log::debug!("Skipping parent-process watcher: {error}");
                None
            }
        }) else {
            return;
        };

        tokio::spawn(async move {
            match tokio::task::spawn_blocking(move || wait_for_parent_exit(parent_pid)).await {
                Ok(Ok(())) => {
                    log::warn!("Parent process {parent_pid} exited; stopping foreground server");
                    readiness.set_ready(false);
                    server_handle.stop().await;
                }
                Ok(Err(error)) => {
                    log::debug!("Parent-process watcher for pid {parent_pid} stopped: {error}");
                }
                Err(error) => {
                    log::debug!("Parent-process watcher task failed: {error}");
                }
            }
        });
    }

    #[cfg(not(windows))]
    {
        let _ = (server_handle, readiness);
    }
}

#[cfg(windows)]
fn parent_watch_enabled(managed_context: Option<&ServeInstanceContext>) -> bool {
    if !matches!(
        std::env::var(PARENT_WATCH_ENV).ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    ) {
        return false;
    }

    managed_context.is_none_or(ServeInstanceContext::should_watch_parent)
}

#[cfg(not(windows))]
fn parent_watch_enabled(managed_context: Option<&ServeInstanceContext>) -> bool {
    managed_context.map_or(true, ServeInstanceContext::should_watch_parent)
}

#[cfg(windows)]
// Win32 snapshot/handle API requires FFI; handles are closed on each exit path.
#[allow(unsafe_code)]
fn current_parent_pid() -> std::io::Result<Option<u32>> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }

        let current_pid = GetCurrentProcessId();
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

        let mut parent_pid = None;
        if Process32FirstW(snapshot, &mut entry) == 0 {
            let error = std::io::Error::last_os_error();
            let _ = CloseHandle(snapshot);
            return Err(error);
        }

        loop {
            if entry.th32ProcessID == current_pid {
                parent_pid = Some(entry.th32ParentProcessID);
                break;
            }
            if Process32NextW(snapshot, &mut entry) == 0 {
                break;
            }
        }

        let _ = CloseHandle(snapshot);
        Ok(parent_pid.filter(|pid| *pid != 0 && *pid != current_pid))
    }
}

#[cfg(windows)]
// Win32 wait API requires FFI; the owned process handle is closed after waiting.
#[allow(unsafe_code)]
fn wait_for_parent_exit(parent_pid: u32) -> std::io::Result<()> {
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE_RIGHT, 0, parent_pid);
        if handle.is_null() {
            let error = std::io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(87) | Some(1168) => Ok(()),
                _ => Err(error),
            };
        }

        let wait_result = WaitForSingleObject(handle, INFINITE);
        let wait_error = if wait_result == WAIT_FAILED {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        let _ = CloseHandle(handle);

        match wait_result {
            WAIT_OBJECT_0 => Ok(()),
            WAIT_FAILED => {
                Err(wait_error
                    .unwrap_or_else(|| std::io::Error::other("parent-process wait failed")))
            }
            other => Err(std::io::Error::other(format!(
                "unexpected wait result {other} while watching parent process {parent_pid}"
            ))),
        }
    }
}

#[derive(Clone)]
struct NativeServeState {
    pool: DbPool,
    authorization_runtime: AuthorizationRuntime,
    dynamic_service: Arc<DynamicService>,
}

#[derive(Clone)]
struct DynamicService {
    workflow: Option<web::Data<rest_macro_core::workflow::Workflow>>,
    model: RuntimeService,
    auth_rate_limiter: web::Data<auth::AuthRateLimiter>,
    #[cfg(feature = "storage-local")]
    storage_registry: Arc<StorageRegistry>,
}

impl Deref for DynamicService {
    type Target = RuntimeService;

    fn deref(&self) -> &Self::Target {
        &self.model
    }
}

impl DynamicService {
    fn from_spec(
        service: ServiceSpec,
        openapi_json: String,
        include_builtin_auth: bool,
        neutral_crud_resource: Option<&str>,
    ) -> anyhow::Result<Self> {
        let resources = service
            .resources
            .iter()
            .cloned()
            .map(|resource| lower_dynamic_resource(resource, &service))
            .collect::<anyhow::Result<Vec<_>>>()?
            .into_iter()
            .map(Arc::new)
            .collect::<Vec<_>>();
        if let Some(selected) = neutral_crud_resource {
            if service.security.rate_limits.create.contains_key(selected) {
                bail!("neutral CRUD does not support a configured create rate limit");
            }
            let resource = resources
                .iter()
                .find(|resource| resource.api_name == selected)
                .ok_or_else(|| anyhow!("neutral CRUD resource `{selected}` was not found"))?;
            if neutral_crud::config_for(resource).is_none() {
                bail!(
                    "neutral CRUD resource `{selected}` must be a role-protected SQLite resource with only an integer ID and one text field with optional length validation"
                );
            }
        }
        let static_mounts = Arc::new(convert_static_mounts(service.static_mounts.as_slice()));
        #[cfg(not(feature = "storage-local"))]
        if !service.storage.is_empty() {
            bail!(
                "this service uses `storage`, but the vsr binary was built without the `storage-local` feature"
            );
        }
        #[cfg(feature = "storage-local")]
        let storage_registry = Arc::new(
            StorageRegistry::from_config(&service.storage)
                .map_err(|error| anyhow!("storage configuration error: {error}"))?,
        );
        Ok(Self {
            workflow: None,
            model: RuntimeService {
                module_name: service.module_ident.to_string(),
                runtime: service.runtime.clone(),
                security: service.security.clone(),
                tls: service.tls.clone(),
                authorization_management_enabled: service.authorization.management_api.enabled,
                authorization_management_mount: service.authorization.management_api.mount.clone(),
                resources,
                neutral_crud_resource: neutral_crud_resource.map(ToOwned::to_owned),
                openapi_json: Arc::new(openapi_json),
                docs_html: Arc::new(swagger_ui_html().to_owned()),
                include_builtin_auth,
                static_mounts,
                storage_public_mounts: Arc::new(service.storage.public_mounts.clone()),
                storage_uploads: Arc::new(service.storage.uploads.clone()),
                storage_s3_compat: Arc::new(service.storage.s3_compat.clone()),
            },
            auth_rate_limiter: web::Data::new(auth::AuthRateLimiter::default()),
            #[cfg(feature = "storage-local")]
            storage_registry,
        })
    }
}

fn lower_dynamic_resource(
    spec: ResourceSpec,
    service: &ServiceSpec,
) -> anyhow::Result<DynamicResource> {
    let audit = spec
        .audit
        .as_ref()
        .map(|config| -> anyhow::Result<DynamicAuditConfig> {
            let sink = service
                .resources
                .iter()
                .find(|candidate| {
                    candidate.struct_ident == config.resource
                        || candidate.table_name == config.resource
                })
                .ok_or_else(|| anyhow!("audit sink `{}` was not found", config.resource))?;
            Ok(DynamicAuditConfig {
                sink_table_name: sink.table_name.clone(),
                create: config.create,
                update: config.update,
                delete: config.delete,
                actions: config.actions.clone(),
            })
        })
        .transpose()?;
    let id_api_name = spec
        .find_field(spec.id_field.as_str())
        .map(|field| field.api_name().to_owned())
        .unwrap_or_else(|| spec.id_field.clone());
    let fields = spec
        .fields
        .iter()
        .cloned()
        .map(lower_dynamic_field)
        .collect::<anyhow::Result<Vec<_>>>()?;
    let field_index = fields
        .iter()
        .enumerate()
        .map(|(index, field)| (field.name.clone(), index))
        .collect::<HashMap<_, _>>();
    let api_field_index = fields
        .iter()
        .enumerate()
        .filter(|(_, field)| field.expose_in_api)
        .map(|(index, field)| (field.api_name.clone(), index))
        .collect::<HashMap<_, _>>();
    let response_contexts = spec
        .response_contexts
        .iter()
        .map(|context| (context.name.clone(), context.fields.clone()))
        .collect::<HashMap<_, _>>();
    let computed_fields = spec.computed_fields.clone();
    let controlled_fields = policy_controlled_fields(&spec);
    let create_fields = build_create_field_rules(&spec, service)?;
    let create_assignment_sources = spec
        .policies
        .create
        .iter()
        .map(|assignment| (assignment.field.clone(), assignment.source.clone()))
        .collect();
    let update_field_names = spec
        .fields
        .iter()
        .filter(|field| {
            !field.is_id
                && !field.generated.skip_update_bind()
                && !controlled_fields.contains(&field.name())
        })
        .map(FieldSpec::name)
        .collect();
    let actions = spec
        .actions
        .iter()
        .map(lower_dynamic_resource_action)
        .collect::<anyhow::Result<Vec<_>>>()?;
    let hybrid = build_hybrid_resource_config(&spec, service);
    let nested_relations = spec
        .fields
        .iter()
        .filter_map(|field| {
            field
                .relation
                .as_ref()
                .filter(|relation| relation.nested_route)
                .map(|relation| NestedRoute {
                    field_name: field.name(),
                    parent_api_name: service
                        .resources
                        .iter()
                        .find(|candidate| candidate.table_name == relation.references_table)
                        .map(|candidate| candidate.api_name().to_owned())
                        .unwrap_or_else(|| relation.references_table.clone()),
                })
        })
        .collect();
    let target_table = spec.table_name.clone();
    let many_to_many_routes = service
        .resources
        .iter()
        .flat_map(|candidate| {
            candidate
                .many_to_many
                .iter()
                .filter({
                    let target_table = target_table.clone();
                    move |relation| relation.target_table == target_table
                })
                .map(move |relation| ManyToManyRoute {
                    relation_name: relation.name.clone(),
                    parent_api_name: candidate.api_name().to_owned(),
                    through_table: relation.through_table.clone(),
                    source_field: relation.source_field.clone(),
                    target_field: relation.target_field.clone(),
                })
        })
        .collect();
    let is_audit_sink = compiler::is_audit_sink_resource(&spec, &service.resources);

    Ok(DynamicResource {
        read_requires_auth: compiler::read_requires_auth(&spec),
        create_requires_auth: compiler::create_requires_auth(&spec),
        resource_name: spec.struct_ident.to_string(),
        table_name: spec.table_name.clone(),
        api_name: spec.api_name().to_owned(),
        default_response_context: spec.default_response_context.clone(),
        id_field: spec.id_field.clone(),
        id_api_name,
        db: spec.db,
        roles: spec.roles.clone(),
        policies: spec.policies.clone(),
        default_limit: spec.list.default_limit,
        max_limit: spec.list.max_limit,
        filterable_in: spec.list.filterable_in.iter().cloned().collect(),
        count_endpoint: spec.list.count_endpoint,
        create_assignment_sources,
        fields,
        field_index,
        api_field_index,
        response_contexts,
        computed_fields,
        read_augmentations: spec.read_augmentations.clone(),
        create_fields,
        update_field_names,
        actions,
        audit,
        on_create: spec.on_create.clone(),
        on_delete: spec.on_delete.clone(),
        is_audit_sink,
        hybrid,
        nested_relations,
        many_to_many_routes,
    })
}

trait DynamicResourceOps {
    fn supports_hybrid_action(&self, action: AuthorizationAction) -> bool;
    fn requires_role(&self, action: AuthorizationAction) -> Option<&str>;
}

impl DynamicResourceOps for DynamicResource {
    fn supports_hybrid_action(&self, action: AuthorizationAction) -> bool {
        match (&self.hybrid, action) {
            (Some(hybrid), AuthorizationAction::Read) => hybrid.item_read,
            (Some(hybrid), AuthorizationAction::Create) => hybrid.create_payload,
            (Some(hybrid), AuthorizationAction::Update) => hybrid.update,
            (Some(hybrid), AuthorizationAction::Delete) => hybrid.delete,
            (None, _) => false,
        }
    }

    fn requires_role(&self, action: AuthorizationAction) -> Option<&str> {
        match action {
            AuthorizationAction::Read => self.roles.read.as_deref(),
            AuthorizationAction::Create => self.roles.create.as_deref(),
            AuthorizationAction::Update => self.roles.update.as_deref(),
            AuthorizationAction::Delete => self.roles.delete.as_deref(),
        }
    }
}

fn lower_dynamic_field(spec: FieldSpec) -> anyhow::Result<DynamicField> {
    let name = spec.name();
    let api_name = spec.api_name().to_owned();
    let list_item_kind = spec.list_item_ty.as_ref().and_then(field_kind_from_type);
    let object_fields = spec
        .object_fields
        .clone()
        .map(|fields| {
            fields
                .into_iter()
                .map(lower_dynamic_field)
                .collect::<anyhow::Result<Vec<_>>>()
        })
        .transpose()?;
    let kind = if list_item_kind.is_some() {
        Some(FieldKind::List)
    } else {
        field_kind_from_field(&spec)
    }
    .ok_or_else(|| anyhow!("unsupported field type for dynamic serve: `{name}`"))?;
    let optional = compiler::is_optional_type(&spec.ty);
    Ok(DynamicField {
        name,
        api_name,
        expose_in_api: spec.expose_in_api(),
        enum_values: spec.enum_values().map(|values| values.to_vec()),
        transforms: spec.transforms().to_vec(),
        kind,
        list_item_kind,
        object_fields,
        optional,
        generated: spec.generated,
        validation: spec.validation.clone(),
        supports_exact_filters: supports_exact_filters(&spec),
        supports_sort: supports_field_sort(&spec),
        supports_range_filters: supports_range_filters(&spec.ty),
    })
}

fn field_kind_from_type(ty: &Type) -> Option<FieldKind> {
    match compiler::structured_scalar_kind(ty) {
        Some(StructuredScalarKind::DateTime) => Some(FieldKind::DateTime),
        Some(StructuredScalarKind::Date) => Some(FieldKind::Date),
        Some(StructuredScalarKind::Time) => Some(FieldKind::Time),
        Some(StructuredScalarKind::Uuid) => Some(FieldKind::Uuid),
        Some(StructuredScalarKind::Decimal) => Some(FieldKind::Decimal),
        Some(StructuredScalarKind::Json) => Some(FieldKind::Json),
        Some(StructuredScalarKind::JsonObject) => Some(FieldKind::JsonObject),
        Some(StructuredScalarKind::JsonArray) => Some(FieldKind::JsonArray),
        None => {
            if is_bool_type(ty) {
                Some(FieldKind::Boolean)
            } else {
                match compiler::infer_sql_type(ty, DbBackend::Sqlite).as_str() {
                    sql_type if is_integer_sql_type(sql_type) => Some(FieldKind::Integer),
                    "REAL" => Some(FieldKind::Real),
                    _ => Some(FieldKind::Text),
                }
            }
        }
    }
}

fn field_kind_from_field(field: &FieldSpec) -> Option<FieldKind> {
    field_kind_from_type(&field.ty)
}

fn lower_dynamic_resource_action(
    spec: &model::ResourceActionSpec,
) -> anyhow::Result<DynamicResourceAction> {
    Ok(DynamicResourceAction {
        name: spec.name.clone(),
        path: spec.path.clone(),
        behavior: match &spec.behavior {
            model::ResourceActionBehaviorSpec::UpdateFields { assignments } => {
                DynamicResourceActionBehavior::UpdateFields {
                    assignments: assignments
                        .iter()
                        .map(lower_action_update_assignment)
                        .collect::<anyhow::Result<Vec<_>>>()?,
                }
            }
            model::ResourceActionBehaviorSpec::DeleteResource => {
                DynamicResourceActionBehavior::DeleteResource
            }
        },
    })
}

struct NativeCreateAuthorizer<'a>(&'a AuthorizationRuntime);

impl HybridCreateAuthorizer for NativeCreateAuthorizer<'_> {
    async fn allows_create(&self, request: HybridCreateRequest<'_>) -> Result<bool, String> {
        self.0
            .evaluate_runtime_access_for_user(
                request.user_id,
                request.resource_name,
                AuthorizationAction::Create,
                AuthorizationScopeBinding {
                    scope: request.scope.to_owned(),
                    value: request.scope_value.to_owned(),
                },
            )
            .await
            .map(|result| result.allowed)
    }
}

fn lower_action_update_assignment(
    spec: &model::ResourceActionAssignmentSpec,
) -> anyhow::Result<ActionUpdateAssignment> {
    Ok(ActionUpdateAssignment {
        field_name: spec.field.clone(),
        source: match &spec.value {
            model::ResourceActionValueSpec::Literal(value) => {
                ActionAssignmentSource::Literal(bound_value_from_action_json(value)?)
            }
            model::ResourceActionValueSpec::InputField(name) => {
                ActionAssignmentSource::InputField(name.clone())
            }
        },
    })
}
fn build_api_scope(dynamic_service: Arc<DynamicService>, state: NativeServeState) -> Scope {
    let mut scope = web::scope("/api");
    let security = dynamic_service.security.clone();
    let pool = state.pool.clone();
    let authorization_runtime = state.authorization_runtime.clone();
    #[cfg(feature = "storage-local")]
    let storage_registry = dynamic_service.storage_registry.clone();
    #[cfg(feature = "storage-local")]
    let storage_public_mounts = dynamic_service.storage_public_mounts.clone();
    #[cfg(feature = "storage-local")]
    let storage_uploads = dynamic_service.storage_uploads.clone();
    scope = scope.configure(move |cfg| {
        rest_macro_core::security::configure_scope_security(cfg, &security);
        cfg.app_data(dynamic_service.auth_rate_limiter.clone());
        cfg.app_data(web::Data::new(state.clone()));
        cfg.app_data(web::Data::new(authorization_runtime.clone()));
        #[cfg(feature = "storage-local")]
        configure_upload_endpoints_with_runtime(
            cfg,
            storage_registry.as_ref(),
            storage_public_mounts.as_slice(),
            storage_uploads.as_slice(),
            &dynamic_service.runtime,
        );
        if dynamic_service.include_builtin_auth {
            auth::auth_api_routes_with_settings_and_limiter(
                cfg,
                pool.clone(),
                dynamic_service.security.auth.clone(),
                dynamic_service.auth_rate_limiter.clone(),
            );
        }
        if let Some(workflow) = &dynamic_service.workflow {
            rest_macro_core::workflow::Workflow::register(cfg, workflow.clone());
        }
        if dynamic_service.authorization_management_enabled {
            rest_macro_core::authorization::authorization_management_routes_at(
                cfg,
                dynamic_service.authorization_management_mount.as_str(),
            );
        }
        for resource in &dynamic_service.resources {
            if dynamic_service.neutral_crud_resource.as_deref() == Some(resource.api_name.as_str())
            {
                neutral_crud::register(
                    cfg,
                    resource,
                    pool.clone(),
                    dynamic_service.security.auth.clone(),
                    dynamic_service.include_builtin_auth,
                    dynamic_service.security.requests.json_max_bytes,
                );
            } else {
                register_resource(cfg, resource.clone());
            }
        }
    });
    scope
}

fn register_resource(cfg: &mut web::ServiceConfig, resource: Arc<DynamicResource>) {
    let collection_path = format!("/{}", resource.api_name);
    let item_path = format!("/{}/{{id}}", resource.api_name);

    let list_resource = resource.clone();
    let mut collection = web::resource(collection_path).route(if resource.read_requires_auth {
        web::get().to(
            move |req: HttpRequest, user: UserContext, state: web::Data<NativeServeState>| {
                let resource = list_resource.clone();
                async move { list_handler(req, Some(user), state, resource, None).await }
            },
        )
    } else if !resource.read_augmentations.is_empty() || resource.policies.has_read_filters() {
        web::get().to(
            move |req: HttpRequest,
                  user: Option<UserContext>,
                  state: web::Data<NativeServeState>| {
                let resource = list_resource.clone();
                async move { list_handler(req, user, state, resource, None).await }
            },
        )
    } else {
        web::get().to(
            move |req: HttpRequest, state: web::Data<NativeServeState>| {
                let resource = list_resource.clone();
                async move { list_handler(req, None, state, resource, None).await }
            },
        )
    });
    if !resource.is_audit_sink {
        let create_resource = resource.clone();
        collection = collection.route(if resource.create_requires_auth {
            web::post().to(
                move |req: HttpRequest,
                      item: web::Json<Map<String, Value>>,
                      user: UserContext,
                      state: web::Data<NativeServeState>| {
                    let resource = create_resource.clone();
                    async move {
                        create_handler(req, item.into_inner(), Some(user), state, resource).await
                    }
                },
            )
        } else {
            web::post().to(
                move |req: HttpRequest,
                      item: web::Json<Map<String, Value>>,
                      user: Option<UserContext>,
                      state: web::Data<NativeServeState>| {
                    let resource = create_resource.clone();
                    async move {
                        create_handler(req, item.into_inner(), user, state, resource).await
                    }
                },
            )
        });
    }
    cfg.service(collection);

    if resource.count_endpoint {
        let count_path = format!("/{}/count", resource.api_name);
        let count_resource = resource.clone();
        let count = web::resource(count_path).route(if resource.read_requires_auth {
            web::get().to(
                move |req: HttpRequest, user: UserContext, state: web::Data<NativeServeState>| {
                    let resource = count_resource.clone();
                    async move { count_handler(req, Some(user), state, resource).await }
                },
            )
        } else {
            web::get().to(
                move |req: HttpRequest, user: Option<UserContext>, state: web::Data<NativeServeState>| {
                    let resource = count_resource.clone();
                    async move { count_handler(req, user, state, resource).await }
                },
            )
        });
        cfg.service(count);
    }

    let get_resource = resource.clone();
    let mut item = web::resource(item_path).route(if resource.read_requires_auth {
        web::get().to(
                move |path: web::Path<i64>,
                      req: HttpRequest,
                      user: UserContext,
                      state: web::Data<NativeServeState>| {
                    let resource = get_resource.clone();
                    async move {
                        get_handler(path.into_inner(), req, Some(user), state, resource).await
                    }
                },
            )
    } else if !resource.read_augmentations.is_empty() || resource.policies.has_read_filters() {
        web::get().to(
            move |path: web::Path<i64>,
                  req: HttpRequest,
                  user: Option<UserContext>,
                  state: web::Data<NativeServeState>| {
                let resource = get_resource.clone();
                async move { get_handler(path.into_inner(), req, user, state, resource).await }
            },
        )
    } else {
        web::get().to(
            move |path: web::Path<i64>, req: HttpRequest, state: web::Data<NativeServeState>| {
                let resource = get_resource.clone();
                async move { get_handler(path.into_inner(), req, None, state, resource).await }
            },
        )
    });
    if !resource.is_audit_sink {
        let update_resource = resource.clone();
        let delete_resource = resource.clone();
        item = item.route(web::put().to(
            move |path: web::Path<i64>,
                  item: web::Json<Map<String, Value>>,
                  user: UserContext,
                  state: web::Data<NativeServeState>| {
                let resource = update_resource.clone();
                async move {
                    update_handler(path.into_inner(), item.into_inner(), user, state, resource)
                        .await
                }
            },
        ));
        item = item.route(web::delete().to(
            move |path: web::Path<i64>, user: UserContext, state: web::Data<NativeServeState>| {
                let resource = delete_resource.clone();
                async move { delete_handler(path.into_inner(), user, state, resource).await }
            },
        ));
    }
    cfg.service(item);

    for action in &resource.actions {
        let action_path = format!("/{}/{{id}}/{}", resource.api_name, action.path);
        let action_resource = resource.clone();
        let action_spec = action.clone();
        let action_route = if action.requires_input() {
            web::resource(action_path).route(web::post().to(
                move |path: web::Path<i64>,
                      item: web::Json<Map<String, Value>>,
                      user: UserContext,
                      state: web::Data<NativeServeState>| {
                    let resource = action_resource.clone();
                    let action = action_spec.clone();
                    async move {
                        action_handler(
                            path.into_inner(),
                            Some(item.into_inner()),
                            user,
                            state,
                            resource,
                            action,
                        )
                        .await
                    }
                },
            ))
        } else {
            web::resource(action_path).route(web::post().to(
                move |path: web::Path<i64>,
                      user: UserContext,
                      state: web::Data<NativeServeState>| {
                    let resource = action_resource.clone();
                    let action = action_spec.clone();
                    async move {
                        action_handler(path.into_inner(), None, user, state, resource, action).await
                    }
                },
            ))
        };
        cfg.service(action_route);
    }

    for relation in &resource.nested_relations {
        let nested_path = format!(
            "/{}/{{parent_id}}/{}",
            relation.parent_api_name, resource.api_name
        );
        let nested_resource = resource.clone();
        let relation_field = relation.field_name.clone();
        let nested = web::resource(nested_path).route(if resource.read_requires_auth {
            web::get().to(
                move |path: web::Path<i64>,
                      req: HttpRequest,
                      user: UserContext,
                      state: web::Data<NativeServeState>| {
                    let resource = nested_resource.clone();
                    let relation_field = relation_field.clone();
                    async move {
                        list_handler(
                            req,
                            Some(user),
                            state,
                            resource,
                            Some(ListScope::ParentField {
                                field_name: relation_field,
                                value: path.into_inner(),
                            }),
                        )
                        .await
                    }
                },
            )
        } else if !resource.read_augmentations.is_empty() || resource.policies.has_read_filters() {
            web::get().to(
                move |path: web::Path<i64>,
                      req: HttpRequest,
                      user: Option<UserContext>,
                      state: web::Data<NativeServeState>| {
                    let resource = nested_resource.clone();
                    let relation_field = relation_field.clone();
                    async move {
                        list_handler(
                            req,
                            user,
                            state,
                            resource,
                            Some(ListScope::ParentField {
                                field_name: relation_field,
                                value: path.into_inner(),
                            }),
                        )
                        .await
                    }
                },
            )
        } else {
            web::get().to(
                move |path: web::Path<i64>,
                      req: HttpRequest,
                      state: web::Data<NativeServeState>| {
                    let resource = nested_resource.clone();
                    let relation_field = relation_field.clone();
                    async move {
                        list_handler(
                            req,
                            None,
                            state,
                            resource,
                            Some(ListScope::ParentField {
                                field_name: relation_field,
                                value: path.into_inner(),
                            }),
                        )
                        .await
                    }
                },
            )
        });
        cfg.service(nested);
    }

    for relation in &resource.many_to_many_routes {
        let nested_path = format!(
            "/{}/{{parent_id}}/{}",
            relation.parent_api_name, relation.relation_name
        );
        let nested_resource = resource.clone();
        let relation = relation.clone();
        let nested = web::resource(nested_path).route(if resource.read_requires_auth {
            web::get().to(
                move |path: web::Path<i64>,
                      req: HttpRequest,
                      user: UserContext,
                      state: web::Data<NativeServeState>| {
                    let resource = nested_resource.clone();
                    let relation = relation.clone();
                    async move {
                        list_handler(
                            req,
                            Some(user),
                            state,
                            resource,
                            Some(ListScope::ManyToMany {
                                through_table: relation.through_table,
                                source_field: relation.source_field,
                                target_field: relation.target_field,
                                parent_id: path.into_inner(),
                            }),
                        )
                        .await
                    }
                },
            )
        } else if !resource.read_augmentations.is_empty() || resource.policies.has_read_filters() {
            web::get().to(
                move |path: web::Path<i64>,
                      req: HttpRequest,
                      user: Option<UserContext>,
                      state: web::Data<NativeServeState>| {
                    let resource = nested_resource.clone();
                    let relation = relation.clone();
                    async move {
                        list_handler(
                            req,
                            user,
                            state,
                            resource,
                            Some(ListScope::ManyToMany {
                                through_table: relation.through_table,
                                source_field: relation.source_field,
                                target_field: relation.target_field,
                                parent_id: path.into_inner(),
                            }),
                        )
                        .await
                    }
                },
            )
        } else {
            web::get().to(
                move |path: web::Path<i64>,
                      req: HttpRequest,
                      state: web::Data<NativeServeState>| {
                    let resource = nested_resource.clone();
                    let relation = relation.clone();
                    async move {
                        list_handler(
                            req,
                            None,
                            state,
                            resource,
                            Some(ListScope::ManyToMany {
                                through_table: relation.through_table,
                                source_field: relation.source_field,
                                target_field: relation.target_field,
                                parent_id: path.into_inner(),
                            }),
                        )
                        .await
                    }
                },
            )
        });
        cfg.service(nested);
    }
}

fn build_openapi_json(service: &ServiceSpec, include_builtin_auth: bool) -> anyhow::Result<String> {
    let options = OpenApiSpecOptions::new(
        default_title(service),
        DEFAULT_OPENAPI_VERSION.to_owned(),
        "/api".to_owned(),
    )
    .with_builtin_auth(include_builtin_auth);
    compiler::render_service_openapi_json(service, &options)
        .map_err(|error| anyhow!(error.to_string()))
}

fn default_title(service: &ServiceSpec) -> String {
    service
        .module_ident
        .to_string()
        .replace('_', " ")
        .trim()
        .to_owned()
}

fn convert_static_mounts(mounts: &[compiler::StaticMountSpec]) -> Vec<StaticMount> {
    mounts
        .iter()
        .map(|mount| StaticMount {
            mount_path: Box::leak(mount.mount_path.clone().into_boxed_str()),
            source_dir: Box::leak(mount.source_dir.clone().into_boxed_str()),
            resolved_dir: Box::leak(mount.resolved_dir.clone().into_boxed_str()),
            mode: match mount.mode {
                compiler::StaticMode::Directory => {
                    rest_macro_core::static_files::StaticMode::Directory
                }
                compiler::StaticMode::Spa => rest_macro_core::static_files::StaticMode::Spa,
            },
            index_file: mount
                .index_file
                .as_ref()
                .map(|value| Box::leak(value.clone().into_boxed_str()) as &'static str),
            fallback_file: mount
                .fallback_file
                .as_ref()
                .map(|value| Box::leak(value.clone().into_boxed_str()) as &'static str),
            cache: match mount.cache {
                compiler::StaticCacheProfile::NoStore => {
                    rest_macro_core::static_files::StaticCacheProfile::NoStore
                }
                compiler::StaticCacheProfile::Revalidate => {
                    rest_macro_core::static_files::StaticCacheProfile::Revalidate
                }
                compiler::StaticCacheProfile::Immutable => {
                    rest_macro_core::static_files::StaticCacheProfile::Immutable
                }
            },
        })
        .collect()
}

fn swagger_ui_html() -> &'static str {
    r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>API Docs</title>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css" />
  <style>
    body {
      margin: 0;
      background: #101820;
    }
  </style>
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    window.onload = function() {
      window.ui = SwaggerUIBundle({
        url: '/openapi.json',
        dom_id: '#swagger-ui'
      });
    };
  </script>
</body>
</html>"#
}

fn detect_backend(service: &ServiceSpec) -> anyhow::Result<DbBackend> {
    let mut backends = service.resources.iter().map(|resource| resource.db);
    let Some(first) = backends.next() else {
        bail!("service config must contain at least one resource");
    };
    if backends.any(|backend| backend != first) {
        bail!("mixed database backends in one service are not supported by `vsr serve`");
    }
    Ok(first)
}

fn ensure_auth_is_compatible(
    service: &ServiceSpec,
    include_builtin_auth: bool,
) -> anyhow::Result<()> {
    if !include_builtin_auth {
        return Ok(());
    }
    if service
        .resources
        .iter()
        .any(|resource| resource.table_name == "user")
    {
        bail!(
            "built-in auth is enabled by default and cannot be used when the service already defines a `user` table; re-run with `--without-auth`"
        );
    }
    Ok(())
}

fn ensure_database_engine_is_compatible(
    service: &ServiceSpec,
    backend: DbBackend,
) -> anyhow::Result<()> {
    match &service.database.engine {
        rest_macro_core::database::DatabaseEngine::Sqlx => Ok(()),
        rest_macro_core::database::DatabaseEngine::TursoLocal(_) => {
            if backend != DbBackend::Sqlite {
                bail!("database.engine = TursoLocal requires SQLite resources");
            }
            Ok(())
        }
    }
}

fn build_create_field_rules(
    resource: &ResourceSpec,
    service: &ServiceSpec,
) -> anyhow::Result<Vec<CreateFieldRule>> {
    let hybrid_scope_field = build_hybrid_resource_config(resource, service)
        .filter(|config| config.create_payload)
        .map(|config| config.scope_field);
    let mut fields = Vec::new();

    for field in &resource.fields {
        if field.generated.skip_insert() {
            continue;
        }
        let controlled = create_assignment_source(resource, field.name().as_str()).is_some();
        let allow_admin_override = controlled
            && resource.policies.admin_bypass
            && matches!(
                create_assignment_source(resource, field.name().as_str()),
                Some(PolicyValueSource::Claim(_))
            );
        let allow_hybrid_runtime =
            controlled && hybrid_scope_field.as_deref() == Some(field.name().as_str());
        if controlled && !allow_admin_override && !allow_hybrid_runtime {
            continue;
        }
        fields.push(CreateFieldRule {
            name: field.name(),
            allow_admin_override,
            allow_hybrid_runtime,
            payload_optional: compiler::is_optional_type(&field.ty)
                || allow_admin_override
                || allow_hybrid_runtime,
        });
    }

    Ok(fields)
}

fn build_hybrid_resource_config(
    resource: &ResourceSpec,
    service: &ServiceSpec,
) -> Option<HybridResourceConfig> {
    let hybrid = service
        .authorization
        .hybrid_enforcement
        .resource(resource.struct_ident.to_string().as_str())?;
    Some(HybridResourceConfig {
        scope: hybrid.scope.clone(),
        scope_field: hybrid.scope_field.clone(),
        item_read: hybrid.supports_item_action(AuthorizationAction::Read),
        collection_read: hybrid.supports_collection_read(),
        nested_read: hybrid.supports_nested_read(),
        create_payload: hybrid.supports_item_action(AuthorizationAction::Create),
        update: hybrid.supports_item_action(AuthorizationAction::Update),
        delete: hybrid.supports_item_action(AuthorizationAction::Delete),
    })
}

fn policy_controlled_fields(resource: &ResourceSpec) -> BTreeSet<String> {
    resource
        .policies
        .controlled_filter_fields()
        .into_iter()
        .chain(
            resource
                .policies
                .iter_assignments()
                .map(|(_, policy)| policy.field.clone()),
        )
        .collect()
}

fn create_assignment_source<'a>(
    resource: &'a ResourceSpec,
    field_name: &str,
) -> Option<&'a PolicyValueSource> {
    resource
        .policies
        .create
        .iter()
        .find(|policy| policy.field == field_name)
        .map(|policy| &policy.source)
}

fn anonymous_user_context() -> UserContext {
    UserContext {
        id: 0,
        roles: Vec::new(),
        claims: BTreeMap::new(),
    }
}

fn is_admin(user: &UserContext) -> bool {
    user.roles.iter().any(|candidate| candidate == "admin")
}

fn is_integer_sql_type(sql_type: &str) -> bool {
    matches!(sql_type, "INTEGER" | "BIGINT")
}

fn type_leaf_name(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(type_path) => {
            let segment = type_path.path.segments.last()?;
            if segment.ident == "Option" {
                let PathArguments::AngleBracketed(args) = &segment.arguments else {
                    return None;
                };
                let inner = args.args.iter().find_map(|arg| match arg {
                    GenericArgument::Type(ty) => Some(ty),
                    _ => None,
                })?;
                return type_leaf_name(inner);
            }
            Some(segment.ident.to_string())
        }
        _ => None,
    }
}

fn is_bool_type(ty: &Type) -> bool {
    matches!(type_leaf_name(ty).as_deref(), Some("bool"))
}

fn write_input_error(error: WriteInputError) -> HttpResponse {
    match error {
        WriteInputError::BadRequest { code, message } => errors::bad_request(code, message),
        WriteInputError::Validation(error) => errors::validation_error(error.field, error.message),
        WriteInputError::Forbidden { code, message } => errors::forbidden(code, message),
        WriteInputError::Internal(message) => errors::internal_error(message),
    }
}

fn request_response_context(req: &HttpRequest) -> Option<String> {
    form_urlencoded::parse(req.query_string().as_bytes())
        .find_map(|(key, value)| (key == "context").then(|| value.into_owned()))
}

fn apply_response_context_to_item(
    resource: &DynamicResource,
    item: Value,
    requested: Option<&str>,
) -> Result<Value, HttpResponse> {
    project_item(resource, item, requested).map_err(response_projection_error)
}

fn apply_response_context_to_list_response(
    resource: &DynamicResource,
    response: ListResponse,
    requested: Option<&str>,
) -> Result<Value, HttpResponse> {
    project_list(resource, response, requested).map_err(response_projection_error)
}

fn response_projection_error(error: ResponseProjectionError) -> HttpResponse {
    match error {
        ResponseProjectionError::UnknownContext(name) => errors::bad_request(
            "invalid_context",
            format!("Unknown response context `{name}`"),
        ),
        ResponseProjectionError::ExpectedObject => {
            errors::internal_error("response item must be a JSON object".to_owned())
        }
    }
}

fn require_role(user: &UserContext, role: Option<&str>) -> Result<(), HttpResponse> {
    if let Some(role) = role
        && !user
            .roles
            .iter()
            .any(|candidate| candidate == "admin" || candidate == role)
    {
        return Err(errors::forbidden("forbidden", "Insufficient privileges"));
    }
    Ok(())
}

async fn evaluate_create_require(
    resource: &DynamicResource,
    service: &DynamicService,
    prepared: &PreparedCreate,
    user: &UserContext,
    state: &NativeServeState,
) -> Result<bool, HttpResponse> {
    let Some(expression) = resource.policies.create_require.as_ref() else {
        return Ok(true);
    };
    let effective = prepared.effective_values();
    let plan = vsr_runtime::native_policy_sql::build_create_requirement_plan(
        resource,
        &service.resources,
        expression,
        &effective,
        &PolicyPrincipal { user_id: user.id, claims: &user.claims },
    )
    .map_err(|error| match error {
        CreatePlanError::MissingClaim { claim, field } => errors::forbidden(
            "missing_claim",
            format!("Missing required claim `{claim}` for create requirement field `{field}`"),
        ),
        CreatePlanError::InvalidDescriptor(message) => errors::internal_error(message),
    })?;
    let PlanOutcome::Resolved(plan) = plan else {
        return Ok(false);
    };
    let sql = format!(
        "SELECT 1 WHERE {}",
        render_condition_with_placeholders(plan.condition.as_str(), resource.db, 1)
    );
    let mut query = query_scalar::<sqlx::Any, i64>(&sql);
    for bind in &plan.binds {
        query = bind_scalar_query(query, bind);
    }
    match query.fetch_optional(&state.pool).await {
        Ok(result) => Ok(result.is_some()),
        Err(error) => Err(errors::internal_error(error.to_string())),
    }
}

fn parse_list_query(req: &HttpRequest) -> HashMap<String, String> {
    form_urlencoded::parse(req.query_string().as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

fn list_plan_error(error: ListPlanError) -> HttpResponse {
    match error {
        ListPlanError::BadRequest { code, message } => errors::bad_request(code, message),
        ListPlanError::Forbidden { code, message } => errors::forbidden(code, message),
        ListPlanError::Internal(message) => errors::internal_error(message),
    }
}

struct NativeReadAuthorizer<'a>(&'a AuthorizationRuntime);

impl ReadGrantAuthorizer for NativeReadAuthorizer<'_> {
    async fn allows_read(&self, request: ReadGrantRequest<'_>) -> Result<bool, String> {
        self.0
            .evaluate_runtime_access_for_user(
                request.user_id,
                request.resource_name,
                AuthorizationAction::Read,
                AuthorizationScopeBinding {
                    scope: request.binding.scope.clone(),
                    value: request.binding.value.clone(),
                },
            )
            .await
            .map(|decision| decision.allowed)
    }
}

fn read_principal(user: &UserContext) -> ReadPrincipal<'_> {
    ReadPrincipal {
        policy: PolicyPrincipal {
            user_id: user.id,
            claims: &user.claims,
        },
        roles: &user.roles,
    }
}

fn collection_read<'a>(
    resource: &'a DynamicResource,
    state: &'a NativeServeState,
    req: &HttpRequest,
    principal: &'a ReadPrincipal<'a>,
    scope: Option<&'a ListScope>,
) -> CollectionRead<'a> {
    CollectionRead {
        resource,
        resources: &state.dynamic_service.resources,
        query: parse_list_query(req),
        principal,
        scope,
        max_filter_in_values: state
            .dynamic_service
            .security
            .requests
            .max_filter_in_values
            .unwrap_or(DEFAULT_MAX_FILTER_IN_VALUES),
    }
}

async fn fetch_readable_by_id(
    resource: &DynamicResource,
    state: &NativeServeState,
    user: &UserContext,
    id: i64,
) -> Result<Option<Value>, HttpResponse> {
    vsr_runtime::native_read::read_item(
        resource,
        &state.dynamic_service.resources,
        &read_principal(user),
        id,
        &state.pool,
        &NativeReadAuthorizer(&state.authorization_runtime),
    )
    .await
    .map_err(errors::internal_error)
}

async fn list_handler(
    req: HttpRequest,
    user: Option<UserContext>,
    state: web::Data<NativeServeState>,
    resource: Arc<DynamicResource>,
    scope: Option<ListScope>,
) -> HttpResponse {
    let is_authenticated = user.is_some();
    let user = user.unwrap_or_else(anonymous_user_context);
    let principal = read_principal(&user);
    let requested_context = request_response_context(&req);
    match vsr_runtime::native_read::read_collection(
        collection_read(&resource, &state, &req, &principal, scope.as_ref()),
        &state.pool,
        &NativeReadAuthorizer(&state.authorization_runtime),
    )
    .await
    {
        Ok(mut response) => {
            if !resource.read_augmentations.is_empty() {
                let context_fields = match resource.response_context_fields(requested_context.as_deref()) {
                    Ok(fields) => fields,
                    Err(error) => return response_projection_error(error),
                };
                if let Err(error) = vsr_runtime::read_augment::apply_native_read_augmentations(
                    &resource,
                    &state.dynamic_service.resources,
                    &mut response.items,
                    context_fields,
                    &principal.policy,
                    &user.roles,
                    is_authenticated,
                    &state.pool,
                )
                .await
                {
                    return errors::internal_error(error);
                }
            }
            match apply_response_context_to_list_response(
                &resource,
                response,
                requested_context.as_deref(),
            ) {
                Ok(value) => HttpResponse::Ok().json(value),
                Err(response) => response,
            }
        }
        Err(error) => list_plan_error(error),
    }
}

async fn count_handler(
    req: HttpRequest,
    user: Option<UserContext>,
    state: web::Data<NativeServeState>,
    resource: Arc<DynamicResource>,
) -> HttpResponse {
    let user = user.unwrap_or_else(anonymous_user_context);
    let principal = read_principal(&user);
    match vsr_runtime::native_read::read_count(
        collection_read(&resource, &state, &req, &principal, None),
        &state.pool,
        &NativeReadAuthorizer(&state.authorization_runtime),
    )
    .await
    {
        Ok(count) => HttpResponse::Ok().json(json!({ "count": count })),
        Err(error) => list_plan_error(error),
    }
}

async fn get_handler(
    id: i64,
    req: HttpRequest,
    user: Option<UserContext>,
    state: web::Data<NativeServeState>,
    resource: Arc<DynamicResource>,
) -> HttpResponse {
    let is_authenticated = user.is_some();
    let user = user.unwrap_or_else(anonymous_user_context);
    let principal = read_principal(&user);
    let requested_context = request_response_context(&req);
    if let Err(response) = require_role(&user, resource.requires_role(AuthorizationAction::Read)) {
        return response;
    }
    match fetch_readable_by_id(&resource, &state, &user, id).await {
        Ok(Some(mut item)) => {
            if !resource.read_augmentations.is_empty() {
                let context_fields = match resource.response_context_fields(requested_context.as_deref()) {
                    Ok(fields) => fields,
                    Err(error) => return response_projection_error(error),
                };
                if let Err(error) = vsr_runtime::read_augment::apply_native_read_augmentations(
                    &resource,
                    &state.dynamic_service.resources,
                    std::slice::from_mut(&mut item),
                    context_fields,
                    &principal.policy,
                    &user.roles,
                    is_authenticated,
                    &state.pool,
                )
                .await
                {
                    return errors::internal_error(error);
                }
            }
            match apply_response_context_to_item(&resource, item, requested_context.as_deref()) {
                Ok(value) => HttpResponse::Ok().json(value),
                Err(response) => response,
            }
        }
        Ok(None) => errors::not_found("Not found"),
        Err(response) => response,
    }
}

async fn create_handler(
    req: HttpRequest,
    payload: Map<String, Value>,
    user: Option<UserContext>,
    state: web::Data<NativeServeState>,
    resource: Arc<DynamicResource>,
) -> HttpResponse {
    if let Some(ref authenticated_user) = user {
        if let Err(response) = require_role(
            authenticated_user,
            resource.requires_role(AuthorizationAction::Create),
        ) {
            return response;
        }
    } else if resource.create_requires_auth {
        return errors::unauthorized("unauthorized", "Missing or invalid bearer token");
    }
    if let Some(response) = rest_macro_core::security::admit_create(&req, &resource.api_name, user.as_ref().map(|u| u.id)).await {
        return response;
    }
    let dynamic_service = state.dynamic_service.clone();
    let requested_context = request_response_context(&req);
    let principal = user.as_ref().map(|authenticated_user| PolicyPrincipal {
        user_id: authenticated_user.id,
        claims: &authenticated_user.claims,
    });
    let user_is_admin = user.as_ref().is_some_and(is_admin);

    let prepared = match vsr_runtime::native_write::prepare_create(
        &resource,
        &payload,
        principal.as_ref(),
        user_is_admin,
        &NativeCreateAuthorizer(&state.authorization_runtime),
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return write_input_error(error),
    };
    let effective_user = user.clone().unwrap_or_else(|| UserContext {
        id: 0,
        roles: Vec::new(),
        claims: BTreeMap::new(),
    });
    match evaluate_create_require(
        &resource,
        dynamic_service.as_ref(),
        &prepared,
        &effective_user,
        &state,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            return errors::forbidden("forbidden", "Create requirement conditions did not match");
        }
        Err(response) => return response,
    }

    let create_audit_event_kind = resource
        .audit
        .as_ref()
        .and_then(DynamicAuditConfig::create_event_kind);
    let created_id = if create_audit_event_kind.is_some() || !resource.on_create.is_empty() {
        match vsr_runtime::native_audit::execute_transactional_insert(
            &resource,
            &prepared,
            &AuditActor {
                user_id: effective_user.id,
                roles: &effective_user.roles,
            },
            create_audit_event_kind,
            &state.pool,
        )
        .await
        {
            Ok(created_id) => Some(created_id),
            Err(error) => return errors::internal_error(error),
        }
    } else {
        match vsr_runtime::native_insert::execute_insert(
            &resource,
            &prepared,
            &state.pool,
        )
        .await
        {
            Ok(created_id) => created_id,
            Err(message) => return errors::internal_error(message),
        }
    };

    let Some(created_id) = created_id else {
        return HttpResponse::Created().finish();
    };
    let location = format!("{}/{}", req.uri().path().trim_end_matches('/'), created_id);
    if resource.read_requires_auth && user.is_none() {
        return HttpResponse::Created().finish();
    }
    match fetch_readable_by_id(&resource, &state, &effective_user, created_id).await {
        Ok(Some(mut item)) => {
            if !resource.read_augmentations.is_empty() {
                let context_fields =
                    match resource.response_context_fields(requested_context.as_deref()) {
                        Ok(fields) => fields,
                        Err(error) => return response_projection_error(error),
                    };
                let effective_principal = read_principal(&effective_user);
                if let Err(error) = vsr_runtime::read_augment::apply_native_read_augmentations(
                    &resource,
                    &state.dynamic_service.resources,
                    std::slice::from_mut(&mut item),
                    context_fields,
                    &effective_principal.policy,
                    &effective_user.roles,
                    user.is_some(),
                    &state.pool,
                )
                .await
                {
                    return errors::internal_error(error);
                }
            }
            match apply_response_context_to_item(&resource, item, requested_context.as_deref()) {
                Ok(value) => HttpResponse::Created()
                    .append_header(("Location", location))
                    .json(value),
                Err(response) => response,
            }
        }
        Ok(None) => HttpResponse::Created()
            .append_header(("Location", location))
            .finish(),
        Err(response) => response,
    }
}

async fn update_handler(
    id: i64,
    payload: Map<String, Value>,
    user: UserContext,
    state: web::Data<NativeServeState>,
    resource: Arc<DynamicResource>,
) -> HttpResponse {
    if let Err(response) = require_role(&user, resource.requires_role(AuthorizationAction::Update))
    {
        return response;
    }
    let assignments = match vsr_runtime::native_write::prepare_update(&resource, &payload) {
        Ok(assignments) => assignments,
        Err(error) => return write_input_error(error),
    };
    let event_kind = resource
        .audit
        .as_ref()
        .and_then(|audit| audit.update_event_kind(None));
    execute_update_assignments(id, &user, &state, &resource, assignments, event_kind).await
}

async fn action_handler(
    id: i64,
    payload: Option<Map<String, Value>>,
    user: UserContext,
    state: web::Data<NativeServeState>,
    resource: Arc<DynamicResource>,
    action: DynamicResourceAction,
) -> HttpResponse {
    match &action.behavior {
        DynamicResourceActionBehavior::UpdateFields { assignments } => {
            if let Err(response) =
                require_role(&user, resource.requires_role(AuthorizationAction::Update))
            {
                return response;
            }
            let empty_payload = Map::new();
            let payload = payload.as_ref().unwrap_or(&empty_payload);
            let assignments = match vsr_runtime::native_write::prepare_action_update(
                &resource,
                assignments,
                payload,
            ) {
                Ok(assignments) => assignments,
                Err(error) => return write_input_error(error),
            };
            let event_kind = resource
                .audit
                .as_ref()
                .and_then(|audit| audit.update_event_kind(Some(action.name.as_str())));
            execute_update_assignments(id, &user, &state, &resource, assignments, event_kind).await
        }
        DynamicResourceActionBehavior::DeleteResource => {
            let event_kind = resource
                .audit
                .as_ref()
                .and_then(|audit| audit.delete_event_kind(Some(action.name.as_str())));
            delete_with_event(id, &user, &state, &resource, event_kind.as_deref()).await
        }
    }
}

struct NativeMutationExecutor<'a> {
    state: &'a NativeServeState,
    resource: &'a DynamicResource,
    user: &'a UserContext,
    record_id: i64,
    event_kind: Option<&'a str>,
}

impl MutationExecutor for NativeMutationExecutor<'_> {
    async fn execute(
        &self,
        action: MutationAction,
        statement: &MutationStatement,
    ) -> Result<u64, String> {
        let needs_tx = self.event_kind.is_some()
            || (action == MutationAction::Delete && !self.resource.on_delete.is_empty());
        if !needs_tx {
            return execute_native_statement(&self.state.pool, statement).await;
        }
        vsr_runtime::native_audit::execute_transactional_mutation(
            &TransactionalMutation {
                resource: self.resource,
                actor: AuditActor {
                    user_id: self.user.id,
                    roles: &self.user.roles,
                },
                event_kind: self.event_kind,
                record_id: self.record_id,
                action,
                statement,
            },
            &self.state.pool,
        )
        .await
    }
}

struct NativeMutationAuthorizer<'a> {
    state: &'a NativeServeState,
    resource: &'a DynamicResource,
    user: &'a UserContext,
}

impl HybridMutationAuthorizer for NativeMutationAuthorizer<'_> {
    async fn allows(&self, action: MutationAction, record_id: i64) -> Result<bool, String> {
        let action = match action {
            MutationAction::Update => AuthorizationAction::Update,
            MutationAction::Delete => AuthorizationAction::Delete,
        };
        if !self.resource.supports_hybrid_action(action) {
            return Ok(false);
        }
        let Some(item) = fetch_native_row(self.resource, &self.state.pool, record_id).await? else {
            return Ok(false);
        };
        let Some(scope) = vsr_runtime::native_read::row_scope_binding(self.resource, &item) else {
            return Ok(false);
        };
        self.state
            .authorization_runtime
            .evaluate_runtime_access_for_user(
                self.user.id,
                self.resource.resource_name.as_str(),
                action,
                AuthorizationScopeBinding {
                    scope: scope.scope,
                    value: scope.value,
                },
            )
            .await
            .map(|decision| decision.allowed)
            .map_err(|error| error.to_string())
    }
}

fn mutation_plan_error(error: MutationPlanError) -> HttpResponse {
    match error {
        MutationPlanError::NoUpdatableFields => {
            errors::bad_request("no_updatable_fields", "No updatable fields configured")
        }
        MutationPlanError::InvalidDescriptor(message) => errors::internal_error(message),
    }
}

async fn execute_native_mutation(
    plan: &MutationPlan,
    user: &UserContext,
    state: &NativeServeState,
    resource: &DynamicResource,
    event_kind: Option<&str>,
) -> HttpResponse {
    let executor = NativeMutationExecutor {
        state,
        resource,
        user,
        record_id: plan.record_id,
        event_kind,
    };
    let authorizer = NativeMutationAuthorizer {
        state,
        resource,
        user,
    };
    match vsr_runtime::native_mutation::execute_mutation(plan, &executor, &authorizer).await {
        Ok(MutationOutcome::Applied) => HttpResponse::Ok().finish(),
        Ok(MutationOutcome::NotFound) => errors::not_found("Not found"),
        Err(error) => errors::internal_error(error),
    }
}

async fn execute_update_assignments(
    id: i64,
    user: &UserContext,
    state: &NativeServeState,
    resource: &DynamicResource,
    assignments: Vec<UpdateAssignment>,
    event_kind: Option<String>,
) -> HttpResponse {
    let principal = PolicyPrincipal {
        user_id: user.id,
        claims: &user.claims,
    };
    let plan = match vsr_runtime::native_mutation::build_update_plan(
        resource,
        &state.dynamic_service.resources,
        &assignments,
        id,
        &principal,
        is_admin(user),
    ) {
        Ok(plan) => plan,
        Err(error) => return mutation_plan_error(error),
    };
    execute_native_mutation(&plan, user, state, resource, event_kind.as_deref()).await
}

async fn delete_with_event(
    id: i64,
    user: &UserContext,
    state: &NativeServeState,
    resource: &DynamicResource,
    event_kind: Option<&str>,
) -> HttpResponse {
    if let Err(response) = require_role(user, resource.requires_role(AuthorizationAction::Delete)) {
        return response;
    }
    let principal = PolicyPrincipal {
        user_id: user.id,
        claims: &user.claims,
    };
    let plan = match vsr_runtime::native_mutation::build_delete_plan(
        resource,
        &state.dynamic_service.resources,
        id,
        &principal,
        is_admin(user),
    ) {
        Ok(plan) => plan,
        Err(error) => return mutation_plan_error(error),
    };
    execute_native_mutation(&plan, user, state, resource, event_kind).await
}

async fn delete_handler(
    id: i64,
    user: UserContext,
    state: web::Data<NativeServeState>,
    resource: Arc<DynamicResource>,
) -> HttpResponse {
    let event_kind = resource
        .audit
        .as_ref()
        .and_then(|audit| audit.delete_event_kind(None));
    delete_with_event(id, &user, &state, &resource, event_kind.as_deref()).await
}

#[cfg(test)]
#[allow(clippy::await_holding_lock)]
// Legacy environment fixtures; this exception is confined to tests.
#[allow(unsafe_code)]
mod tests {
    use super::{
        DynamicField, DynamicService, FieldKind, NativeServeState, build_api_scope,
        build_openapi_json, database_engine_bootstrap_error,
    };
    use actix_web::{App, HttpResponse, http::StatusCode, test, web};
    use jsonwebtoken::{EncodingKey, Header, encode};
    use rest_macro_core::auth;
    use rest_macro_core::authorization::AuthorizationRuntime;
    use rest_macro_core::compiler::{self, GeneratedValue};
    use rest_macro_core::database::{
        DatabaseConfig, DatabaseEngine, TursoLocalConfig, prepare_database_engine,
        resolve_database_config, service_base_dir_from_config_path,
    };
    use rest_macro_core::db::{DbPool, query, query_scalar};
    use rest_macro_core::static_files::configure_static_mounts_with_runtime;
    use rest_macro_core::storage::{
        configure_public_mounts_with_runtime, configure_s3_compat_with_runtime,
    };
    use serde::Serialize;
    use serde_json::{Value, json};
    use sqlx::Row;
    use vsr_runtime::native_resource::RuntimeBoundValue as BoundValue;
    use vsr_runtime::native_validation::parse_json_value;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    const TEST_TURSO_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_JWT_SECRET: &str = "serve-object-fields-secret";

    #[derive(Serialize)]
    struct TestClaims {
        sub: i64,
        roles: Vec<String>,
        exp: usize,
    }

    fn fixture_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    fn copy_fixture(name: &str) -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().expect("fixture directory should create");
        let input = directory.path().join(name);
        fs::copy(fixture_path(name), &input).expect("service fixture should copy");
        (directory, input)
    }

    fn unique_sqlite_url(prefix: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time should be monotonic enough")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("vsr_native_{prefix}_{nanos}.db"));
        format!("sqlite:{}?mode=rwc", path.display())
    }

    fn unique_sqlite_path(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time should be monotonic enough")
            .as_nanos();
        std::env::temp_dir().join(format!("vsr_native_{prefix}_{nanos}.db"))
    }

    fn env_lock() -> &'static Mutex<()> {
        crate::test_support::env_lock()
    }

    fn issue_token(user_id: i64, roles: &[&str]) -> String {
        encode(
            &Header::default(),
            &TestClaims {
                sub: user_id,
                roles: roles.iter().map(|role| (*role).to_owned()).collect(),
                exp: 4_102_444_800,
            },
            &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()).expect("valid test key"),
        )
        .expect("test token should encode")
    }

    #[::core::prelude::v1::test]
    fn turso_decryption_mismatch_error_suggests_reset() {
        let config = DatabaseConfig {
            engine: DatabaseEngine::TursoLocal(TursoLocalConfig {
                path: "var/data/example.db".to_owned(),
                encryption_key: None,
            }),
            resilience: None,
        };
        let error = database_engine_bootstrap_error(
            Path::new("examples/cms/api.eon"),
            &config,
            &"failed to initialize local Turso database: Decryption failed for page=1",
        );
        let message = error.to_string();
        assert!(message.contains("Detected a TursoLocal decryption mismatch"));
        assert!(
            message.contains("vsr reset --input examples/cms/api.eon --accept-permanent-data-loss")
        );
    }

    async fn build_test_state(
        fixture_name: &str,
        include_builtin_auth: bool,
    ) -> (Arc<DynamicService>, NativeServeState) {
        build_test_state_with_neutral(&fixture_path(fixture_name), include_builtin_auth, None)
            .await
    }

    async fn build_test_state_with_neutral(
        input: &Path,
        include_builtin_auth: bool,
        neutral_crud_resource: Option<&str>,
    ) -> (Arc<DynamicService>, NativeServeState) {
        let mut service =
            compiler::load_service_from_path(input).expect("fixture service should load");
        let fixture_name = input
            .file_stem()
            .and_then(|name| name.to_str())
            .unwrap_or("fixture");
        let isolated_db_path = unique_sqlite_path(fixture_name);
        if let rest_macro_core::database::DatabaseEngine::TursoLocal(engine) =
            &mut service.database.engine
        {
            engine.path = isolated_db_path.display().to_string();
        }
        let base_dir = service_base_dir_from_config_path(input);
        let database_config = resolve_database_config(&service.database, &base_dir);

        prepare_database_engine(&database_config)
            .await
            .expect("database engine should prepare");

        let database_url = if matches!(
            database_config.engine,
            rest_macro_core::database::DatabaseEngine::TursoLocal(_)
        ) {
            format!("sqlite:{}?mode=rwc", isolated_db_path.display())
        } else {
            unique_sqlite_url(fixture_name)
        };
        let pool = DbPool::connect_with_config(&database_url, &database_config)
            .await
            .expect("fixture database should connect");
        let migration_sql =
            compiler::render_service_migration_sql(&service).expect("migration should render");
        pool.execute_batch(&migration_sql)
            .await
            .expect("migration should apply");

        let openapi_json =
            build_openapi_json(&service, include_builtin_auth).expect("openapi should render");
        let authorization_model = compiler::compile_service_authorization(&service);
        let dynamic_service = Arc::new(
            DynamicService::from_spec(
                service,
                openapi_json,
                include_builtin_auth,
                neutral_crud_resource,
            )
                .expect("dynamic service should build"),
        );
        let state = NativeServeState {
            pool: pool.clone(),
            authorization_runtime: AuthorizationRuntime::new(authorization_model, pool.clone()),
            dynamic_service: dynamic_service.clone(),
        };
        (dynamic_service, state)
    }

    #[actix_web::test]
    async fn native_auth_budget_survives_rebuilding_worker_scopes() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("security_api.eon", true).await;
        for attempt in 0..4 {
            let app = test::init_service(
                App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
            ).await;
            let request = test::TestRequest::post().uri("/api/auth/login")
                .peer_addr("127.0.0.1:1234".parse().unwrap())
                .set_json(json!({"email":"invalid", "password":"password"})).to_request();
            let response = test::call_service(&app, request).await;
            assert_eq!(response.status(), if attempt < 2 { StatusCode::BAD_REQUEST } else { StatusCode::TOO_MANY_REQUESTS });
            let body: Value = test::read_body_json(response).await;
            assert_eq!(body["code"], if attempt < 2 { "validation_error" } else { "rate_limited" });
        }
    }

    #[actix_web::test]
    async fn neutral_text_resource_matches_native_crud_and_role_contract() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        for selected in [None, Some("note")] {
            let (dynamic_service, state) = build_test_state_with_neutral(
                &fixture_path("neutral_text_api.eon"),
                false,
                selected,
            )
            .await;
            let app = test::init_service(
                App::new()
                    .app_data(web::Data::new(state.pool.clone()))
                    .service(build_api_scope(dynamic_service, state)),
            )
            .await;
            let token = issue_token(1, &["user"]);
            let auth = ("Authorization", format!("Bearer {token}"));

            let denied = test::call_service(
                &app,
                test::TestRequest::get().uri("/api/note").to_request(),
            )
            .await;
            assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

            let forbidden = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri("/api/note")
                    .insert_header(("Authorization", format!("Bearer {}", issue_token(2, &["reader"]))))
                    .to_request(),
            )
            .await;
            assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

            let created = test::call_service(
                &app,
                test::TestRequest::post()
                    .uri("/api/note")
                    .insert_header(auth.clone())
                    .set_json(json!({"title": "first"}))
                    .to_request(),
            )
            .await;
            assert_eq!(created.status(), StatusCode::CREATED);
            assert_eq!(created.headers().get("Location").unwrap(), "/api/note/1");
            let created: Value = test::read_body_json(created).await;
            assert_eq!(created, json!({"id": 1, "title": "first"}));

            let list = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri("/api/note")
                    .insert_header(auth.clone())
                    .to_request(),
            )
            .await;
            assert_eq!(list.status(), StatusCode::OK);
            let list: Value = test::read_body_json(list).await;
            assert_eq!(list["items"], json!([{"id": 1, "title": "first"}]));
            assert_eq!(list["total"], 1);
            assert_eq!(list["count"], 1);

            let count = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri("/api/note/count")
                    .insert_header(auth.clone())
                    .to_request(),
            )
            .await;
            assert_eq!(count.status(), StatusCode::OK);
            let count: Value = test::read_body_json(count).await;
            assert_eq!(count, json!({"count": 1}));

            let updated = test::call_service(
                &app,
                test::TestRequest::put()
                    .uri("/api/note/1")
                    .insert_header(auth.clone())
                    .set_json(json!({"title": "changed"}))
                    .to_request(),
            )
            .await;
            assert_eq!(updated.status(), StatusCode::OK);

            let fetched = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri("/api/note/1")
                    .insert_header(auth.clone())
                    .to_request(),
            )
            .await;
            assert_eq!(fetched.status(), StatusCode::OK);
            let fetched: Value = test::read_body_json(fetched).await;
            assert_eq!(fetched, json!({"id": 1, "title": "changed"}));

            let deleted = test::call_service(
                &app,
                test::TestRequest::delete()
                    .uri("/api/note/1")
                    .insert_header(auth.clone())
                    .to_request(),
            )
            .await;
            assert_eq!(deleted.status(), StatusCode::OK);

            let missing = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri("/api/note/1")
                    .insert_header(auth)
                    .to_request(),
            )
            .await;
            assert_eq!(missing.status(), StatusCode::NOT_FOUND);

            if selected.is_some() {
                let token = issue_token(1, &["user"]);
                let options = test::call_service(
                    &app,
                    test::TestRequest::default()
                        .method(actix_web::http::Method::OPTIONS)
                        .uri("/api/note")
                        .to_request(),
                )
                .await;
                assert_eq!(options.status(), StatusCode::NO_CONTENT);
                assert!(
                    options.headers().get("allow").unwrap().to_str().unwrap().contains("POST")
                );

                let wrong_content_type = test::call_service(
                    &app,
                    test::TestRequest::post()
                        .uri("/api/note")
                        .insert_header(("Authorization", format!("Bearer {token}")))
                        .insert_header(("Content-Type", "text/plain"))
                        .set_payload(r#"{"title":"plain"}"#)
                        .to_request(),
                )
                .await;
                assert_eq!(wrong_content_type.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

                let oversized = test::call_service(
                    &app,
                    test::TestRequest::post()
                        .uri("/api/note")
                        .insert_header(("Authorization", format!("Bearer {token}")))
                        .set_json(json!({"title": "x".repeat(200)}))
                        .to_request(),
                )
                .await;
                assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
            }
        }
    }

    #[actix_web::test]
    async fn neutral_text_resource_matches_native_length_validation() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        for selected in [None, Some("note")] {
            let (dynamic_service, state) = build_test_state_with_neutral(
                &fixture_path("neutral_text_validated_api.eon"),
                false,
                selected,
            )
            .await;
            let app = test::init_service(
                App::new()
                    .app_data(web::Data::new(state.pool.clone()))
                    .service(build_api_scope(dynamic_service, state)),
            )
            .await;
            let auth = ("Authorization", format!("Bearer {}", issue_token(1, &["user"])));

            let short = test::call_service(
                &app,
                test::TestRequest::post()
                    .uri("/api/note")
                    .insert_header(auth.clone())
                    .set_json(json!({"title": "éé"}))
                    .to_request(),
            )
            .await;
            assert_eq!(short.status(), StatusCode::BAD_REQUEST);
            let short: Value = test::read_body_json(short).await;
            assert_eq!(short, json!({
                "code": "validation_error",
                "message": "Field `title` must have at least 3 characters",
                "field": "title",
            }));

            let created = test::call_service(
                &app,
                test::TestRequest::post()
                    .uri("/api/note")
                    .insert_header(auth.clone())
                    .set_json(json!({"title": "ééé"}))
                    .to_request(),
            )
            .await;
            assert_eq!(created.status(), StatusCode::CREATED);
            let created: Value = test::read_body_json(created).await;
            assert_eq!(created, json!({"id": 1, "title": "ééé"}));

            let long = test::call_service(
                &app,
                test::TestRequest::put()
                    .uri("/api/note/1")
                    .insert_header(auth.clone())
                    .set_json(json!({"title": "abcdef"}))
                    .to_request(),
            )
            .await;
            assert_eq!(long.status(), StatusCode::BAD_REQUEST);
            let long: Value = test::read_body_json(long).await;
            assert_eq!(long, json!({
                "code": "validation_error",
                "message": "Field `title` must have at most 5 characters",
                "field": "title",
            }));

            let fetched = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri("/api/note/1")
                    .insert_header(auth)
                    .to_request(),
            )
            .await;
            assert_eq!(fetched.status(), StatusCode::OK);
            let fetched: Value = test::read_body_json(fetched).await;
            assert_eq!(fetched, json!({"id": 1, "title": "ééé"}));
        }
    }

    #[actix_web::test]
    async fn neutral_text_resource_matches_native_list_queries() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let mut responses = Vec::new();
        for selected in [None, Some("note")] {
            let (dynamic_service, state) = build_test_state_with_neutral(
                &fixture_path("neutral_text_query_api.eon"),
                false,
                selected,
            )
            .await;
            query("INSERT INTO note (title_text) VALUES ('Alpha'), ('beta'), ('A_foo'), ('100%')")
                .execute(&state.pool)
                .await
                .expect("query fixture rows should insert");
            let app = test::init_service(
                App::new()
                    .app_data(web::Data::new(state.pool.clone()))
                    .service(build_api_scope(dynamic_service, state)),
            )
            .await;
            let token = issue_token(1, &["user"]);
            let mut cases = Vec::new();
            for uri in [
                "/api/note",
                "/api/note?limit=9",
                "/api/note?offset=1",
                "/api/note?limit=0",
                "/api/note?filter_id=3",
                "/api/note?filter_title=beta",
                "/api/note?filter_title_contains=AL",
                "/api/note?filter_title_contains=%25",
                "/api/note/count?filter_title_contains=a",
                "/api/note?sort=id&order=desc",
                "/api/note?filter_unknown=x",
            ] {
                let response = test::call_service(
                    &app,
                    test::TestRequest::get()
                        .uri(uri)
                        .insert_header(("Authorization", format!("Bearer {token}")))
                        .to_request(),
                )
                .await;
                let status = response.status();
                let body: Value = test::read_body_json(response).await;
                cases.push((status, body));
            }
            let cursor = cases[0].1["next_cursor"].as_str().expect("first page has cursor");
            let cursor_uri = format!("/api/note?cursor={cursor}");
            let response = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri(&cursor_uri)
                    .insert_header(("Authorization", format!("Bearer {token}")))
                    .to_request(),
            )
            .await;
            let status = response.status();
            let body: Value = test::read_body_json(response).await;
            cases.push((status, body));
            let cursor = cases[9].1["next_cursor"].as_str().expect("descending page has cursor");
            let cursor_uri = format!("/api/note?cursor={cursor}");
            let response = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri(&cursor_uri)
                    .insert_header(("Authorization", format!("Bearer {token}")))
                    .to_request(),
            )
            .await;
            let status = response.status();
            let body: Value = test::read_body_json(response).await;
            cases.push((status, body));
            responses.push(cases);
        }
        assert_eq!(responses[0], responses[1], "native and shared list responses must match");
        let cases = &responses[0];
        assert_eq!(cases[0].1["items"], json!([{"id": 1, "title": "Alpha"}, {"id": 2, "title": "beta"}]));
        assert_eq!(cases[0].1["limit"], 2);
        assert_eq!(cases[0].1["total"], 4);
        assert_eq!(cases[0].1["next_offset"], 2);
        assert_eq!(cases[1].1["limit"], 3);
        assert_eq!(cases[2].1["next_offset"], 3);
        assert_eq!(cases[3].1["count"], 0);
        assert!(cases[3].1["next_cursor"].is_null());
        assert_eq!(cases[4].1["items"][0]["title"], "A_foo");
        assert_eq!(cases[5].1["total"], 1);
        assert_eq!(cases[6].1["total"], 1);
        assert_eq!(cases[7].1["items"][0]["title"], "100%");
        assert_eq!(cases[8].1["count"], 3);
        assert_eq!(cases[9].1["items"][0]["id"], 4);
        assert_eq!(cases[10].0, StatusCode::BAD_REQUEST);
        assert_eq!(cases[11].1["items"][0]["id"], 3);
        assert!(cases[11].1["next_cursor"].is_null());
        assert_eq!(cases[12].1["items"][0]["id"], 2);
        assert!(cases[12].1["next_cursor"].is_null());
    }

    #[actix_web::test]
    async fn neutral_text_resource_checks_live_builtin_account_state() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) =
            build_test_state_with_neutral(&fixture_path("neutral_text_api.eon"), true, Some("note")).await;
        state
            .pool
            .execute_batch(&auth::auth_migration_sql(auth::AuthDbBackend::Sqlite))
            .await
            .expect("auth migration should apply");
        state
            .pool
            .execute_batch(&auth::auth_management_migration_sql(auth::AuthDbBackend::Sqlite))
            .await
            .expect("auth management migration should apply");
        query("INSERT INTO user (email, password_hash, role, updated_at) VALUES (?, ?, 'user', 'initial')")
            .bind("reader@example.test")
            .bind(bcrypt::hash("password123", 4).unwrap())
            .execute(&state.pool)
            .await
            .expect("account should insert");
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(state.pool.clone()))
                .service(build_api_scope(dynamic_service, state.clone())),
        )
        .await;

        let login = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/auth/login")
                .set_json(json!({"email": "reader@example.test", "password": "password123"}))
                .to_request(),
        )
        .await;
        assert_eq!(login.status(), StatusCode::OK);
        let login: Value = test::read_body_json(login).await;
        let token = login["token"].as_str().expect("login should issue a token");
        let request = || {
            test::TestRequest::get()
                .uri("/api/note")
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_request()
        };
        assert_eq!(test::call_service(&app, request()).await.status(), StatusCode::OK);

        query("UPDATE user SET role = 'reader', updated_at = 'demoted' WHERE id = 1")
            .execute(&state.pool)
            .await
            .expect("role change should commit");
        assert_eq!(
            test::call_service(&app, request()).await.status(),
            StatusCode::UNAUTHORIZED,
            "the neutral route must reject a token after account demotion"
        );
    }

    #[::core::prelude::v1::test]
    fn neutral_text_resource_rejects_row_policies_at_startup() {
        let service = compiler::load_service_from_path(&fixture_path("owned_api.eon"))
            .expect("owner policy fixture should load");
        let selected = service.resources[0].api_name().to_owned();
        let result = DynamicService::from_spec(service, "{}".to_owned(), false, Some(&selected));
        assert!(result.is_err(), "policy-controlled resources must stay on the existing path");
    }

    #[::core::prelude::v1::test]
    fn neutral_text_resource_rejects_other_validation_at_startup() {
        let mut service = compiler::load_service_from_path(&fixture_path("neutral_text_validated_api.eon"))
            .expect("validated fixture should load");
        service.resources[0].fields[1].validation.email = true;
        let selected = service.resources[0].api_name().to_owned();
        let result = DynamicService::from_spec(service, "{}".to_owned(), false, Some(&selected));
        assert!(result.is_err(), "unsupported validation must stay on the existing path");
    }

    #[actix_web::test]
    async fn native_serve_applies_related_row_policy_to_reads_and_updates() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("exists_policy_api.eon", false).await;
        query("INSERT INTO family_member (family_id, user_id) VALUES (1, 11), (2, 21)")
            .execute(&state.pool)
            .await
            .unwrap();
        query("INSERT INTO shared_doc (family_id, title) VALUES (1, 'family one'), (2, 'family two')")
            .execute(&state.pool)
            .await
            .unwrap();
        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service, state.clone())),
        )
        .await;
        let token = issue_token(11, &[]);
        let authorized = format!("Bearer {token}");

        let list = test::TestRequest::get()
            .uri("/api/shared_doc")
            .insert_header(("Authorization", authorized.clone()))
            .to_request();
        let body: Value = test::call_and_read_body_json(&app, list).await;
        assert_eq!(body["total"], 1);
        assert_eq!(body["items"][0]["title"], "family one");

        let blocked_read = test::TestRequest::get()
            .uri("/api/shared_doc/2")
            .insert_header(("Authorization", authorized.clone()))
            .to_request();
        assert_eq!(
            test::call_service(&app, blocked_read).await.status(),
            StatusCode::NOT_FOUND
        );

        let blocked_update = test::TestRequest::put()
            .uri("/api/shared_doc/2")
            .insert_header(("Authorization", authorized.clone()))
            .set_json(json!({ "title": "denied" }))
            .to_request();
        assert_eq!(
            test::call_service(&app, blocked_update).await.status(),
            StatusCode::NOT_FOUND
        );

        let allowed_update = test::TestRequest::put()
            .uri("/api/shared_doc/1")
            .insert_header(("Authorization", authorized))
            .set_json(json!({ "title": "allowed" }))
            .to_request();
        assert_eq!(
            test::call_service(&app, allowed_update).await.status(),
            StatusCode::OK
        );
        let title: String = query_scalar::<sqlx::Any, String>(
            "SELECT title FROM shared_doc WHERE id = 1",
        )
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(title, "allowed");
    }

    #[actix_web::test]
    #[ignore = "requires VSR_TEST_DATABASE_URL with an isolated PostgreSQL or MySQL database"]
    async fn server_database_native_reads() {
        use std::collections::{BTreeMap, HashMap};
        use vsr_runtime::native_list::ListScope;
        use vsr_runtime::native_policy_sql::PolicyPrincipal;
        use vsr_runtime::native_read::{
            CollectionRead, ReadGrantAuthorizer, ReadGrantRequest, ReadPrincipal, read_collection,
            read_count, read_item,
        };
        struct Grants;
        impl ReadGrantAuthorizer for Grants {
            async fn allows_read(&self, request: ReadGrantRequest<'_>) -> Result<bool, String> {
                Ok(request.user_id == 11
                    && request.resource_name == "ScopedDoc"
                    && request.binding.scope == "Family"
                    && request.binding.value == "42")
            }
        }
        let database_url = std::env::var("VSR_TEST_DATABASE_URL").expect("database URL is required");
        let backend = if database_url.starts_with("postgres") {
            vsr_runtime::model::DbBackend::Postgres
        } else if database_url.starts_with("mysql") {
            vsr_runtime::model::DbBackend::Mysql
        } else {
            panic!("expected PostgreSQL or MySQL")
        };
        let pool = DbPool::connect(&database_url).await.unwrap();
        let spec = compiler::load_service_from_path(&fixture_path("hybrid_runtime_api.eon")).unwrap();
        let service = DynamicService::from_spec(spec, "{}".into(), false, None).unwrap();
        let mut resource = service
            .resources
            .iter()
            .find(|resource| resource.resource_name == "ScopedDoc")
            .unwrap()
            .as_ref()
            .clone();
        resource.db = backend;
        resource.table_name = format!(
            "vsr_read_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        query(&format!("CREATE TABLE {} (id BIGINT PRIMARY KEY, user_id BIGINT NOT NULL, family_id BIGINT NOT NULL, title TEXT NOT NULL)", resource.table_name)).execute(&pool).await.unwrap();
        let result: Result<(), String> = async {
            query(&format!("INSERT INTO {} (id,user_id,family_id,title) VALUES (1,21,42,'granted'), (2,21,42,'second'), (3,21,43,'foreign'), (4,11,43,'owned')", resource.table_name)).execute(&pool).await.map_err(|error| error.to_string())?;
            let claims = BTreeMap::new(); let roles = vec!["member".into()];
            let principal = ReadPrincipal { policy: PolicyPrincipal { user_id: 11, claims: &claims }, roles: &roles };
            let executor = &pool;
            for (id, expected) in [(1, true), (3, false), (4, true), (99, false)] {
                let item = read_item(&resource, &[], &principal, id, executor, &Grants).await?;
                if item.is_some() != expected { return Err(format!("unexpected item visibility for {id}")); }
            }
            let parent = ListScope::ParentField { field_name: "family_id".into(), value: 42 };
            let request = |query, scope| CollectionRead { resource: &resource, resources: &[], query, principal: &principal, scope, max_filter_in_values: 10 };
            let first = read_collection(request(HashMap::from([("filter_family_id".into(), "42".into()), ("limit".into(), "1".into())]), None), executor, &Grants).await.map_err(|error| format!("{error:?}"))?;
            if first.total != 2 || first.items.len() != 1 || first.items[0]["id"] != 1 { return Err("first page mismatch".into()); }
            let cursor = first.next_cursor.ok_or("continuation cursor required")?;
            let second = read_collection(request(HashMap::from([("filter_family_id".into(), "42".into()), ("limit".into(), "1".into()), ("cursor".into(), cursor)]), None), executor, &Grants).await.map_err(|error| format!("{error:?}"))?;
            if second.total != 2 || second.items.len() != 1 || second.items[0]["id"] != 2 || second.next_cursor.is_some() { return Err("cursor page mismatch".into()); }
            let nested = read_count(request(HashMap::new(), Some(&parent)), executor, &Grants).await.map_err(|error| format!("{error:?}"))?;
            if nested != 2 { return Err("nested count mismatch".into()); }
            let zero = read_collection(request(HashMap::from([("filter_family_id".into(), "42".into()), ("limit".into(), "0".into())]), None), executor, &Grants).await.map_err(|error| format!("{error:?}"))?;
            if zero.total != 2 || !zero.items.is_empty() { return Err("zero limit mismatch".into()); }
            Ok(())
        }.await;
        let cleanup = query(&format!("DROP TABLE {}", resource.table_name))
            .execute(&pool)
            .await;
        result.expect("native item, scoped count, and cursor reads should succeed");
        cleanup.expect("isolated read table should be removed");
    }

    #[actix_web::test]
    #[ignore = "requires VSR_TEST_DATABASE_URL with an isolated PostgreSQL or MySQL database"]
    async fn server_database_native_insert_default_values() {
        let database_url = std::env::var("VSR_TEST_DATABASE_URL").expect("database URL is required");
        let backend = if database_url.starts_with("postgres") {
            vsr_runtime::model::DbBackend::Postgres
        } else if database_url.starts_with("mysql") {
            vsr_runtime::model::DbBackend::Mysql
        } else {
            panic!("expected a PostgreSQL or MySQL test database");
        };
        let pool = DbPool::connect(&database_url)
            .await
            .expect("test database should connect");
        let service =
            compiler::load_service_from_path(&fixture_path("hybrid_runtime_api.eon")).unwrap();
        let dynamic = DynamicService::from_spec(service, "{}".into(), false, None).unwrap();
        let mut resource = dynamic
            .resources
            .iter()
            .find(|resource| resource.resource_name == "Family")
            .unwrap()
            .as_ref()
            .clone();
        resource.db = backend;
        resource.table_name = format!(
            "vsr_native_insert_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        query(&format!(
            "CREATE TABLE {} ({})",
            resource.table_name,
            backend.primary_key_sql("id")
        ))
        .execute(&pool)
        .await
        .unwrap();
        let prepared = vsr_runtime::native_write::PreparedCreate {
            assignments: Vec::new(),
        };
        let result: Result<(), String> = async {
            let inserted = vsr_runtime::native_insert::execute_insert(
                &resource,
                &prepared,
                &pool,
            )
            .await?
            .ok_or("insert must return a generated ID")?;
            if inserted <= 0 {
                return Err("inserted ID must be positive".into());
            }
            let tx = pool.begin().await.map_err(|error| error.to_string())?;
            let staged = vsr_runtime::native_insert::execute_insert(
                &resource,
                &prepared,
                &tx,
            )
            .await?
            .ok_or("transaction insert must return a generated ID")?;
            if staged <= 0 || staged == inserted {
                return Err("transaction insert must return a new positive ID".into());
            }
            tx.rollback().await.map_err(|error| error.to_string())?;
            let count = query_scalar::<sqlx::Any, i64>(&format!(
                "SELECT COUNT(*) FROM {}",
                resource.table_name
            ))
            .fetch_one(&pool)
            .await
            .map_err(|error| error.to_string())?;
            if count != 1 {
                return Err(format!(
                    "rollback must leave one committed insert, found {count}"
                ));
            }
            Ok(())
        }
        .await;
        let cleanup = query(&format!("DROP TABLE {}", resource.table_name))
            .execute(&pool)
            .await;
        result.expect("default insert and transaction rollback should succeed");
        cleanup.expect("isolated test table should be removed");
    }

    #[actix_web::test]
    async fn native_serve_creates_resources_with_database_defaults() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("hybrid_runtime_api.eon", false).await;
        let resource = dynamic_service
            .resources
            .iter()
            .find(|resource| resource.resource_name == "Family")
            .unwrap()
            .clone();
        let response = super::create_handler(
            test::TestRequest::post()
                .uri("/api/family")
                .to_http_request(),
            serde_json::Map::new(),
            Some(auth::UserContext {
                id: 11,
                roles: Vec::new(),
                claims: Default::default(),
            }),
            web::Data::new(state.clone()),
            resource,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .unwrap();
        let created: Value = serde_json::from_slice(&body).unwrap();
        assert!(created["id"].as_i64().unwrap() > 0);
        assert_eq!(
            query_scalar::<sqlx::Any, i64>("SELECT COUNT(*) FROM family")
                .fetch_one(&state.pool)
                .await
                .unwrap(),
            1
        );
    }

    #[actix_web::test]
    async fn native_serve_public_create_and_value_or_null_parity() {
        let _guard = crate::test_support::env_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("public_create_api.eon", false).await;
        let analytics = dynamic_service
            .resources
            .iter()
            .find(|resource| resource.resource_name == "AnalyticsEvent")
            .unwrap()
            .clone();

        // Anonymous create succeeds without leaking body or Location.
        let mut anon_payload = serde_json::Map::new();
        anon_payload.insert("event".into(), json!("anon_click"));
        let anon_resp = super::create_handler(
            test::TestRequest::post()
                .uri("/api/analytics_event")
                .to_http_request(),
            anon_payload,
            None,
            web::Data::new(state.clone()),
            analytics.clone(),
        )
        .await;
        assert_eq!(anon_resp.status(), StatusCode::CREATED);
        assert!(anon_resp.headers().get("Location").is_none());
        assert!(
            actix_web::body::to_bytes(anon_resp.into_body())
                .await
                .unwrap()
                .is_empty()
        );

        // Authenticated caller with no tenant_id claim stamps user_id and NULL tenant_id.
        let mut auth_payload = serde_json::Map::new();
        auth_payload.insert("event".into(), json!("onboarding_click"));
        let auth_resp = super::create_handler(
            test::TestRequest::post()
                .uri("/api/analytics_event")
                .to_http_request(),
            auth_payload,
            Some(auth::UserContext {
                id: 55,
                roles: vec!["user".into()],
                claims: Default::default(),
            }),
            web::Data::new(state.clone()),
            analytics,
        )
        .await;
        assert_eq!(auth_resp.status(), StatusCode::CREATED);

        let null_tenant_count: i64 = query_scalar::<sqlx::Any, i64>(
            "SELECT COUNT(*) FROM analytics_event WHERE tenant_id IS NULL",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(null_tenant_count, 2);

        let stamped_user_count: i64 = query_scalar::<sqlx::Any, i64>(
            "SELECT COUNT(*) FROM analytics_event WHERE user_id = 55 AND tenant_id IS NULL",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(stamped_user_count, 1);
    }

    fn hybrid_read_token(user_id: i64, roles: &[&str]) -> String {
        encode(
            &Header::default(),
            &json!({"sub": user_id, "roles": roles, "exp": 4_102_444_800_u64,
                "iss": "hybrid_runtime_tests", "aud": "hybrid_runtime_clients"}),
            &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()).expect("valid test key"),
        )
        .unwrap()
    }

    #[actix_web::test]
    async fn native_serve_hybrid_reads_enforce_source_flags_roles_and_public_scope_names() {
        use rest_macro_core::authorization::{
            AuthorizationScopeBinding, AuthorizationScopedAssignmentRecord,
            AuthorizationScopedAssignmentTarget, insert_runtime_assignment,
        };
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        for collection_enabled in [false, true] {
            for nested_enabled in [false, true] {
                let (service, mut state) = build_test_state("hybrid_runtime_api.eon", false).await;
                state
                    .pool
                    .execute_batch(
                        &rest_macro_core::authorization::authorization_runtime_migration_sql(
                            auth::AuthDbBackend::Sqlite,
                        ),
                    )
                    .await
                    .unwrap();
                state.pool.execute_batch("INSERT INTO family (id) VALUES (42), (43); INSERT INTO scoped_doc (id,user_id,family_id,title) VALUES (1,21,42,'granted'),(2,21,43,'foreign'),(3,11,43,'owned'); INSERT INTO scoped_claim_doc (id,family_id,title) VALUES (1,42,'claim missing');").await.unwrap();
                let mut service = service.as_ref().clone();
                let resource = service
                    .model
                    .resources
                    .iter_mut()
                    .find(|resource| resource.resource_name == "ScopedDoc")
                    .unwrap();
                let resource = Arc::make_mut(resource);
                resource.count_endpoint = true;
                resource.hybrid.as_mut().unwrap().collection_read = collection_enabled;
                resource.hybrid.as_mut().unwrap().nested_read = nested_enabled;
                let index = resource.field_index["family_id"];
                resource.fields[index].api_name = "family".into();
                resource.api_field_index.remove("family_id");
                resource.api_field_index.insert("family".into(), index);
                let service = Arc::new(service);
                state.dynamic_service = service.clone();
                let app =
                    test::init_service(App::new().service(build_api_scope(service, state.clone())))
                        .await;
                let member = (
                    "Authorization",
                    format!("Bearer {}", hybrid_read_token(11, &["member"])),
                );
                let get = |uri: &str| {
                    test::TestRequest::get()
                        .uri(uri)
                        .insert_header(member.clone())
                        .to_request()
                };
                assert_eq!(
                    test::call_service(&app, get("/api/scoped_doc/1"))
                        .await
                        .status(),
                    StatusCode::NOT_FOUND
                );
                insert_runtime_assignment(
                    &state.pool,
                    &AuthorizationScopedAssignmentRecord::new(
                        11,
                        AuthorizationScopedAssignmentTarget::Permission {
                            name: "FamilyRead".into(),
                        },
                        AuthorizationScopeBinding {
                            scope: "Family".into(),
                            value: "42".into(),
                        },
                    ),
                )
                .await
                .unwrap();
                let item = test::call_service(&app, get("/api/scoped_doc/1")).await;
                assert_eq!(item.status(), StatusCode::OK);
                let item: Value = test::read_body_json(item).await;
                assert_eq!(item["family"], 42);
                assert!(item.get("family_id").is_none());
                assert_eq!(
                    test::call_service(&app, get("/api/scoped_doc/2"))
                        .await
                        .status(),
                    StatusCode::NOT_FOUND
                );
                for (uri, expected) in [
                    (
                        "/api/scoped_doc?filter_family=42",
                        usize::from(collection_enabled),
                    ),
                    ("/api/family/42/scoped_doc", usize::from(nested_enabled)),
                    ("/api/scoped_doc", 1),
                ] {
                    let response = test::call_service(&app, get(uri)).await;
                    assert_eq!(response.status(), StatusCode::OK, "{uri}");
                    let response: Value = test::read_body_json(response).await;
                    assert_eq!(response["total"], expected, "{uri}");
                    assert_eq!(
                        response["items"].as_array().unwrap().len(),
                        expected,
                        "{uri}"
                    );
                }
                let count: Value = test::call_and_read_body_json(
                    &app,
                    get("/api/scoped_doc/count?filter_family=42&limit=0"),
                )
                .await;
                assert_eq!(count["count"], usize::from(collection_enabled));
                let nested: Value = test::call_and_read_body_json(
                    &app,
                    get("/api/family/42/scoped_doc?filter_family=43"),
                )
                .await;
                assert_eq!(nested["total"], 0);
                assert_eq!(
                    test::call_service(&app, get("/api/scoped_claim_doc/1"))
                        .await
                        .status(),
                    StatusCode::OK
                );
                let missing =
                    test::call_service(&app, get("/api/scoped_claim_doc?filter_family_id=42")).await;
                assert_eq!(missing.status(), StatusCode::FORBIDDEN);
                for uri in [
                    "/api/scoped_doc/1",
                    "/api/scoped_doc?filter_family=42",
                    "/api/scoped_doc/count?filter_family=42",
                    "/api/family/42/scoped_doc",
                ] {
                    let wrong_role = test::TestRequest::get()
                        .uri(uri)
                        .insert_header((
                            "Authorization",
                            format!("Bearer {}", hybrid_read_token(11, &["writer"])),
                        ))
                        .to_request();
                    assert_eq!(
                        test::call_service(&app, wrong_role).await.status(),
                        StatusCode::FORBIDDEN,
                        "{uri}"
                    );
                }
                let foreign_user = test::TestRequest::get()
                    .uri("/api/scoped_doc/1")
                    .insert_header((
                        "Authorization",
                        format!("Bearer {}", hybrid_read_token(12, &["member"])),
                    ))
                    .to_request();
                assert_eq!(
                    test::call_service(&app, foreign_user).await.status(),
                    StatusCode::NOT_FOUND
                );
            }
        }
    }

    #[actix_web::test]
    async fn native_serve_created_response_requires_read_role_even_with_hybrid_grant() {
        use rest_macro_core::authorization::{
            AuthorizationScopeBinding, AuthorizationScopedAssignmentRecord,
            AuthorizationScopedAssignmentTarget, insert_runtime_assignment,
        };
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (service, mut state) = build_test_state("hybrid_runtime_api.eon", false).await;
        state
            .pool
            .execute_batch(
                &rest_macro_core::authorization::authorization_runtime_migration_sql(
                    auth::AuthDbBackend::Sqlite,
                ),
            )
            .await
            .unwrap();
        query("INSERT INTO family (id) VALUES (42)")
            .execute(&state.pool)
            .await
            .unwrap();
        insert_runtime_assignment(
            &state.pool,
            &AuthorizationScopedAssignmentRecord::new(
                11,
                AuthorizationScopedAssignmentTarget::Template {
                    name: "FamilyMember".into(),
                },
                AuthorizationScopeBinding {
                    scope: "Family".into(),
                    value: "42".into(),
                },
            ),
        )
        .await
        .unwrap();
        let mut service = service.as_ref().clone();
        let resource = service
            .model
            .resources
            .iter_mut()
            .find(|resource| resource.resource_name == "ScopedDoc")
            .unwrap();
        Arc::make_mut(resource).roles.read = Some("reviewer".into());
        let service = Arc::new(service);
        state.dynamic_service = service.clone();
        let app = test::init_service(App::new().service(build_api_scope(service, state.clone()))).await;
        let response = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/scoped_doc")
                .insert_header((
                    "Authorization",
                    format!("Bearer {}", hybrid_read_token(11, &["member"])),
                ))
                .set_json(json!({"family_id": 42, "title": "created"}))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            response.headers().get("Location").unwrap(),
            "/api/scoped_doc/1"
        );
        assert!(test::read_body(response).await.is_empty());
        assert_eq!(
            query_scalar::<sqlx::Any, i64>("SELECT COUNT(*) FROM scoped_doc")
                .fetch_one(&state.pool)
                .await
                .unwrap(),
            1
        );
    }

    #[actix_web::test]
    async fn native_serve_create_checks_hybrid_scope_grants() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("hybrid_runtime_api.eon", false).await;
        state
            .pool
            .execute_batch(
                &rest_macro_core::authorization::authorization_runtime_migration_sql(
                    auth::AuthDbBackend::Sqlite,
                ),
            )
            .await
            .unwrap();
        query("INSERT INTO family (id) VALUES (42), (43)")
            .execute(&state.pool)
            .await
            .unwrap();
        let app =
            test::init_service(App::new().service(build_api_scope(dynamic_service, state.clone())))
                .await;
        let scoped_token = |user_id| {
            encode(
                &Header::default(),
                &json!({
                    "sub": user_id,
                    "roles": ["member"],
                    "exp": 4_102_444_800_u64,
                    "iss": "hybrid_runtime_tests",
                    "aud": "hybrid_runtime_clients",
                }),
                &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()).expect("valid test key"),
            )
            .unwrap()
        };
        let auth = ("Authorization", format!("Bearer {}", scoped_token(11)));
        let request = |family_id| {
            test::TestRequest::post()
                .uri("/api/scoped_doc")
                .insert_header(auth.clone())
                .set_json(json!({"family_id": family_id, "title": "Scoped create"}))
                .to_request()
        };
        let denied = test::call_service(&app, request(42)).await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let denied: Value = test::read_body_json(denied).await;
        assert_eq!(denied["code"], "forbidden");

        use rest_macro_core::authorization::{
            AuthorizationScopeBinding, AuthorizationScopedAssignmentRecord,
            AuthorizationScopedAssignmentTarget, insert_runtime_assignment,
        };
        let assignment = AuthorizationScopedAssignmentRecord::new(
            11,
            AuthorizationScopedAssignmentTarget::Template {
                name: "FamilyMember".to_owned(),
            },
            AuthorizationScopeBinding {
                scope: "Family".to_owned(),
                value: "42".to_owned(),
            },
        );
        insert_runtime_assignment(&state.pool, &assignment)
            .await
            .unwrap();
        let allowed = test::call_service(&app, request(42)).await;
        assert_eq!(allowed.status(), StatusCode::CREATED);
        let created: Value = test::read_body_json(allowed).await;
        assert_eq!(created["family_id"], 42);
        assert_eq!(created["user_id"], 11);
        assert_eq!(
            test::call_service(&app, request(43)).await.status(),
            StatusCode::FORBIDDEN
        );

        let wrong_user = test::TestRequest::post()
            .uri("/api/scoped_doc")
            .insert_header((
                "Authorization",
                format!("Bearer {}", scoped_token(21)),
            ))
            .set_json(json!({"family_id": 42, "title": "Foreign create"}))
            .to_request();
        assert_eq!(
            test::call_service(&app, wrong_user).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            query_scalar::<sqlx::Any, i64>("SELECT COUNT(*) FROM scoped_doc")
                .fetch_one(&state.pool)
                .await
                .unwrap(),
            1
        );
    }

    #[actix_web::test]
    async fn native_serve_checks_related_row_create_requirement() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("create_require_api.eon", false).await;
        query("INSERT INTO family (owner_user_id, name) VALUES (11, 'mine'), (21, 'theirs')")
            .execute(&state.pool)
            .await
            .unwrap();
        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service, state.clone())),
        )
        .await;
        let authorized = format!("Bearer {}", issue_token(11, &["user"]));

        for (family_id, expected_status) in [
            (2, StatusCode::FORBIDDEN),
            (1, StatusCode::CREATED),
        ] {
            let request = test::TestRequest::post()
                .uri("/api/family_member")
                .insert_header(("Authorization", authorized.clone()))
                .set_json(json!({
                    "family_id": family_id,
                    "user_id": 11,
                    "display_name": "member"
                }))
                .to_request();
            assert_eq!(
                test::call_service(&app, request).await.status(),
                expected_status
            );
        }
        let count: i64 = query_scalar::<sqlx::Any, i64>("SELECT COUNT(*) FROM family_member")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    async fn seed_public_catalog(pool: &DbPool) {
        query(
            "INSERT INTO organization (name, country, website_url, summary) VALUES
                ('Nordic Bridge Institute', 'Finland', 'https://nordic.example', 'Cross-border education and industry matching'),
                ('Baltic Industry Lab', 'Estonia', 'https://baltic.example', 'Applied industrial collaboration partner')",
        )
        .execute(pool)
        .await
        .expect("organization seed data should insert");
        query(
            "INSERT INTO interest (title, summary, organization_id) VALUES
                ('AI Thesis Co-Creation', 'Seeking thesis topics on trustworthy AI and shared supervision', 1),
                ('Mobility Pilot Ideas', 'Open to data-sharing pilots across campuses and ports', 1),
                ('Green Manufacturing Topics', 'Looking for thesis work on industrial decarbonization', 2)",
        )
        .execute(pool)
        .await
        .expect("interest seed data should insert");
    }


    #[actix_web::test]
    async fn native_serve_hybrid_mutations_enforce_scope_and_audit_once() {
        use rest_macro_core::authorization::{
            AuthorizationScopeBinding, AuthorizationScopedAssignmentRecord,
            AuthorizationScopedAssignmentTarget, insert_runtime_assignment,
        };
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        for audited in [false, true] {
            let (service, mut state) = build_test_state("hybrid_runtime_api.eon", false).await;
            state
                .pool
                .execute_batch(
                    &rest_macro_core::authorization::authorization_runtime_migration_sql(
                        auth::AuthDbBackend::Sqlite,
                    ),
                )
                .await
                .unwrap();
            state.pool.execute_batch("CREATE TABLE mutation_audit (id INTEGER PRIMARY KEY, event_kind TEXT, resource_name TEXT, record_id INTEGER, actor_user_id INTEGER, actor_roles_json TEXT, payload_json TEXT); INSERT INTO family (id) VALUES (42), (43); INSERT INTO scoped_doc (id, user_id, family_id, title) VALUES (1,21,42,'old'), (2,21,43,'foreign');").await.unwrap();
            let mut service = service.as_ref().clone();
            if audited {
                let resource = service
                    .model
                    .resources
                    .iter_mut()
                    .find(|resource| resource.resource_name == "ScopedDoc")
                    .unwrap();
                Arc::make_mut(resource).audit =
                    Some(vsr_runtime::native_resource::RuntimeAuditConfig {
                        sink_table_name: "mutation_audit".into(),
                        create: false,
                        update: true,
                        delete: true,
                        actions: None,
                    });
            }
            let service = Arc::new(service);
            state.dynamic_service = service.clone();
            let app =
                test::init_service(App::new().service(build_api_scope(service, state.clone()))).await;
            let token = encode(
                &Header::default(),
                &json!({
                    "sub": 11, "roles": ["member"], "exp": 4_102_444_800_u64,
                    "iss":"hybrid_runtime_tests", "aud":"hybrid_runtime_clients",
                }),
                &EncodingKey::from_secret(TEST_JWT_SECRET.as_bytes()).expect("valid test key"),
            )
            .unwrap();
            let auth = ("Authorization", format!("Bearer {token}"));
            let update = |id| {
                test::TestRequest::put()
                    .uri(&format!("/api/scoped_doc/{id}"))
                    .insert_header(auth.clone())
                    .set_json(json!({"title":"new"}))
                    .to_request()
            };
            let delete = |id| {
                test::TestRequest::delete()
                    .uri(&format!("/api/scoped_doc/{id}"))
                    .insert_header(auth.clone())
                    .to_request()
            };
            assert_eq!(
                test::call_service(&app, update(1)).await.status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                test::call_service(&app, delete(1)).await.status(),
                StatusCode::NOT_FOUND
            );
            let grant = |target| {
                AuthorizationScopedAssignmentRecord::new(
                    11,
                    target,
                    AuthorizationScopeBinding {
                        scope: "Family".into(),
                        value: "42".into(),
                    },
                )
            };
            insert_runtime_assignment(
                &state.pool,
                &grant(AuthorizationScopedAssignmentTarget::Permission {
                    name: "FamilyRead".into(),
                }),
            )
            .await
            .unwrap();
            assert_eq!(
                test::call_service(&app, update(1)).await.status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                test::call_service(&app, delete(1)).await.status(),
                StatusCode::NOT_FOUND
            );
            insert_runtime_assignment(
                &state.pool,
                &grant(AuthorizationScopedAssignmentTarget::Template {
                    name: "FamilyMember".into(),
                }),
            )
            .await
            .unwrap();
            assert_eq!(
                test::call_service(&app, update(2)).await.status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                test::call_service(&app, delete(2)).await.status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                query_scalar::<sqlx::Any, i64>("SELECT COUNT(*) FROM mutation_audit")
                    .fetch_one(&state.pool)
                    .await
                    .unwrap(),
                0
            );
            if audited {
                state.pool.execute_batch("CREATE TRIGGER reject_audit BEFORE INSERT ON mutation_audit BEGIN SELECT RAISE(FAIL, 'audit unavailable'); END;").await.unwrap();
                assert_eq!(
                    test::call_service(&app, update(1)).await.status(),
                    StatusCode::INTERNAL_SERVER_ERROR
                );
                assert_eq!(
                    test::call_service(&app, delete(1)).await.status(),
                    StatusCode::INTERNAL_SERVER_ERROR
                );
                assert_eq!(
                    query_scalar::<sqlx::Any, String>("SELECT title FROM scoped_doc WHERE id=1")
                        .fetch_one(&state.pool)
                        .await
                        .unwrap(),
                    "old"
                );
                state
                    .pool
                    .execute_batch("DROP TRIGGER reject_audit")
                    .await
                    .unwrap();
            }
            assert_eq!(
                test::call_service(&app, update(1)).await.status(),
                StatusCode::OK
            );
            assert_eq!(
                query_scalar::<sqlx::Any, String>("SELECT title FROM scoped_doc WHERE id=1")
                    .fetch_one(&state.pool)
                    .await
                    .unwrap(),
                "new"
            );
            assert_eq!(
                test::call_service(&app, delete(1)).await.status(),
                StatusCode::OK
            );
            assert_eq!(
                test::call_service(&app, delete(1)).await.status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                query_scalar::<sqlx::Any, String>("SELECT title FROM scoped_doc WHERE id=2")
                    .fetch_one(&state.pool)
                    .await
                    .unwrap(),
                "foreign"
            );
            let rows =
                query("SELECT event_kind, actor_user_id, payload_json FROM mutation_audit ORDER BY id")
                    .fetch_all(&state.pool)
                    .await
                    .unwrap();
            assert_eq!(rows.len(), if audited { 2 } else { 0 });
            if audited {
                assert_eq!(
                    rows[0].try_get::<String, _>("event_kind").unwrap(),
                    "update"
                );
                assert_eq!(
                    rows[1].try_get::<String, _>("event_kind").unwrap(),
                    "delete"
                );
                assert!(
                    rows.iter()
                        .all(|row| row.try_get::<i64, _>("actor_user_id").unwrap() == 11)
                );
                let payload: Value =
                    serde_json::from_str(&rows[0].try_get::<String, _>("payload_json").unwrap())
                        .unwrap();
                assert_eq!(payload["before"]["title"], "old");
                assert_eq!(payload["after"]["title"], "new");
                let payload: Value =
                    serde_json::from_str(&rows[1].try_get::<String, _>("payload_json").unwrap())
                        .unwrap();
                assert_eq!(payload["before"]["title"], "new");
                assert!(payload.get("after").is_none());
            }
        }
    }

    #[actix_web::test]
    async fn native_serve_audit_failure_rolls_back_create_update_and_delete() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (service, state) = build_test_state("audit_events_api.eon", false).await;
        let app = test::init_service(App::new().service(build_api_scope(service, state.clone()))).await;
        let auth = (
            "Authorization",
            format!("Bearer {}", issue_token(7, &["user"])),
        );
        let create = || {
            test::TestRequest::post()
                .uri("/api/posts")
                .insert_header(auth.clone())
                .set_json(json!({"title":"old"}))
                .to_request()
        };
        assert_eq!(
            test::call_service(&app, create()).await.status(),
            StatusCode::CREATED
        );
        state.pool.execute_batch("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_event BEGIN SELECT RAISE(FAIL, 'audit unavailable'); END;").await.unwrap();
        assert_eq!(
            test::call_service(&app, create()).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        let update = test::TestRequest::put()
            .uri("/api/posts/1")
            .insert_header(auth.clone())
            .set_json(json!({"title":"new"}))
            .to_request();
        assert_eq!(
            test::call_service(&app, update).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        let delete = test::TestRequest::delete()
            .uri("/api/posts/1")
            .insert_header(auth)
            .to_request();
        assert_eq!(
            test::call_service(&app, delete).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            query_scalar::<sqlx::Any, i64>("SELECT COUNT(*) FROM post")
                .fetch_one(&state.pool)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            query_scalar::<sqlx::Any, String>("SELECT title FROM post WHERE id=1")
                .fetch_one(&state.pool)
                .await
                .unwrap(),
            "old"
        );
        assert_eq!(
            query_scalar::<sqlx::Any, i64>("SELECT COUNT(*) FROM audit_event")
                .fetch_one(&state.pool)
                .await
                .unwrap(),
            1
        );
    }

    #[actix_web::test]
    #[ignore = "requires VSR_TEST_DATABASE_URL with an isolated PostgreSQL or MySQL database"]
    async fn server_database_native_audited_mutations() {
        use vsr_runtime::authz::policy::{
            PolicyComparisonValue, PolicyFilter, PolicyFilterExpression, PolicyFilterOperator,
            PolicyValueSource,
        };
        let database_url = std::env::var("VSR_TEST_DATABASE_URL").expect("database URL is required");
        let backend = if database_url.starts_with("postgres") {
            vsr_runtime::model::DbBackend::Postgres
        } else if database_url.starts_with("mysql") {
            vsr_runtime::model::DbBackend::Mysql
        } else {
            panic!("expected PostgreSQL or MySQL")
        };
        let pool = DbPool::connect(&database_url).await.unwrap();
        let spec = compiler::load_service_from_path(&fixture_path("audit_events_api.eon")).unwrap();
        let authz = compiler::compile_service_authorization(&spec);
        let mut service = DynamicService::from_spec(spec, "{}".into(), false, None).unwrap();
        let mut resource = service
            .resources
            .iter()
            .find(|resource| resource.resource_name == "Post")
            .unwrap()
            .as_ref()
            .clone();
        let suffix = format!(
            "{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        resource.db = backend;
        resource.table_name = format!("vsr_mutation_{suffix}");
        let audit_table = format!("vsr_audit_{suffix}");
        resource.audit.as_mut().unwrap().sink_table_name = audit_table.clone();
        let policy = PolicyFilterExpression::Match(PolicyFilter {
            field: "id".into(),
            operator: PolicyFilterOperator::Equals(PolicyComparisonValue::Source(
                PolicyValueSource::Claim("target_id".into()),
            )),
        });
        resource.policies.update = Some(policy.clone());
        resource.policies.delete = Some(policy);
        service.model.resources = vec![Arc::new(resource.clone())];
        let state = NativeServeState {
            pool: pool.clone(),
            authorization_runtime: AuthorizationRuntime::new(authz, pool.clone()),
            dynamic_service: Arc::new(service),
        };
        query(&format!("CREATE TABLE {} ({}, title TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)",resource.table_name,backend.primary_key_sql("id"))).execute(&pool).await.unwrap();
        let create_audit = format!(
            "CREATE TABLE {audit_table} ({}, event_kind TEXT NOT NULL, resource_name TEXT NOT NULL, record_id BIGINT NOT NULL, actor_user_id BIGINT, actor_roles_json TEXT NOT NULL, payload_json TEXT NOT NULL)",
            backend.primary_key_sql("id")
        );
        let result: Result<(), String> = async {
            query(&create_audit)
                .execute(&pool)
                .await
                .map_err(|error| error.to_string())?;
            let prepared = vsr_runtime::native_write::PreparedCreate {
                assignments: vec![
                    vsr_runtime::native_write::WriteAssignment {
                        field_name: "title".into(),
                        value: BoundValue::Text("old".into()),
                    },
                    vsr_runtime::native_write::WriteAssignment {
                        field_name: "created_at".into(),
                        value: BoundValue::Text("seed".into()),
                    },
                    vsr_runtime::native_write::WriteAssignment {
                        field_name: "updated_at".into(),
                        value: BoundValue::Text("seed".into()),
                    },
                ],
            };
            let id = vsr_runtime::native_insert::execute_insert(
                &resource,
                &prepared,
                &pool,
            )
            .await?
            .ok_or("ID required")?;
            let mut user = auth::UserContext {
                id: 7,
                roles: vec![],
                claims: std::collections::BTreeMap::from([("target_id".into(), json!(id + 1))]),
            };
            let assignments = || {
                vec![vsr_runtime::native_write::WriteAssignment {
                    field_name: "title".into(),
                    value: BoundValue::Text("new".into()),
                }]
            };
            let denied = super::execute_update_assignments(
                id,
                &user,
                &state,
                &resource,
                assignments(),
                Some("update".into()),
            )
            .await;
            if denied.status() != StatusCode::NOT_FOUND {
                return Err(format!("denied update: {}", denied.status()));
            }
            user.claims.insert("target_id".into(), json!(id));
            let updated = super::execute_update_assignments(
                id,
                &user,
                &state,
                &resource,
                assignments(),
                Some("action:rename".into()),
            )
            .await;
            if updated.status() != StatusCode::OK {
                return Err(format!("authorized update: {}", updated.status()));
            }
            let payload =
                query_scalar::<sqlx::Any, String>(&format!("SELECT payload_json FROM {audit_table}"))
                    .fetch_one(&pool)
                    .await
                    .map_err(|error| error.to_string())?;
            let payload: Value = serde_json::from_str(&payload).map_err(|error| error.to_string())?;
            if payload["before"]["title"] != "old" || payload["after"]["title"] != "new" {
                return Err("audit snapshots incorrect".into());
            }
            query(&format!("DROP TABLE {audit_table}"))
                .execute(&pool)
                .await
                .map_err(|error| error.to_string())?;
            let failed = super::execute_update_assignments(
                id,
                &user,
                &state,
                &resource,
                vec![vsr_runtime::native_write::WriteAssignment {
                    field_name: "title".into(),
                    value: BoundValue::Text("rollback".into()),
                }],
                Some("update".into()),
            )
            .await;
            if failed.status() != StatusCode::INTERNAL_SERVER_ERROR {
                return Err("missing audit sink must fail update".into());
            }
            let failed = super::delete_with_event(id, &user, &state, &resource, Some("delete")).await;
            if failed.status() != StatusCode::INTERNAL_SERVER_ERROR {
                return Err("missing audit sink must fail delete".into());
            }
            let title = query_scalar::<sqlx::Any, String>(&format!(
                "SELECT title FROM {} WHERE id = {}",
                resource.table_name,
                backend.placeholder(1)
            ))
            .bind(id)
            .fetch_one(&pool)
            .await
            .map_err(|error| error.to_string())?;
            if title != "new" {
                return Err("failed audit did not roll back resource mutation".into());
            }
            query(&create_audit)
                .execute(&pool)
                .await
                .map_err(|error| error.to_string())?;
            let deleted = super::delete_with_event(id, &user, &state, &resource, Some("delete")).await;
            if deleted.status() != StatusCode::OK {
                return Err(format!("authorized delete: {}", deleted.status()));
            }
            let count = query_scalar::<sqlx::Any, i64>(&format!(
                "SELECT COUNT(*) FROM {}",
                resource.table_name
            ))
            .fetch_one(&pool)
            .await
            .map_err(|error| error.to_string())?;
            if count != 0 {
                return Err("successful delete must remove row".into());
            }
            let count = query_scalar::<sqlx::Any, i64>(&format!("SELECT COUNT(*) FROM {audit_table}"))
                .fetch_one(&pool)
                .await
                .map_err(|error| error.to_string())?;
            if count != 1 {
                return Err("successful delete must write one event".into());
            }
            Ok(())
        }
        .await;
        let resource_cleanup = query(&format!("DROP TABLE {}", resource.table_name))
            .execute(&pool)
            .await;
        let audit_cleanup = query(&format!("DROP TABLE IF EXISTS {audit_table}"))
            .execute(&pool)
            .await;
        result.expect("native audited mutation and rollback should succeed");
        resource_cleanup.unwrap();
        audit_cleanup.unwrap();
    }

    #[actix_web::test]
    async fn native_serve_writes_audit_events_and_keeps_sink_read_only() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
        }
        let (dynamic_service, state) = build_test_state("audit_events_api.eon", false).await;

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;
        let user_token = issue_token(7, &["user"]);
        let admin_token = issue_token(1, &["admin"]);

        let create_request = test::TestRequest::post()
            .uri("/api/posts")
            .insert_header(("Authorization", format!("Bearer {}", user_token.as_str())))
            .set_json(json!({
                "title": "First title"
            }))
            .to_request();
        let create_response = test::call_service(&app, create_request).await;
        assert_eq!(create_response.status(), StatusCode::CREATED);

        let update_request = test::TestRequest::put()
            .uri("/api/posts/1")
            .insert_header(("Authorization", format!("Bearer {}", user_token.as_str())))
            .set_json(json!({
                "title": "Updated title"
            }))
            .to_request();
        let update_response = test::call_service(&app, update_request).await;
        assert_eq!(update_response.status(), StatusCode::OK);

        let delete_request = test::TestRequest::delete()
            .uri("/api/posts/1")
            .insert_header(("Authorization", format!("Bearer {}", user_token.as_str())))
            .to_request();
        let delete_response = test::call_service(&app, delete_request).await;
        assert_eq!(delete_response.status(), StatusCode::OK);

        let audit_rows = query(
            "SELECT event_kind, resource_name, actor_user_id, payload_json FROM audit_event ORDER BY id",
        )
        .fetch_all(&state.pool)
        .await
        .expect("audit rows should query");
        let event_kinds = audit_rows
            .iter()
            .map(|row| {
                row.try_get::<String, _>("event_kind")
                    .expect("event kind should decode")
            })
            .collect::<Vec<_>>();
        assert_eq!(event_kinds, vec!["create", "update", "delete"]);
        assert!(audit_rows.iter().all(|row| {
            row.try_get::<String, _>("resource_name")
                .map(|value| value == "Post")
                .unwrap_or(false)
        }));
        assert!(audit_rows.iter().all(|row| {
            row.try_get::<i64, _>("actor_user_id")
                .map(|value| value == 7)
                .unwrap_or(false)
        }));

        let update_payload: Value = serde_json::from_str(
            &audit_rows[1]
                .try_get::<String, _>("payload_json")
                .expect("update payload should decode"),
        )
        .expect("update payload should parse");
        assert_eq!(update_payload["before"]["title"], "First title");
        assert_eq!(update_payload["after"]["title"], "Updated title");

        let create_sink_request = test::TestRequest::post()
            .uri("/api/audit-events")
            .insert_header(("Authorization", format!("Bearer {}", admin_token.as_str())))
            .set_json(json!({
                "event_kind": "manual"
            }))
            .to_request();
        let create_sink_response = test::call_service(&app, create_sink_request).await;
        assert_eq!(
            create_sink_response.status(),
            StatusCode::METHOD_NOT_ALLOWED
        );

        let list_sink_request = test::TestRequest::get()
            .uri("/api/audit-events")
            .insert_header(("Authorization", format!("Bearer {}", admin_token.as_str())))
            .to_request();
        let list_sink_response = test::call_service(&app, list_sink_request).await;
        assert_eq!(list_sink_response.status(), StatusCode::OK);
        let list_sink_body: Value = test::read_body_json(list_sink_response).await;
        assert_eq!(list_sink_body["count"], 3);
    }

    #[actix_web::test]
    async fn native_serve_public_catalog_matches_generated_read_surface() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("public_catalog_api.eon", false).await;
        seed_public_catalog(&state.pool).await;

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;

        let list_request = test::TestRequest::get()
            .uri("/api/organization")
            .to_request();
        let list_response = test::call_service(&app, list_request).await;
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body: Value = test::read_body_json(list_response).await;
        assert_eq!(list_body["total"], 2);
        assert_eq!(list_body["items"][0]["name"], "Nordic Bridge Institute");

        let contains_request = test::TestRequest::get()
            .uri("/api/organization?filter_name_contains=BRIDGE")
            .to_request();
        let contains_response = test::call_service(&app, contains_request).await;
        let contains_status = contains_response.status();
        let contains_body_bytes = test::read_body(contains_response).await;
        assert_eq!(
            contains_status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(contains_body_bytes.as_ref())
        );
        let contains_body: Value = serde_json::from_slice(contains_body_bytes.as_ref())
            .expect("contains body should decode");
        assert_eq!(contains_body["total"], 1);
        assert_eq!(contains_body["items"][0]["country"], "Finland");

        let escaped_percent_request = test::TestRequest::get()
            .uri("/api/organization?filter_name_contains=%25")
            .to_request();
        let escaped_percent_response = test::call_service(&app, escaped_percent_request).await;
        assert_eq!(escaped_percent_response.status(), StatusCode::OK);
        let escaped_percent_body: Value = test::read_body_json(escaped_percent_response).await;
        assert_eq!(escaped_percent_body["total"], 0);

        let get_request = test::TestRequest::get()
            .uri("/api/organization/1")
            .to_request();
        let get_response = test::call_service(&app, get_request).await;
        assert_eq!(get_response.status(), StatusCode::OK);
        let get_body: Value = test::read_body_json(get_response).await;
        assert_eq!(get_body["name"], "Nordic Bridge Institute");

        let nested_request = test::TestRequest::get()
            .uri("/api/organization/1/interest?filter_summary_contains=THESIS")
            .to_request();
        let nested_response = test::call_service(&app, nested_request).await;
        assert_eq!(nested_response.status(), StatusCode::OK);
        let nested_body: Value = test::read_body_json(nested_response).await;
        assert_eq!(nested_body["total"], 1);
        assert_eq!(nested_body["items"][0]["title"], "AI Thesis Co-Creation");

        let create_request = test::TestRequest::post()
            .uri("/api/organization")
            .set_json(json!({
                "name": "Unauthorized Org",
                "country": "Sweden",
                "website_url": "https://unauthorized.example",
                "summary": "Should not be created anonymously"
            }))
            .to_request();
        let create_response = test::call_service(&app, create_request).await;
        assert_eq!(create_response.status(), StatusCode::UNAUTHORIZED);
    }

    #[actix_web::test]
    async fn native_serve_supports_filter_in_count_and_limit_zero() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("batched_list_api.eon", false).await;
        query(
            "INSERT INTO entry (category, score) VALUES
                ('news', 2),
                ('docs', 7),
                ('news', 11)",
        )
        .execute(&state.pool)
        .await
        .expect("seed rows should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;

        let filter_in_request = test::TestRequest::get()
            .uri("/api/entry?filter_score__in=2,7&sort=score")
            .to_request();
        let filter_in_response = test::call_service(&app, filter_in_request).await;
        assert_eq!(filter_in_response.status(), StatusCode::OK);
        let filter_in_body: Value = test::read_body_json(filter_in_response).await;
        assert_eq!(filter_in_body["total"], 2);
        assert_eq!(filter_in_body["count"], 2);
        assert_eq!(filter_in_body["items"][0]["score"], 2);
        assert_eq!(filter_in_body["items"][1]["score"], 7);

        let limit_zero_request = test::TestRequest::get()
            .uri("/api/entry?limit=0")
            .to_request();
        let limit_zero_response = test::call_service(&app, limit_zero_request).await;
        assert_eq!(limit_zero_response.status(), StatusCode::OK);
        let limit_zero_body: Value = test::read_body_json(limit_zero_response).await;
        assert_eq!(limit_zero_body["total"], 3);
        assert_eq!(limit_zero_body["count"], 0);
        assert_eq!(limit_zero_body["limit"], 0);
        assert_eq!(limit_zero_body["items"].as_array().map(Vec::len), Some(0));
        assert!(limit_zero_body["next_offset"].is_null());
        assert!(limit_zero_body["next_cursor"].is_null());

        let count_request = test::TestRequest::get()
            .uri("/api/entry/count?filter_score__in=2,7")
            .to_request();
        let count_response = test::call_service(&app, count_request).await;
        assert_eq!(count_response.status(), StatusCode::OK);
        let count_body: Value = test::read_body_json(count_response).await;
        assert_eq!(count_body["count"], 2);

        let too_many_request = test::TestRequest::get()
            .uri("/api/entry?filter_score__in=2,7,11")
            .to_request();
        let too_many_response = test::call_service(&app, too_many_request).await;
        assert_eq!(too_many_response.status(), StatusCode::BAD_REQUEST);

        let not_configured_request = test::TestRequest::get()
            .uri("/api/entry?filter_category__in=news,docs")
            .to_request();
        let not_configured_response = test::call_service(&app, not_configured_request).await;
        assert_eq!(not_configured_response.status(), StatusCode::BAD_REQUEST);
    }

    #[actix_web::test]
    async fn native_serve_auto_mounts_authorization_management_routes() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("authz_management_api.eon", false).await;

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;

        let request = test::TestRequest::get()
            .uri("/api/authz/runtime/assignments?user_id=1")
            .to_request();
        let response = test::call_service(&app, request).await;

        assert_ne!(response.status(), StatusCode::NOT_FOUND);
    }

    #[actix_web::test]
    async fn native_serve_roundtrips_json_fields_without_query_filters() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("json_fields_api.eon", false).await;
        query("INSERT INTO block_document (id, payload, attributes, blocks) VALUES (?, ?, ?, ?)")
            .bind(1_i64)
            .bind(r#"{"title":"Hello blocks","protected":false,"version":2}"#)
            .bind(r#"{"align":"wide","level":3}"#)
            .bind(r#"[{"name":"core/paragraph","attrs":{"dropCap":true}}]"#)
            .execute(&state.pool)
            .await
            .expect("json seed data should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;

        let list_request = test::TestRequest::get()
            .uri("/api/block_document")
            .to_request();
        let list_response = test::call_service(&app, list_request).await;
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body: Value = test::read_body_json(list_response).await;
        assert_eq!(list_body["total"], 1);
        assert_eq!(list_body["items"][0]["payload"]["title"], "Hello blocks");
        assert_eq!(list_body["items"][0]["attributes"]["level"], 3);
        assert_eq!(list_body["items"][0]["blocks"][0]["name"], "core/paragraph");

        let filter_request = test::TestRequest::get()
            .uri("/api/block_document?filter_payload=%7B%7D")
            .to_request();
        let filter_response = test::call_service(&app, filter_request).await;
        assert_eq!(filter_response.status(), StatusCode::BAD_REQUEST);
    }

    #[actix_web::test]
    async fn native_serve_roundtrips_typed_list_fields_without_query_filters() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("list_fields_api.eon", false).await;
        query("INSERT INTO entry (id, categories, tags, blocks) VALUES (?, ?, ?, ?)")
            .bind(1_i64)
            .bind("[1,2,3]")
            .bind(r#"["news","ai"]"#)
            .bind(r#"[{"name":"core/paragraph"}]"#)
            .execute(&state.pool)
            .await
            .expect("list seed data should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;

        let list_request = test::TestRequest::get().uri("/api/entry").to_request();
        let list_response = test::call_service(&app, list_request).await;
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body: Value = test::read_body_json(list_response).await;
        assert_eq!(list_body["items"][0]["categories"][0], 1);
        assert_eq!(list_body["items"][0]["tags"][1], "ai");
        assert_eq!(list_body["items"][0]["blocks"][0]["name"], "core/paragraph");

        let filter_request = test::TestRequest::get()
            .uri("/api/entry?filter_categories=1")
            .to_request();
        let filter_response = test::call_service(&app, filter_request).await;
        assert_eq!(filter_response.status(), StatusCode::BAD_REQUEST);
    }

    #[actix_web::test]
    async fn native_serve_roundtrips_boolean_fields_from_sqlite_integer_storage() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
        }
        let (dynamic_service, state) = build_test_state("mapped_api.eon", false).await;
        query("INSERT INTO post (id, title, published) VALUES (?, ?, ?)")
            .bind(1_i64)
            .bind("Seeded integer boolean")
            .bind(1_i64)
            .execute(&state.pool)
            .await
            .expect("bool seed data should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;
        let token = issue_token(1, &["user"]);

        let list_request = test::TestRequest::get().uri("/api/post").to_request();
        let list_response = test::call_service(&app, list_request).await;
        let list_status = list_response.status();
        let list_body = test::read_body(list_response).await;
        assert_eq!(
            list_status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&list_body)
        );
        let list_json: Value = serde_json::from_slice(&list_body).expect("list body should decode");
        assert_eq!(list_json["items"][0]["published"], Value::Bool(true));

        let create_request = test::TestRequest::post()
            .uri("/api/post")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "title": "Created boolean",
                "published": false
            }))
            .to_request();
        let create_response = test::call_service(&app, create_request).await;
        let created_location = create_response
            .headers()
            .get("Location")
            .and_then(|value| value.to_str().ok())
            .expect("create response should expose a location")
            .to_owned();
        let create_status = create_response.status();
        let create_body = test::read_body(create_response).await;
        assert_eq!(
            create_status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&create_body)
        );
        assert_eq!(created_location, "/api/post/2");
        let created_json: Value =
            serde_json::from_slice(&create_body).expect("create body should decode");
        assert_eq!(created_json["published"], Value::Bool(false));
    }

    #[actix_web::test]
    async fn native_serve_returns_location_without_body_when_create_succeeds_but_read_is_forbidden()
    {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
        }
        let (dynamic_service, state) = build_test_state("create_visibility_api.eon", false).await;

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;
        let token = issue_token(1, &["user"]);

        let create_request = test::TestRequest::post()
            .uri("/api/lead")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "title": "Restricted follow-up",
                "message": "Visible only to admins"
            }))
            .to_request();
        let create_response = test::call_service(&app, create_request).await;
        let created_location = create_response
            .headers()
            .get("Location")
            .and_then(|value| value.to_str().ok())
            .expect("create response should expose a location")
            .to_owned();
        let create_status = create_response.status();
        let create_body = test::read_body(create_response).await;
        assert_eq!(
            create_status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&create_body)
        );
        assert!(
            create_body.is_empty(),
            "restricted creates should omit the body"
        );
        assert_eq!(created_location, "/api/lead/1");

        let stored_count = query_scalar::<sqlx::Any, i64>("SELECT COUNT(*) FROM lead")
            .fetch_one(&state.pool)
            .await
            .expect("lead count should query");
        assert_eq!(stored_count, 1);
    }

    #[actix_web::test]
    async fn native_serve_roundtrips_typed_object_fields_without_query_filters() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
        }
        let (dynamic_service, state) = build_test_state("object_fields_api.eon", false).await;
        query("INSERT INTO entry (id, title, settings) VALUES (?, ?, ?)")
            .bind(1_i64)
            .bind(r#"{"raw":"Hello world","rendered":"<p>Hello world</p>"}"#)
            .bind(r#"{"featured":true,"categories":[1,2],"seo":{"slug":"hello-world"}}"#)
            .execute(&state.pool)
            .await
            .expect("object seed data should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;
        let token = issue_token(1, &["user"]);

        let list_request = test::TestRequest::get().uri("/api/entry").to_request();
        let list_response = test::call_service(&app, list_request).await;
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body: Value = test::read_body_json(list_response).await;
        assert_eq!(list_body["items"][0]["title"]["raw"], "Hello world");
        assert_eq!(
            list_body["items"][0]["settings"]["seo"]["slug"],
            "hello-world"
        );

        let create_request = test::TestRequest::post()
            .uri("/api/entry")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "title": {
                    "raw": "Typed object title",
                    "rendered": "<p>Typed object title</p>"
                },
                "settings": {
                    "featured": false,
                    "categories": [5, 8],
                    "seo": {
                        "slug": "typed-object-title"
                    }
                }
            }))
            .to_request();
        let create_response = test::call_service(&app, create_request).await;
        assert_eq!(create_response.status(), StatusCode::CREATED);
        let create_body: Value = test::read_body_json(create_response).await;
        assert_eq!(
            create_body["title"]["rendered"],
            "<p>Typed object title</p>"
        );
        assert_eq!(create_body["settings"]["categories"][1], 8);

        let invalid_request = test::TestRequest::post()
            .uri("/api/entry")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "title": {
                    "raw": "no"
                }
            }))
            .to_request();
        let invalid_response = test::call_service(&app, invalid_request).await;
        assert_eq!(invalid_response.status(), StatusCode::BAD_REQUEST);
        let invalid_body: Value = test::read_body_json(invalid_response).await;
        assert_eq!(invalid_body["code"], "validation_error");
        assert_eq!(invalid_body["field"], "title.raw");

        let filter_request = test::TestRequest::get()
            .uri("/api/entry?filter_title=%7B%7D")
            .to_request();
        let filter_response = test::call_service(&app, filter_request).await;
        assert_eq!(filter_response.status(), StatusCode::BAD_REQUEST);
    }

    #[actix_web::test]
    async fn native_serve_applies_text_transforms_on_create_and_update() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
        }
        let (dynamic_service, state) = build_test_state("field_transforms_api.eon", false).await;
        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;
        let token = issue_token(1, &["user"]);

        let create_request = test::TestRequest::post()
            .uri("/api/posts")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "slug": "  Hello,   World!  ",
                "status": " DRAFT ",
                "title": {
                    "raw": "  Hello   world \n again  ",
                    "rendered": "  <p>Hello world</p>  "
                }
            }))
            .to_request();
        let create_response = test::call_service(&app, create_request).await;
        assert_eq!(create_response.status(), StatusCode::CREATED);
        let created: Value = test::read_body_json(create_response).await;
        assert_eq!(created["slug"], "hello-world");
        assert_eq!(created["status"], "draft");
        assert_eq!(created["title"]["raw"], "Hello world again");
        assert_eq!(created["title"]["rendered"], "<p>Hello world</p>");

        let update_request = test::TestRequest::put()
            .uri("/api/posts/1")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "slug": "  Next__Post!!!  ",
                "status": " PUBLISHED ",
                "title": {
                    "raw": "  Updated   title\t\tagain  ",
                    "rendered": "  <p>Updated title</p>  "
                }
            }))
            .to_request();
        let update_response = test::call_service(&app, update_request).await;
        let update_status = update_response.status();
        let update_body = test::read_body(update_response).await;
        assert_eq!(
            update_status,
            StatusCode::OK,
            "update failed: {}",
            String::from_utf8_lossy(&update_body)
        );

        let get_request = test::TestRequest::get().uri("/api/posts/1").to_request();
        let get_response = test::call_service(&app, get_request).await;
        assert_eq!(get_response.status(), StatusCode::OK);
        let updated: Value = test::read_body_json(get_response).await;
        assert_eq!(updated["slug"], "next-post");
        assert_eq!(updated["status"], "published");
        assert_eq!(updated["title"]["raw"], "Updated title again");
        assert_eq!(updated["title"]["rendered"], "<p>Updated title</p>");
    }

    #[actix_web::test]
    async fn native_serve_lists_many_to_many_routes_via_join_resources() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("many_to_many_api.eon", false).await;
        query("INSERT INTO post (id, title) VALUES (?, ?), (?, ?)")
            .bind(1_i64)
            .bind("First")
            .bind(2_i64)
            .bind("Second")
            .execute(&state.pool)
            .await
            .expect("posts should insert");
        query("INSERT INTO tag (id, name) VALUES (?, ?), (?, ?), (?, ?)")
            .bind(1_i64)
            .bind("alpha")
            .bind(2_i64)
            .bind("beta")
            .bind(3_i64)
            .bind("gamma")
            .execute(&state.pool)
            .await
            .expect("tags should insert");
        query("INSERT INTO post_tag (post_id, tag_id) VALUES (?, ?), (?, ?), (?, ?)")
            .bind(1_i64)
            .bind(1_i64)
            .bind(1_i64)
            .bind(2_i64)
            .bind(2_i64)
            .bind(3_i64)
            .execute(&state.pool)
            .await
            .expect("join rows should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;

        let list_request = test::TestRequest::get()
            .uri("/api/posts/1/tags?sort=name")
            .to_request();
        let list_response = test::call_service(&app, list_request).await;
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body: Value = test::read_body_json(list_response).await;
        assert_eq!(list_body["total"], 2);
        assert_eq!(list_body["items"][0]["name"], "alpha");
        assert_eq!(list_body["items"][1]["name"], "beta");

        let filtered_request = test::TestRequest::get()
            .uri("/api/posts/1/tags?filter_name=beta")
            .to_request();
        let filtered_response = test::call_service(&app, filtered_request).await;
        assert_eq!(filtered_response.status(), StatusCode::OK);
        let filtered_body: Value = test::read_body_json(filtered_response).await;
        assert_eq!(filtered_body["total"], 1);
        assert_eq!(filtered_body["items"][0]["name"], "beta");
    }

    #[actix_web::test]
    async fn native_serve_uses_api_aliases_for_routes_payloads_and_queries() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
        }
        let (dynamic_service, state) = build_test_state("api_name_alias_api.eon", false).await;
        query("INSERT INTO blog_post (id, title_text, author_id, created_at) VALUES (?, ?, ?, ?)")
            .bind(1_i64)
            .bind("Alpha")
            .bind(7_i64)
            .bind("2026-03-26T10:00:00Z")
            .execute(&state.pool)
            .await
            .expect("first aliased post should insert");
        query("INSERT INTO blog_post (id, title_text, author_id, created_at) VALUES (?, ?, ?, ?)")
            .bind(2_i64)
            .bind("Beta")
            .bind(9_i64)
            .bind("2026-03-26T11:00:00Z")
            .execute(&state.pool)
            .await
            .expect("second aliased post should insert");
        query("INSERT INTO comment_row (id, body_text, post_id) VALUES (?, ?, ?)")
            .bind(1_i64)
            .bind("First comment")
            .bind(1_i64)
            .execute(&state.pool)
            .await
            .expect("aliased comment should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;
        let token = issue_token(1, &["user"]);

        let create_request = test::TestRequest::post()
            .uri("/api/posts")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "title": "Gamma",
                "author": 7,
                "createdAt": "2026-03-26T12:00:00Z"
            }))
            .to_request();
        let create_response = test::call_service(&app, create_request).await;
        assert_eq!(create_response.status(), StatusCode::CREATED);
        let create_body: Value = test::read_body_json(create_response).await;
        assert_eq!(create_body["title"], "Gamma");
        assert_eq!(create_body["author"], 7);
        assert!(create_body.get("title_text").is_none());

        let list_request = test::TestRequest::get()
            .uri("/api/posts?filter_author=7&sort=title&limit=1")
            .to_request();
        let list_response = test::call_service(&app, list_request).await;
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body: Value = test::read_body_json(list_response).await;
        assert_eq!(list_body["total"], 2);
        assert_eq!(list_body["items"][0]["title"], "Alpha");
        let next_cursor = list_body["next_cursor"]
            .as_str()
            .expect("next cursor should exist")
            .to_owned();

        let cursor_request = test::TestRequest::get()
            .uri(format!("/api/posts?filter_author=7&limit=1&cursor={next_cursor}").as_str())
            .to_request();
        let cursor_response = test::call_service(&app, cursor_request).await;
        assert_eq!(cursor_response.status(), StatusCode::OK);
        let cursor_body: Value = test::read_body_json(cursor_response).await;
        assert_eq!(cursor_body["items"][0]["title"], "Gamma");

        let nested_request = test::TestRequest::get()
            .uri("/api/posts/1/comments")
            .to_request();
        let nested_response = test::call_service(&app, nested_request).await;
        assert_eq!(nested_response.status(), StatusCode::OK);
        let nested_body: Value = test::read_body_json(nested_response).await;
        assert_eq!(nested_body["items"][0]["body"], "First comment");
        assert_eq!(nested_body["items"][0]["post"], 1);
    }

    #[actix_web::test]
    async fn native_serve_applies_resource_api_field_projections() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
        }
        let (dynamic_service, state) = build_test_state("api_projection_api.eon", false).await;
        query(
            "INSERT INTO blog_post (id, title_text, author_id, team_id, draft_body, internal_note) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(1_i64)
        .bind("Alpha")
        .bind(7_i64)
        .bind(3_i64)
        .bind("secret draft")
        .bind("internal only")
        .execute(&state.pool)
        .await
        .expect("projected post should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;
        let token = issue_token(1, &["user"]);

        let create_request = test::TestRequest::post()
            .uri("/api/posts")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "title": "Gamma",
                "author": 7,
                "team_id": 3
            }))
            .to_request();
        let create_response = test::call_service(&app, create_request).await;
        let create_status = create_response.status();
        let create_body = test::read_body(create_response).await;
        assert_eq!(
            create_status,
            StatusCode::CREATED,
            "create failed: {}",
            String::from_utf8_lossy(&create_body)
        );
        let create_body: Value =
            serde_json::from_slice(&create_body).expect("create response should be valid json");
        assert_eq!(create_body["title"], "Gamma");
        assert_eq!(create_body["author"], 7);
        assert!(create_body.get("team_id").is_none());
        assert!(create_body.get("title_text").is_none());
        assert!(create_body.get("draft_body").is_none());
        assert!(create_body.get("internal_note").is_none());
        let created_id = create_body["id"]
            .as_i64()
            .expect("created id should be an integer");

        let update_request = test::TestRequest::put()
            .uri(format!("/api/posts/{created_id}").as_str())
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "title": "Gamma Revised",
                "author": 7,
                "team_id": 9
            }))
            .to_request();
        let update_response = test::call_service(&app, update_request).await;
        let update_status = update_response.status();
        let update_body = test::read_body(update_response).await;
        assert_eq!(
            update_status,
            StatusCode::OK,
            "update failed: {}",
            String::from_utf8_lossy(&update_body)
        );

        let stored_row = query("SELECT title_text, team_id FROM blog_post WHERE id = ?")
            .bind(created_id)
            .fetch_one(&state.pool)
            .await
            .expect("created row should persist");
        assert_eq!(stored_row.get::<String, _>(0), "Gamma Revised");
        assert_eq!(stored_row.get::<i64, _>(1), 9);

        let item_request = test::TestRequest::get()
            .uri(format!("/api/posts/{created_id}").as_str())
            .to_request();
        let item_response = test::call_service(&app, item_request).await;
        assert_eq!(item_response.status(), StatusCode::OK);
        let item_body: Value = test::read_body_json(item_response).await;
        assert_eq!(item_body["title"], "Gamma Revised");
        assert_eq!(item_body["author"], 7);
        assert!(item_body.get("team_id").is_none());
        assert!(item_body.get("title_text").is_none());
        assert!(item_body.get("draft_body").is_none());
        assert!(item_body.get("internal_note").is_none());

        let list_request = test::TestRequest::get()
            .uri("/api/posts?filter_author=7&sort=title")
            .to_request();
        let list_response = test::call_service(&app, list_request).await;
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body: Value = test::read_body_json(list_response).await;
        assert_eq!(list_body["total"], 2);
        assert_eq!(list_body["items"][0]["title"], "Alpha");
        assert_eq!(list_body["items"][1]["title"], "Gamma Revised");
        assert!(list_body["items"][0].get("draft_body").is_none());
        assert!(list_body["items"][0].get("internal_note").is_none());
    }

    #[actix_web::test]
    async fn native_serve_serializes_computed_api_fields() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
        }
        let (dynamic_service, state) = build_test_state("api_computed_fields_api.eon", false).await;
        query("INSERT INTO post (id, slug, title, summary) VALUES (?, ?, ?, ?)")
            .bind(1_i64)
            .bind("alpha")
            .bind("Alpha")
            .bind("Intro")
            .execute(&state.pool)
            .await
            .expect("seed row should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;
        let token = issue_token(1, &["user"]);

        let get_request = test::TestRequest::get().uri("/api/posts/1").to_request();
        let get_response = test::call_service(&app, get_request).await;
        assert_eq!(get_response.status(), StatusCode::OK);
        let get_body: Value = test::read_body_json(get_response).await;
        assert_eq!(get_body["permalink"], "/posts/alpha");
        assert_eq!(get_body["preview"], "alpha:Intro");

        let create_request = test::TestRequest::post()
            .uri("/api/posts")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "slug": "beta",
                "title": "Beta"
            }))
            .to_request();
        let create_response = test::call_service(&app, create_request).await;
        assert_eq!(create_response.status(), StatusCode::CREATED);
        let create_body: Value = test::read_body_json(create_response).await;
        assert_eq!(create_body["permalink"], "/posts/beta");
        assert!(create_body["preview"].is_null());

        let compact_request = test::TestRequest::get()
            .uri("/api/posts?context=compact")
            .to_request();
        let compact_response = test::call_service(&app, compact_request).await;
        assert_eq!(compact_response.status(), StatusCode::OK);
        let compact_body: Value = test::read_body_json(compact_response).await;
        assert_eq!(compact_body["items"][0]["id"], 1);
        assert_eq!(compact_body["items"][0]["permalink"], "/posts/alpha");
        assert!(compact_body["items"][0].get("title").is_none());
    }

    #[actix_web::test]
    async fn native_serve_applies_response_contexts_over_projected_fields() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
        }
        let (dynamic_service, state) = build_test_state("api_contexts_api.eon", false).await;
        query("INSERT INTO blog_post (id, title_text, author_id, draft_body) VALUES (?, ?, ?, ?)")
            .bind(1_i64)
            .bind("Alpha")
            .bind(7_i64)
            .bind("secret alpha")
            .execute(&state.pool)
            .await
            .expect("seed row should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;
        let token = issue_token(1, &["user"]);

        let item_request = test::TestRequest::get().uri("/api/posts/1").to_request();
        let item_response = test::call_service(&app, item_request).await;
        assert_eq!(item_response.status(), StatusCode::OK);
        let item_body: Value = test::read_body_json(item_response).await;
        assert_eq!(item_body["title"], "Alpha");
        assert!(item_body.get("secret").is_none());

        let edit_request = test::TestRequest::get()
            .uri("/api/posts/1?context=edit")
            .to_request();
        let edit_response = test::call_service(&app, edit_request).await;
        assert_eq!(edit_response.status(), StatusCode::OK);
        let edit_body: Value = test::read_body_json(edit_response).await;
        assert_eq!(edit_body["secret"], "secret alpha");

        let list_request = test::TestRequest::get()
            .uri("/api/posts?sort=title")
            .to_request();
        let list_response = test::call_service(&app, list_request).await;
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body: Value = test::read_body_json(list_response).await;
        assert_eq!(list_body["items"][0]["title"], "Alpha");
        assert!(list_body["items"][0].get("secret").is_none());

        let create_request = test::TestRequest::post()
            .uri("/api/posts?context=edit")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "title": "Beta",
                "author": 9,
                "secret": "secret beta"
            }))
            .to_request();
        let create_response = test::call_service(&app, create_request).await;
        assert_eq!(create_response.status(), StatusCode::CREATED);
        let create_body: Value = test::read_body_json(create_response).await;
        assert_eq!(create_body["secret"], "secret beta");

        let invalid_request = test::TestRequest::get()
            .uri("/api/posts/1?context=unknown")
            .to_request();
        let invalid_response = test::call_service(&app, invalid_request).await;
        assert_eq!(invalid_response.status(), StatusCode::BAD_REQUEST);
    }

    #[actix_web::test]
    async fn native_serve_enum_fields_validate_and_filter_exactly() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
        }
        let (dynamic_service, state) = build_test_state("enum_fields_api.eon", false).await;
        query("INSERT INTO blog_post (id, title, status, workflow) VALUES (?, ?, ?, ?)")
            .bind(1_i64)
            .bind("Alpha")
            .bind("published")
            .bind(r#"{"current":"published","previous":"draft"}"#)
            .execute(&state.pool)
            .await
            .expect("enum seed data should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;
        let token = issue_token(1, &["user"]);

        let list_request = test::TestRequest::get()
            .uri("/api/posts?filter_status=published")
            .to_request();
        let list_response = test::call_service(&app, list_request).await;
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body: Value = test::read_body_json(list_response).await;
        assert_eq!(list_body["items"][0]["status"], "published");
        assert_eq!(list_body["items"][0]["workflow"]["current"], "published");

        let invalid_filter_request = test::TestRequest::get()
            .uri("/api/posts?filter_status=invalid")
            .to_request();
        let invalid_filter_response = test::call_service(&app, invalid_filter_request).await;
        assert_eq!(invalid_filter_response.status(), StatusCode::BAD_REQUEST);

        let contains_request = test::TestRequest::get()
            .uri("/api/posts?filter_status_contains=pub")
            .to_request();
        let contains_response = test::call_service(&app, contains_request).await;
        assert_eq!(contains_response.status(), StatusCode::BAD_REQUEST);

        let create_request = test::TestRequest::post()
            .uri("/api/posts")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "title": "Beta",
                "status": "draft",
                "workflow": {
                    "current": "draft"
                }
            }))
            .to_request();
        let create_response = test::call_service(&app, create_request).await;
        assert_eq!(create_response.status(), StatusCode::CREATED);
        let create_body: Value = test::read_body_json(create_response).await;
        assert_eq!(create_body["status"], "draft");

        let invalid_create_request = test::TestRequest::post()
            .uri("/api/posts")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "title": "Gamma",
                "status": "wrong"
            }))
            .to_request();
        let invalid_create_response = test::call_service(&app, invalid_create_request).await;
        assert_eq!(invalid_create_response.status(), StatusCode::BAD_REQUEST);
        let invalid_create_body: Value = test::read_body_json(invalid_create_response).await;
        assert_eq!(invalid_create_body["code"], "validation_error");
        assert_eq!(invalid_create_body["field"], "status");

        let invalid_nested_request = test::TestRequest::post()
            .uri("/api/posts")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "title": "Delta",
                "status": "draft",
                "workflow": {
                    "current": "wrong"
                }
            }))
            .to_request();
        let invalid_nested_response = test::call_service(&app, invalid_nested_request).await;
        assert_eq!(invalid_nested_response.status(), StatusCode::BAD_REQUEST);
        let invalid_nested_body: Value = test::read_body_json(invalid_nested_response).await;
        assert_eq!(invalid_nested_body["code"], "validation_error");
        assert_eq!(invalid_nested_body["field"], "workflow.current");
    }

    #[actix_web::test]
    async fn parse_json_value_enforces_json_field_shapes() {
        let json_field = DynamicField {
            name: "payload".to_owned(),
            api_name: "payload".to_owned(),
            expose_in_api: true,
            enum_values: None,
            transforms: Vec::new(),
            kind: FieldKind::Json,
            list_item_kind: None,
            object_fields: None,
            optional: false,
            generated: GeneratedValue::None,
            validation: compiler::FieldValidation::default(),
            supports_exact_filters: false,
            supports_sort: false,
            supports_range_filters: false,
        };
        let object_field = DynamicField {
            name: "attributes".to_owned(),
            api_name: "attributes".to_owned(),
            expose_in_api: true,
            enum_values: None,
            transforms: Vec::new(),
            kind: FieldKind::JsonObject,
            list_item_kind: None,
            object_fields: None,
            optional: false,
            generated: GeneratedValue::None,
            validation: compiler::FieldValidation::default(),
            supports_exact_filters: false,
            supports_sort: false,
            supports_range_filters: false,
        };
        let array_field = DynamicField {
            name: "blocks".to_owned(),
            api_name: "blocks".to_owned(),
            expose_in_api: true,
            enum_values: None,
            transforms: Vec::new(),
            kind: FieldKind::JsonArray,
            list_item_kind: None,
            object_fields: None,
            optional: true,
            generated: GeneratedValue::None,
            validation: compiler::FieldValidation::default(),
            supports_exact_filters: false,
            supports_sort: false,
            supports_range_filters: false,
        };

        assert_eq!(
            parse_json_value(&json_field, &json!({"title": "Hello"})).expect("json should parse"),
            BoundValue::Text(r#"{"title":"Hello"}"#.to_owned())
        );
        assert_eq!(
            parse_json_value(&object_field, &json!({"align": "wide"}))
                .expect("object json should parse"),
            BoundValue::Text(r#"{"align":"wide"}"#.to_owned())
        );
        assert_eq!(
            parse_json_value(&array_field, &json!(["core/paragraph"]))
                .expect("array json should parse"),
            BoundValue::Text(r#"["core/paragraph"]"#.to_owned())
        );
        assert!(parse_json_value(&object_field, &json!(["wrong"])).is_err());
        assert!(parse_json_value(&array_field, &json!({"wrong": true})).is_err());
    }

    #[actix_web::test]
    async fn parse_json_value_enforces_typed_list_item_shapes() {
        let list_field = DynamicField {
            name: "categories".to_owned(),
            api_name: "categories".to_owned(),
            expose_in_api: true,
            enum_values: None,
            transforms: Vec::new(),
            kind: FieldKind::List,
            list_item_kind: Some(FieldKind::Integer),
            object_fields: None,
            optional: false,
            generated: GeneratedValue::None,
            validation: compiler::FieldValidation::default(),
            supports_exact_filters: false,
            supports_sort: false,
            supports_range_filters: false,
        };
        let block_list_field = DynamicField {
            name: "blocks".to_owned(),
            api_name: "blocks".to_owned(),
            expose_in_api: true,
            enum_values: None,
            transforms: Vec::new(),
            kind: FieldKind::List,
            list_item_kind: Some(FieldKind::JsonObject),
            object_fields: None,
            optional: true,
            generated: GeneratedValue::None,
            validation: compiler::FieldValidation::default(),
            supports_exact_filters: false,
            supports_sort: false,
            supports_range_filters: false,
        };

        assert_eq!(
            parse_json_value(&list_field, &json!([1, 2, 3])).expect("list should parse"),
            BoundValue::Text("[1,2,3]".to_owned())
        );
        assert_eq!(
            parse_json_value(&block_list_field, &json!([{"name": "core/paragraph"}]))
                .expect("json object list should parse"),
            BoundValue::Text(r#"[{"name":"core/paragraph"}]"#.to_owned())
        );
        assert!(parse_json_value(&list_field, &json!(["wrong"])).is_err());
        assert!(parse_json_value(&block_list_field, &json!([1, 2])).is_err());
    }

    #[actix_web::test]
    async fn parse_json_value_enforces_typed_object_shapes() {
        let object_field = DynamicField {
            name: "title".to_owned(),
            api_name: "title".to_owned(),
            expose_in_api: true,
            enum_values: None,
            transforms: Vec::new(),
            kind: FieldKind::JsonObject,
            list_item_kind: None,
            object_fields: Some(vec![
                DynamicField {
                    name: "raw".to_owned(),
                    api_name: "raw".to_owned(),
                    expose_in_api: true,
                    enum_values: None,
                    transforms: Vec::new(),
                    kind: FieldKind::Text,
                    list_item_kind: None,
                    object_fields: None,
                    optional: false,
                    generated: GeneratedValue::None,
                    validation: compiler::FieldValidation {
                        length: Some(compiler::LengthValidation {
                            min: Some(3),
                            ..compiler::LengthValidation::default()
                        }),
                        ..compiler::FieldValidation::default()
                    },
                    supports_exact_filters: false,
                    supports_sort: false,
                    supports_range_filters: false,
                },
                DynamicField {
                    name: "rendered".to_owned(),
                    api_name: "rendered".to_owned(),
                    expose_in_api: true,
                    enum_values: None,
                    transforms: Vec::new(),
                    kind: FieldKind::Text,
                    list_item_kind: None,
                    object_fields: None,
                    optional: true,
                    generated: GeneratedValue::None,
                    validation: compiler::FieldValidation::default(),
                    supports_exact_filters: false,
                    supports_sort: false,
                    supports_range_filters: false,
                },
            ]),
            optional: false,
            generated: GeneratedValue::None,
            validation: compiler::FieldValidation::default(),
            supports_exact_filters: false,
            supports_sort: false,
            supports_range_filters: false,
        };

        assert_eq!(
            parse_json_value(
                &object_field,
                &json!({
                    "raw": "Typed object title",
                    "rendered": "<p>Typed object title</p>"
                })
            )
            .expect("typed object should parse"),
            BoundValue::Text(
                r#"{"raw":"Typed object title","rendered":"<p>Typed object title</p>"}"#.to_owned()
            )
        );

        let too_short = parse_json_value(&object_field, &json!({ "raw": "no" }))
            .expect_err("nested validation should fail");
        assert_eq!(too_short.field, "title.raw");

        let unknown = parse_json_value(
            &object_field,
            &json!({
                "raw": "valid title",
                "extra": true
            }),
        )
        .expect_err("unknown nested fields should fail");
        assert_eq!(unknown.field, "title.extra");
    }

    #[actix_web::test]
    async fn parse_json_value_applies_declared_text_transforms() {
        let text_field = DynamicField {
            name: "slug".to_owned(),
            api_name: "slug".to_owned(),
            expose_in_api: true,
            enum_values: None,
            transforms: vec![compiler::FieldTransform::Slugify],
            kind: FieldKind::Text,
            list_item_kind: None,
            object_fields: None,
            optional: false,
            generated: GeneratedValue::None,
            validation: compiler::FieldValidation::default(),
            supports_exact_filters: true,
            supports_sort: true,
            supports_range_filters: false,
        };
        let enum_field = DynamicField {
            name: "status".to_owned(),
            api_name: "status".to_owned(),
            expose_in_api: true,
            enum_values: Some(vec!["draft".to_owned(), "published".to_owned()]),
            transforms: vec![
                compiler::FieldTransform::Trim,
                compiler::FieldTransform::Lowercase,
            ],
            kind: FieldKind::Text,
            list_item_kind: None,
            object_fields: None,
            optional: false,
            generated: GeneratedValue::None,
            validation: compiler::FieldValidation::default(),
            supports_exact_filters: true,
            supports_sort: true,
            supports_range_filters: false,
        };
        let object_field = DynamicField {
            name: "title".to_owned(),
            api_name: "title".to_owned(),
            expose_in_api: true,
            enum_values: None,
            transforms: Vec::new(),
            kind: FieldKind::JsonObject,
            list_item_kind: None,
            object_fields: Some(vec![
                DynamicField {
                    name: "raw".to_owned(),
                    api_name: "raw".to_owned(),
                    expose_in_api: true,
                    enum_values: None,
                    transforms: vec![compiler::FieldTransform::CollapseWhitespace],
                    kind: FieldKind::Text,
                    list_item_kind: None,
                    object_fields: None,
                    optional: false,
                    generated: GeneratedValue::None,
                    validation: compiler::FieldValidation::default(),
                    supports_exact_filters: false,
                    supports_sort: false,
                    supports_range_filters: false,
                },
                DynamicField {
                    name: "rendered".to_owned(),
                    api_name: "rendered".to_owned(),
                    expose_in_api: true,
                    enum_values: None,
                    transforms: vec![compiler::FieldTransform::Trim],
                    kind: FieldKind::Text,
                    list_item_kind: None,
                    object_fields: None,
                    optional: true,
                    generated: GeneratedValue::None,
                    validation: compiler::FieldValidation::default(),
                    supports_exact_filters: false,
                    supports_sort: false,
                    supports_range_filters: false,
                },
            ]),
            optional: false,
            generated: GeneratedValue::None,
            validation: compiler::FieldValidation::default(),
            supports_exact_filters: false,
            supports_sort: false,
            supports_range_filters: false,
        };

        assert_eq!(
            parse_json_value(&text_field, &json!("  Hello,   World!  "))
                .expect("text field should normalize"),
            BoundValue::Text("hello-world".to_owned())
        );
        assert_eq!(
            parse_json_value(&enum_field, &json!(" DRAFT ")).expect("enum field should normalize"),
            BoundValue::Text("draft".to_owned())
        );
        assert_eq!(
            parse_json_value(
                &object_field,
                &json!({
                    "raw": "  Hello   world \n again  ",
                    "rendered": "  <p>Hello world</p>  "
                })
            )
            .expect("nested object field should normalize"),
            BoundValue::Text(
                r#"{"raw":"Hello world again","rendered":"<p>Hello world</p>"}"#.to_owned()
            )
        );
    }

    #[actix_web::test]
    async fn native_serve_applies_resource_actions() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }

        let (dynamic_service, state) = build_test_state("resource_actions_api.eon", false).await;
        query("INSERT INTO post (id, title, slug, status) VALUES (1, 'Draft', 'draft', 'draft')")
            .execute(&state.pool)
            .await
            .expect("seed row should insert");

        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;
        let token = issue_token(1, &["editor"]);

        let action_request = test::TestRequest::post()
            .uri("/api/posts/1/go-live")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .to_request();
        let action_response = test::call_service(&app, action_request).await;
        assert_eq!(action_response.status(), StatusCode::OK);
        assert!(test::read_body(action_response).await.is_empty());

        let rename_request = test::TestRequest::post()
            .uri("/api/posts/1/rename")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "newTitle": "Fresh Launch",
                "newSlug": " Fresh   Launch! ",
                "newStatus": " REVIEW "
            }))
            .to_request();
        let rename_response = test::call_service(&app, rename_request).await;
        assert_eq!(rename_response.status(), StatusCode::OK);
        assert!(test::read_body(rename_response).await.is_empty());

        let invalid_rename_request = test::TestRequest::post()
            .uri("/api/posts/1/rename")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .set_json(json!({
                "newTitle": "bad",
                "newSlug": "still-valid",
                "newStatus": "draft"
            }))
            .to_request();
        let invalid_rename_response = test::call_service(&app, invalid_rename_request).await;
        assert_eq!(invalid_rename_response.status(), StatusCode::BAD_REQUEST);
        let invalid_rename_body: Value = test::read_body_json(invalid_rename_response).await;
        assert_eq!(invalid_rename_body["code"], "validation_error");
        assert_eq!(invalid_rename_body["field"], "newTitle");

        let get_request = test::TestRequest::get().uri("/api/posts/1").to_request();
        let get_response = test::call_service(&app, get_request).await;
        assert_eq!(get_response.status(), StatusCode::OK);
        let get_body: Value = test::read_body_json(get_response).await;
        assert_eq!(get_body["title"], "Fresh Launch");
        assert_eq!(get_body["slug"], "fresh-launch");
        assert_eq!(get_body["status"], "review");

        let purge_request = test::TestRequest::post()
            .uri("/api/posts/1/purge")
            .insert_header(("Authorization", format!("Bearer {}", token.as_str())))
            .to_request();
        let purge_response = test::call_service(&app, purge_request).await;
        assert_eq!(purge_response.status(), StatusCode::OK);

        let missing_request = test::TestRequest::get().uri("/api/posts/1").to_request();
        let missing_response = test::call_service(&app, missing_request).await;
        assert_eq!(missing_response.status(), StatusCode::NOT_FOUND);
    }

    #[actix_web::test]
    async fn native_serve_preserves_docs_openapi_and_static_mounts() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (dynamic_service, state) = build_test_state("static_site_api.eon", false).await;
        query("INSERT INTO page (id, title) VALUES (1, 'Landing page copy')")
            .execute(&state.pool)
            .await
            .expect("page seed should insert");

        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(dynamic_service.clone()))
                .app_data(web::Data::new(state.clone()))
                .route(
                    "/openapi.json",
                    web::get().to({
                        let openapi_json = dynamic_service.openapi_json.clone();
                        move || {
                            let openapi_json = openapi_json.clone();
                            async move {
                                HttpResponse::Ok()
                                    .content_type("application/json")
                                    .body(openapi_json.as_ref().clone())
                            }
                        }
                    }),
                )
                .route(
                    "/docs",
                    web::get().to({
                        let docs_html = dynamic_service.docs_html.clone();
                        move || {
                            let docs_html = docs_html.clone();
                            async move {
                                HttpResponse::Ok()
                                    .content_type("text/html; charset=utf-8")
                                    .body(docs_html.as_ref().clone())
                            }
                        }
                    }),
                )
                .service(build_api_scope(dynamic_service.clone(), state.clone()))
                .configure({
                    let static_mounts = dynamic_service.static_mounts.clone();
                    let runtime = dynamic_service.runtime.clone();
                    move |cfg| {
                        configure_static_mounts_with_runtime(
                            cfg,
                            static_mounts.as_slice(),
                            &runtime,
                        );
                    }
                }),
        )
        .await;

        let root_request = test::TestRequest::get().uri("/").to_request();
        let root_response = test::call_service(&app, root_request).await;
        assert_eq!(root_response.status(), StatusCode::OK);
        assert_eq!(
            root_response
                .headers()
                .get("cache-control")
                .expect("cache header should exist"),
            "no-store"
        );
        let root_body = test::read_body(root_response).await;
        assert!(String::from_utf8_lossy(&root_body).contains("Static Fixture"));

        let spa_request = test::TestRequest::get()
            .uri("/dashboard")
            .insert_header(("Accept", "text/html"))
            .to_request();
        let spa_response = test::call_service(&app, spa_request).await;
        assert_eq!(spa_response.status(), StatusCode::OK);
        let spa_body = test::read_body(spa_response).await;
        assert!(String::from_utf8_lossy(&spa_body).contains("Static Fixture"));

        let asset_request = test::TestRequest::get().uri("/assets/app.js").to_request();
        let asset_response = test::call_service(&app, asset_request).await;
        assert_eq!(asset_response.status(), StatusCode::OK);
        assert_eq!(
            asset_response
                .headers()
                .get("cache-control")
                .expect("asset cache header should exist"),
            "public, max-age=31536000, immutable"
        );
        let asset_body = test::read_body(asset_response).await;
        assert!(String::from_utf8_lossy(&asset_body).contains("static fixture"));

        let docs_request = test::TestRequest::get().uri("/docs").to_request();
        let docs_response = test::call_service(&app, docs_request).await;
        assert_eq!(docs_response.status(), StatusCode::OK);
        let docs_body = test::read_body(docs_response).await;
        assert!(String::from_utf8_lossy(&docs_body).contains("SwaggerUIBundle"));

        let openapi_request = test::TestRequest::get().uri("/openapi.json").to_request();
        let openapi_response = test::call_service(&app, openapi_request).await;
        assert_eq!(openapi_response.status(), StatusCode::OK);
        let openapi_body: Value = test::read_body_json(openapi_response).await;
        assert_eq!(openapi_body["openapi"], "3.0.3");
        assert_eq!(openapi_body["servers"][0]["url"], "/api");
        assert!(openapi_body["paths"].get("/page").is_some());

        let api_request = test::TestRequest::get().uri("/api/page").to_request();
        let api_response = test::call_service(&app, api_request).await;
        assert_eq!(api_response.status(), StatusCode::OK);
        let api_body: Value = test::read_body_json(api_response).await;
        assert_eq!(api_body["total"], 1);
        assert_eq!(api_body["items"][0]["title"], "Landing page copy");
    }

    #[actix_web::test]
    async fn native_serve_serves_storage_public_mounts() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }
        let (directory, input) = copy_fixture("storage_public_api.eon");
        let uploads_dir = directory.path().join("var/uploads");
        fs::create_dir_all(&uploads_dir).expect("uploads dir should exist");
        let file_name = "native-storage.txt";
        fs::write(uploads_dir.join(file_name), b"hello native storage")
            .expect("fixture object should write");

        let (dynamic_service, _) = build_test_state_with_neutral(&input, false, None).await;
        let app = test::init_service(App::new().configure({
            let dynamic_service = dynamic_service.clone();
            move |cfg| {
                configure_public_mounts_with_runtime(
                    cfg,
                    dynamic_service.storage_registry.as_ref(),
                    dynamic_service.storage_public_mounts.as_slice(),
                    &dynamic_service.runtime,
                );
                configure_static_mounts_with_runtime(
                    cfg,
                    dynamic_service.static_mounts.as_slice(),
                    &dynamic_service.runtime,
                );
            }
        }))
        .await;

        let request = test::TestRequest::get()
            .uri(&format!("/uploads/{file_name}"))
            .to_request();
        let response = test::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = test::read_body(response).await;
        assert_eq!(body.as_ref(), b"hello native storage");
    }

    #[actix_web::test]
    async fn native_serve_accepts_storage_uploads() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }

        let (directory, input) = copy_fixture("storage_upload_api.eon");
        let uploads_dir = directory.path().join("var/uploads");
        let (dynamic_service, state) = build_test_state_with_neutral(&input, false, None).await;
        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;

        let boundary = "----vsr-native-upload";
        let mut payload = Vec::new();
        payload.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"native.txt\"\r\nContent-Type: text/plain\r\n\r\n"
            )
            .as_bytes(),
        );
        payload.extend_from_slice(b"hello native upload");
        payload.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let request = test::TestRequest::post()
            .uri("/api/uploads")
            .insert_header((
                "Authorization",
                format!("Bearer {}", issue_token(1, &["user"]).as_str()),
            ))
            .insert_header((
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            ))
            .set_payload(payload)
            .to_request();
        let response = test::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body: rest_macro_core::storage::StorageUploadResponse =
            test::read_body_json(response).await;
        assert_eq!(body.backend, "uploads");
        assert_eq!(body.file_name, "native.txt");
        assert_eq!(body.size_bytes, 19);
        let stored_path = uploads_dir.join(&body.object_key);
        assert!(
            stored_path.is_file(),
            "uploaded object should exist on disk"
        );
    }

    #[actix_web::test]
    async fn native_serve_serves_s3_compatible_storage_routes() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }

        let (directory, input) = copy_fixture("storage_s3_compat_api.eon");
        let uploads_dir = directory.path().join("var/s3-uploads");
        let (dynamic_service, _) = build_test_state_with_neutral(&input, false, None).await;
        let app = test::init_service(App::new().configure({
            let dynamic_service = dynamic_service.clone();
            move |cfg| {
                configure_s3_compat_with_runtime(
                    cfg,
                    dynamic_service.storage_registry.as_ref(),
                    dynamic_service.storage_s3_compat.as_ref().as_ref(),
                    &dynamic_service.runtime,
                );
            }
        }))
        .await;

        let put_request = test::TestRequest::put()
            .uri("/_s3/media/logo.txt")
            .insert_header(("Content-Type", "text/plain"))
            .insert_header(("x-amz-meta-origin", "native-test"))
            .set_payload("hello native s3")
            .to_request();
        let put_response = test::call_service(&app, put_request).await;
        assert_eq!(put_response.status(), StatusCode::OK);
        assert!(uploads_dir.join("assets/logo.txt").is_file());

        let head_request = test::TestRequest::default()
            .method(actix_web::http::Method::HEAD)
            .uri("/_s3/media/logo.txt")
            .to_request();
        let head_response = test::call_service(&app, head_request).await;
        assert_eq!(head_response.status(), StatusCode::OK);
        assert_eq!(
            head_response
                .headers()
                .get("x-amz-meta-origin")
                .expect("head metadata should exist"),
            "native-test"
        );

        let get_request = test::TestRequest::get()
            .uri("/_s3/media/logo.txt")
            .to_request();
        let get_response = test::call_service(&app, get_request).await;
        assert_eq!(get_response.status(), StatusCode::OK);
        let get_body = test::read_body(get_response).await;
        assert_eq!(get_body.as_ref(), b"hello native s3");

        let list_request = test::TestRequest::get()
            .uri("/_s3/media?list-type=2&prefix=logo")
            .to_request();
        let list_response = test::call_service(&app, list_request).await;
        assert_eq!(list_response.status(), StatusCode::OK);
        let list_body = String::from_utf8(test::read_body(list_response).await.to_vec())
            .expect("list response should be utf-8");
        assert!(list_body.contains("<Key>logo.txt</Key>"));

        let delete_request = test::TestRequest::delete()
            .uri("/_s3/media/logo.txt")
            .to_request();
        let delete_response = test::call_service(&app, delete_request).await;
        assert_eq!(delete_response.status(), StatusCode::NO_CONTENT);
        assert!(!uploads_dir.join("assets/logo.txt").exists());
    }

    #[actix_web::test]
    async fn native_serve_lifecycle_hooks_increment_and_decrement_atomically() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }

        let (dynamic_service, state) = build_test_state("lifecycle_hooks_api.eon", false).await;
        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;

        let alice_token = issue_token(10, &["user"]);
        let bob_token = issue_token(20, &["user"]);

        let create_topic = test::TestRequest::post()
            .uri("/api/topic")
            .insert_header(("Authorization", format!("Bearer {alice_token}")))
            .set_json(json!({
                "title": "Nordic Bridge",
                "upvote_count": 0,
                "bookmark_count": 0
            }))
            .to_request();
        let topic_res = test::call_service(&app, create_topic).await;
        assert_eq!(topic_res.status(), StatusCode::CREATED);
        let topic: Value = test::read_body_json(topic_res).await;
        let topic_id = topic["id"].as_i64().expect("created topic should have id");
        assert_eq!(topic["upvote_count"], 0);
        assert_eq!(topic["bookmark_count"], 0);

        // 1. POST upvote increments upvote_count by 1.
        let upvote_res = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/topic_engagement")
                .insert_header(("Authorization", format!("Bearer {alice_token}")))
                .set_json(json!({ "topic_id": topic_id, "engagement_type": "upvote" }))
                .to_request(),
        )
        .await;
        assert_eq!(upvote_res.status(), StatusCode::CREATED);
        let upvote: Value = test::read_body_json(upvote_res).await;
        let upvote_id = upvote["id"].as_i64().expect("upvote id");

        let topic_res = test::call_service(
            &app,
            test::TestRequest::get()
                .uri(&format!("/api/topic/{topic_id}"))
                .to_request(),
        )
        .await;
        let topic: Value = test::read_body_json(topic_res).await;
        assert_eq!(topic["upvote_count"], 1);
        assert_eq!(topic["bookmark_count"], 0);

        // 2. Duplicate upvote hits UNIQUE constraint and rolls back without incrementing.
        let dup_res = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/topic_engagement")
                .insert_header(("Authorization", format!("Bearer {alice_token}")))
                .set_json(json!({ "topic_id": topic_id, "engagement_type": "upvote" }))
                .to_request(),
        )
        .await;
        assert!(!dup_res.status().is_success());

        let topic_res = test::call_service(
            &app,
            test::TestRequest::get()
                .uri(&format!("/api/topic/{topic_id}"))
                .to_request(),
        )
        .await;
        let topic: Value = test::read_body_json(topic_res).await;
        assert_eq!(topic["upvote_count"], 1);

        // 3. POST bookmark increments bookmark_count by 2.
        let bookmark_res = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/topic_engagement")
                .insert_header(("Authorization", format!("Bearer {alice_token}")))
                .set_json(json!({ "topic_id": topic_id, "engagement_type": "bookmark" }))
                .to_request(),
        )
        .await;
        assert_eq!(bookmark_res.status(), StatusCode::CREATED);
        let bookmark: Value = test::read_body_json(bookmark_res).await;
        let bookmark_id = bookmark["id"].as_i64().expect("bookmark id");

        let topic_res = test::call_service(
            &app,
            test::TestRequest::get()
                .uri(&format!("/api/topic/{topic_id}"))
                .to_request(),
        )
        .await;
        let topic: Value = test::read_body_json(topic_res).await;
        assert_eq!(topic["upvote_count"], 1);
        assert_eq!(topic["bookmark_count"], 2);

        // 4. Non-owner DELETE returns 404 and does not decrement.
        let non_owner_res = test::call_service(
            &app,
            test::TestRequest::delete()
                .uri(&format!("/api/topic_engagement/{upvote_id}"))
                .insert_header(("Authorization", format!("Bearer {bob_token}")))
                .to_request(),
        )
        .await;
        assert_eq!(non_owner_res.status(), StatusCode::NOT_FOUND);

        let topic_res = test::call_service(
            &app,
            test::TestRequest::get()
                .uri(&format!("/api/topic/{topic_id}"))
                .to_request(),
        )
        .await;
        let topic: Value = test::read_body_json(topic_res).await;
        assert_eq!(topic["upvote_count"], 1);

        // 5. Owner DELETE decrements upvote_count to 0; repeat DELETE returns 404 without underflow.
        let delete_res = test::call_service(
            &app,
            test::TestRequest::delete()
                .uri(&format!("/api/topic_engagement/{upvote_id}"))
                .insert_header(("Authorization", format!("Bearer {alice_token}")))
                .to_request(),
        )
        .await;
        assert_eq!(delete_res.status(), StatusCode::OK);

        let repeat_delete_res = test::call_service(
            &app,
            test::TestRequest::delete()
                .uri(&format!("/api/topic_engagement/{upvote_id}"))
                .insert_header(("Authorization", format!("Bearer {alice_token}")))
                .to_request(),
        )
        .await;
        assert_eq!(repeat_delete_res.status(), StatusCode::NOT_FOUND);

        let topic_res = test::call_service(
            &app,
            test::TestRequest::get()
                .uri(&format!("/api/topic/{topic_id}"))
                .to_request(),
        )
        .await;
        let topic: Value = test::read_body_json(topic_res).await;
        assert_eq!(topic["upvote_count"], 0);
        assert_eq!(topic["bookmark_count"], 2);

        // 6. Clamp check via custom DeleteResource action (`by: 2` from 1 -> 0).
        query("UPDATE topic SET bookmark_count = 1 WHERE id = ?")
            .bind(topic_id)
            .execute(&state.pool)
            .await
            .expect("manual counter adjustment should succeed");
        let remove_res = test::call_service(
            &app,
            test::TestRequest::post()
                .uri(&format!("/api/topic_engagement/{bookmark_id}/remove"))
                .insert_header(("Authorization", format!("Bearer {alice_token}")))
                .to_request(),
        )
        .await;
        assert_eq!(remove_res.status(), StatusCode::OK);

        let topic_res = test::call_service(
            &app,
            test::TestRequest::get()
                .uri(&format!("/api/topic/{topic_id}"))
                .to_request(),
        )
        .await;
        let topic: Value = test::read_body_json(topic_res).await;
        assert_eq!(topic["upvote_count"], 0);
        assert_eq!(topic["bookmark_count"], 0);
    }

    #[actix_web::test]
    async fn native_serve_read_augmentations_batch_aggregate_exists_and_embed() {
        let _guard = env_lock().lock().unwrap_or_else(|error| error.into_inner());
        unsafe {
            std::env::set_var("JWT_SECRET", TEST_JWT_SECRET);
            std::env::set_var("TURSO_ENCRYPTION_KEY", TEST_TURSO_KEY);
        }

        let (dynamic_service, state) =
            build_test_state("read_augmentations_api.eon", false).await;
        let app = test::init_service(
            App::new().service(build_api_scope(dynamic_service.clone(), state.clone())),
        )
        .await;

        let alice_token = issue_token(10, &["user"]);
        let bob_token = issue_token(20, &["user"]);
        let admin_token = issue_token(1, &["admin"]);

        let t1_res = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/topic")
                .insert_header(("Authorization", format!("Bearer {alice_token}")))
                .set_json(json!({ "title": "Topic One" }))
                .to_request(),
        )
        .await;
        assert_eq!(t1_res.status(), StatusCode::CREATED);
        let t1: Value = test::read_body_json(t1_res).await;
        let t1_id = t1["id"].as_i64().expect("topic 1 id");
        assert_eq!(t1["upvote_count"], 0);
        assert_eq!(t1["viewer_has_upvoted"], false);
        assert_eq!(t1["comments"], json!([]));

        let t2_res = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/topic")
                .insert_header(("Authorization", format!("Bearer {alice_token}")))
                .set_json(json!({ "title": "Topic Two" }))
                .to_request(),
        )
        .await;
        assert_eq!(t2_res.status(), StatusCode::CREATED);
        let t2: Value = test::read_body_json(t2_res).await;
        let t2_id = t2["id"].as_i64().expect("topic 2 id");

        for (token, topic_id, kind) in [
            (&alice_token, t1_id, "upvote"),
            (&bob_token, t1_id, "upvote"),
            (&alice_token, t1_id, "bookmark"),
        ] {
            let res = test::call_service(
                &app,
                test::TestRequest::post()
                    .uri("/api/topic_engagement")
                    .insert_header(("Authorization", format!("Bearer {token}")))
                    .set_json(json!({ "topic_id": topic_id, "engagement_type": kind }))
                    .to_request(),
            )
            .await;
            assert_eq!(res.status(), StatusCode::CREATED);
        }

        for (body, published) in [
            ("c1", true),
            ("c2", true),
            ("c3-draft", false),
            ("c4", true),
        ] {
            let res = test::call_service(
                &app,
                test::TestRequest::post()
                    .uri("/api/topic_comment")
                    .insert_header(("Authorization", format!("Bearer {alice_token}")))
                    .set_json(json!({ "topic_id": t1_id, "body": body, "published": published }))
                    .to_request(),
            )
            .await;
            assert_eq!(res.status(), StatusCode::CREATED);
        }

        let anon_card_res = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/topic?context=card&sort=id&order=asc")
                .to_request(),
        )
        .await;
        assert_eq!(anon_card_res.status(), StatusCode::OK);
        let anon_card: Value = test::read_body_json(anon_card_res).await;
        assert_eq!(anon_card["items"][0]["id"], t1_id);
        assert_eq!(anon_card["items"][0]["upvote_count"], 2);
        assert_eq!(anon_card["items"][0]["viewer_has_upvoted"], false);
        assert!(anon_card["items"][0].get("comments").is_none());
        assert_eq!(anon_card["items"][1]["id"], t2_id);
        assert_eq!(anon_card["items"][1]["upvote_count"], 0);
        assert_eq!(anon_card["items"][1]["viewer_has_upvoted"], false);

        let alice_detail_res = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/topic?context=detail&sort=id&order=asc")
                .insert_header(("Authorization", format!("Bearer {alice_token}")))
                .to_request(),
        )
        .await;
        assert_eq!(alice_detail_res.status(), StatusCode::OK);
        let alice_detail: Value = test::read_body_json(alice_detail_res).await;
        assert_eq!(alice_detail["items"][0]["upvote_count"], 2);
        assert_eq!(alice_detail["items"][0]["viewer_has_upvoted"], true);
        let comments = alice_detail["items"][0]["comments"]
            .as_array()
            .expect("comments array");
        assert_eq!(comments.len(), 2);
        assert_eq!(comments[0]["body"], "c4");
        assert_eq!(comments[1]["body"], "c2");
        assert_eq!(alice_detail["items"][1]["comments"], json!([]));

        let admin_item_res = test::call_service(
            &app,
            test::TestRequest::get()
                .uri(&format!("/api/topic/{t1_id}?context=detail"))
                .insert_header(("Authorization", format!("Bearer {admin_token}")))
                .to_request(),
        )
        .await;
        assert_eq!(admin_item_res.status(), StatusCode::OK);
        let admin_item: Value = test::read_body_json(admin_item_res).await;
        assert_eq!(admin_item["upvote_count"], 2);
        assert_eq!(admin_item["viewer_has_upvoted"], false);
        let admin_comments = admin_item["comments"]
            .as_array()
            .expect("admin comments array");
        assert_eq!(admin_comments.len(), 2);
        assert_eq!(admin_comments[0]["body"], "c4");
        assert_eq!(admin_comments[1]["body"], "c3-draft");
    }
}
