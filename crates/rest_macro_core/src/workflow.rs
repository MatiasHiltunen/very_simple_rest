//! Optional private EON workflows. A trusted project script handles an authenticated
//! command inside one SQLite transaction. No eval of request data, filesystem,
//! SQL, network or environment bindings are available to the script.
use crate::{auth::UserContext, db::DbPool};
use actix_web::{HttpResponse, http::StatusCode, web};
use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{self, KeyPair},
};
use rquickjs::{CatchResultExt, Context, Function, Runtime};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Any, AnyPool, Transaction};
use std::{
    cell::RefCell,
    io,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{runtime::Handle, sync::Semaphore};
use uuid::Uuid;
use vsr_runtime::rate_limit::{
    MemoryRateLimitStore, RateLimitDecision, RateLimitKey, RateLimitStore,
};

/// Loaded once at startup, shared by every HTTP worker.
pub struct Workflow {
    pool: AnyPool,
    script: String,
    data: String,
    asset: Vec<u8>,
    digest: String,
    encryption: hmac::Key,
    signing: signature::Ed25519KeyPair,
    slots: Arc<Semaphore>,
    writer: Arc<Semaphore>,
    admission: MemoryRateLimitStore,
    status_path: Option<std::path::PathBuf>,
    local_rehearsal: bool,
}
#[derive(Deserialize)]
struct Output {
    status: u16,
    #[serde(default)]
    body: Value,
    #[serde(default)]
    download: Option<String>,
}
type Tx = Transaction<'static, Any>;
fn hash(data: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(data))
}

impl Workflow {
    /// Initialize private state on the same connection pool as built-in auth.
    pub async fn open(
        pool: &DbPool,
        script: String,
        data: String,
        asset: Vec<u8>,
        local_setup: bool,
    ) -> io::Result<web::Data<Self>> {
        let pool = match pool {
            DbPool::Sqlx {
                pool,
                backend: vsr_runtime::db::SqlxBackend::Sqlite,
            } => pool.clone(),
            _ => return Err(io::Error::other("workflow requires SQLx SQLite")),
        };
        let secret =
            crate::secret::load_secret_from_env_or_file("VSR_WORKFLOW_KEY", "workflow key")
                .map_err(io::Error::other)?;
        if secret.len() < 32 {
            return Err(io::Error::other(
                "VSR_WORKFLOW_KEY must be at least 32 bytes",
            ));
        }
        let root = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let signing = signature::Ed25519KeyPair::from_seed_unchecked(
            hmac::sign(&root, b"vsr-workflow:signature:v1").as_ref(),
        )
        .map_err(|_| io::Error::other("invalid signing key"))?;
        let encryption = hmac::Key::new(
            hmac::HMAC_SHA256,
            hmac::sign(&root, b"vsr-workflow:asset:v1").as_ref(),
        );
        let _: Value = serde_json::from_str(&data).map_err(io::Error::other)?;
        let digest = hash(&asset);
        let status_path =
            std::env::var_os("VSR_WORKFLOW_STATUS_FILE").map(std::path::PathBuf::from);
        let workflow = web::Data::new(Self {
            local_rehearsal: local_setup && status_path.is_none(),
            status_path,
            pool,
            script,
            data,
            asset,
            digest,
            signing,
            encryption,
            slots: Arc::new(Semaphore::new(64)),
            writer: Arc::new(Semaphore::new(1)),
            admission: MemoryRateLimitStore::default(),
        });
        let check = workflow.clone();
        tokio::task::spawn_blocking(move || {
            Self::execute(check, None, json!({"operation":"init"}))
        })
        .await
        .map_err(io::Error::other)??;
        sqlx::query("CREATE TABLE IF NOT EXISTS _vsr_documents (key TEXT PRIMARY KEY, value TEXT NOT NULL CHECK(json_valid(value)))")
            .execute(&workflow.pool).await.map_err(io::Error::other)?;
        Ok(workflow)
    }

    /// Register inside the VSR authenticated API scope.
    pub fn register(cfg: &mut web::ServiceConfig, state: web::Data<Self>) {
        cfg.app_data(state)
            .route("/workflow/{operation}", web::post().to(command));
    }

    // A monitor can replace a JSON report atomically. Never accept report
    // contents or paths from request bodies. A missing report fails closed.
    fn read_status(&self) -> Option<Value> {
        use std::io::Read;
        const MAX: u64 = 64 * 1024;
        let path = self.status_path.as_ref()?;
        let meta = path.metadata().ok()?;
        if !meta.is_file() || meta.len() > MAX {
            return None;
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .ok()?
            .take(MAX + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > MAX {
            return None;
        }
        serde_json::from_slice(&bytes).ok()
    }

    fn key(&self, scope: &str) -> [u8; 32] {
        let tag = hmac::sign(
            &self.encryption,
            format!("{}:{scope}", self.digest).as_bytes(),
        );
        let mut bytes = [0; 32];
        bytes.copy_from_slice(tag.as_ref());
        bytes
    }
    fn seal(&self, scope: &str) -> io::Result<Vec<u8>> {
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &self.key(scope))
            .map_err(|_| io::Error::other("asset key"))?;
        let mut nonce = [0; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("asset nonce"))?;
        let mut data = self.asset.clone();
        aead::LessSafeKey::new(key)
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::empty(),
                &mut data,
            )
            .map_err(|_| io::Error::other("asset encryption failed"))?;
        Ok([nonce.as_slice(), data.as_slice()].concat())
    }

    fn execute(
        handler: web::Data<Self>,
        tx: Option<Rc<RefCell<Tx>>>,
        input: Value,
    ) -> io::Result<Output> {
        let started = Instant::now();
        let rt = Runtime::new().map_err(io::Error::other)?;
        rt.set_memory_limit(32 * 1024 * 1024);
        rt.set_max_stack_size(512 * 1024);
        rt.set_interrupt_handler(Some(Box::new(move || {
            started.elapsed() > Duration::from_secs(3)
        })));
        let context = Context::full(&rt).map_err(io::Error::other)?;
        let result = context.with(|ctx| {
            Self::run(&ctx, handler, tx, &input)
                .catch(&ctx)
                .map_err(|e| io::Error::other(format!("workflow: {e}")))
        })?;
        let out: Output = serde_json::from_str(&result).map_err(io::Error::other)?;
        if !(200..=599).contains(&out.status) || (input["operation"] == "init" && out.status != 200)
        {
            return Err(io::Error::other("workflow failed validation"));
        }
        Ok(out)
    }

    fn run(
        ctx: &rquickjs::Ctx<'_>,
        state: web::Data<Self>,
        tx: Option<Rc<RefCell<Tx>>>,
        input: &Value,
    ) -> rquickjs::Result<String> {
        let g = ctx.globals();
        g.set("requestJSON", input.to_string())?;
        g.set("localRehearsal", state.local_rehearsal)?;
        g.set(
            "hostStatusJSON",
            serde_json::to_string(&state.read_status()).unwrap_or_else(|_| "null".to_owned()),
        )?;
        g.set("dataJSON", state.data.as_str())?;
        g.set("assetSHA256", state.digest.as_str())?;
        g.set(
            "publicKey",
            hex::encode(state.signing.public_key().as_ref()),
        )?;
        g.set(
            "uuid",
            Function::new(ctx.clone(), || Uuid::new_v4().to_string())?,
        )?;
        g.set(
            "sha256",
            Function::new(ctx.clone(), |s: String| hash(s.as_bytes()))?,
        )?;

        let signer = state.clone();
        let sign = move |s: String| hex::encode(signer.signing.sign(s.as_bytes()).as_ref());
        g.set("sign", Function::new(ctx.clone(), sign)?)?;
        let verifier = state.clone();
        let verify = move |s: String, sig: String| {
            let key = signature::UnparsedPublicKey::new(
                &signature::ED25519,
                verifier.signing.public_key().as_ref(),
            );
            hex::decode(sig).is_ok_and(|bytes| key.verify(s.as_bytes(), &bytes).is_ok())
        };
        g.set("verify", Function::new(ctx.clone(), verify)?)?;
        let owner = state.clone();
        let asset_key = move |scope: String| hex::encode(owner.key(&scope));
        g.set("assetKey", Function::new(ctx.clone(), asset_key)?)?;
        if let Some(tx) = tx {
            Self::install_storage(ctx, tx)?;
        }
        ctx.eval::<(), _>(state.script.as_bytes())?;
        ctx.eval("JSON.stringify(handle(JSON.parse(requestJSON), JSON.parse(dataJSON)))")
    }

    // Only the synchronous worker owns these callbacks. Never expose a SQL
    // string, raw pool, environment access or file access to project code.
    fn install_storage(ctx: &rquickjs::Ctx<'_>, tx: Rc<RefCell<Tx>>) -> rquickjs::Result<()> {
        let g = ctx.globals();
        let accounts = tx.clone();
        let account_exists = move |id: i32| {
            Handle::current()
                .block_on(
                    sqlx::query_scalar::<Any, i64>(
                        "SELECT count(*) FROM user WHERE id = ? AND role <> 'admin'",
                    )
                    .bind(id)
                    .fetch_one(&mut **accounts.borrow_mut()),
                )
                .map(|count| count == 1)
                .map_err(db_error)
        };
        g.set("accountExists", Function::new(ctx.clone(), account_exists)?)?;
        let read = tx.clone();
        let read_json = move |key: String| {
            Handle::current()
                .block_on(
                    sqlx::query_scalar::<Any, String>(
                        "SELECT value FROM _vsr_documents WHERE key=?",
                    )
                    .bind(key)
                    .fetch_optional(&mut **read.borrow_mut()),
                )
                .map(|v| v.unwrap_or_else(|| "null".to_owned()))
                .map_err(db_error)
        };
        g.set("readJSON", Function::new(ctx.clone(), read_json)?)?;
        let write_json = move |key: String, value: String| {
            let query = sqlx::query("INSERT INTO _vsr_documents(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
                .bind(key).bind(value);
            Handle::current()
                .block_on(query.execute(&mut **tx.borrow_mut()))
                .map(|_| ())
                .map_err(db_error)
        };
        g.set("writeJSON", Function::new(ctx.clone(), write_json)?)?;
        Ok(())
    }

    fn transact(
        state: web::Data<Self>,
        user: UserContext,
        op: String,
        body: Value,
    ) -> io::Result<Output> {
        let runtime = Handle::current();
        let tx = runtime
            .block_on(state.pool.begin_with("BEGIN IMMEDIATE"))
            .map_err(io::Error::other)?;
        let tx = Rc::new(RefCell::new(tx));
        let input = json!({
            "operation": op, "user": {"id":user.id, "roles":user.roles},
            "body":body, "now":chrono::Utc::now().timestamp_millis()
        });
        let result = Workflow::execute(state, Some(tx.clone()), input)?;
        let tx = Rc::try_unwrap(tx)
            .map_err(|_| io::Error::other("workflow context leaked"))?
            .into_inner();
        if result.status < 300 {
            runtime.block_on(tx.commit())
        } else {
            runtime.block_on(tx.rollback())
        }
        .map_err(io::Error::other)?;
        Ok(result)
    }
}
fn db_error(e: sqlx::Error) -> rquickjs::Error {
    log::error!("workflow storage: {e}");
    rquickjs::Error::new_from_js_message("document", "database", "storage unavailable")
}

async fn command(
    user: UserContext,
    op: web::Path<String>,
    body: web::Json<Value>,
    state: web::Data<Workflow>,
) -> HttpResponse {
    if op.as_str() == "init" || !body.is_object() {
        return HttpResponse::BadRequest().finish();
    }
    let key = RateLimitKey::PerUser(user.id.to_string());
    match state
        .admission
        .check_and_increment(&key, 240, Duration::from_secs(60))
        .await
    {
        Ok(RateLimitDecision::Allowed { .. }) => {}
        Ok(RateLimitDecision::Denied { retry_after_secs }) => {
            return HttpResponse::TooManyRequests()
                .insert_header(("retry-after", retry_after_secs.to_string()))
                .finish();
        }
        Err(_) => return HttpResponse::ServiceUnavailable().finish(),
    }
    let Ok(permit) = state.slots.clone().try_acquire_owned() else {
        return HttpResponse::TooManyRequests()
            .insert_header(("retry-after", "1"))
            .finish();
    };
    // SQLite permits one writer. Wait asynchronously instead of filling the
    // blocking pool and exhausting connections needed by auth and readiness.
    let Ok(writer) = state.writer.clone().acquire_owned().await else {
        return HttpResponse::ServiceUnavailable().finish();
    };
    let work = tokio::task::spawn_blocking(move || -> io::Result<(Output, Option<Vec<u8>>)> {
        let _permit = permit;
        let result = Workflow::transact(state.clone(), user, op.into_inner(), body.into_inner())?;
        drop(writer);
        let bytes = if result.status == 200 {
            result
                .download
                .as_deref()
                .map(|s| state.seal(s))
                .transpose()?
        } else {
            None
        };
        Ok((result, bytes))
    })
    .await;
    match work {
        Ok(Ok((result, bytes))) => {
            let mut response = HttpResponse::build(
                StatusCode::from_u16(result.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            );
            response.insert_header(("cache-control", "private, no-store"));
            match bytes {
                Some(bytes) => response
                    .content_type("application/octet-stream")
                    .body(bytes),
                None => response.json(result.body),
            }
        }
        Err(e) => {
            log::error!("workflow worker: {e}");
            HttpResponse::InternalServerError().finish()
        }
        Ok(Err(e)) => {
            log::error!("workflow command: {e}");
            HttpResponse::InternalServerError().finish()
        }
    }
}
