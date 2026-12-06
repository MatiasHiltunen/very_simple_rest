// Pure config and data types are owned by vsr-runtime.
#[cfg(feature = "storage-local")]
use crate::static_files::StaticCacheProfile;

pub use vsr_runtime::storage::{
    StorageBackendConfig, StorageBackendKind, StorageConfig, StoragePublicMount,
    StorageS3CompatBucket, StorageS3CompatConfig, StorageUploadEndpoint,
};
#[cfg(feature = "storage-local")]
pub use vsr_runtime::storage::StorageUploadResponse;

// ── Gated imports ────────────────────────────────────────────────────────────
// All items below this point require the `storage-local` feature.

#[cfg(feature = "storage-local")]
use std::{
    collections::{BTreeMap, HashMap},
    fmt, fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

#[cfg(feature = "storage-local")]
use actix_files::NamedFile;
#[cfg(feature = "storage-local")]
use actix_multipart::Multipart;
#[cfg(feature = "storage-local")]
use actix_web::{
    HttpRequest, HttpResponse,
    http::{StatusCode, header},
    web,
};
#[cfg(feature = "storage-local")]
use chrono::{DateTime, Utc};
#[cfg(feature = "storage-local")]
use futures_util::StreamExt;
#[cfg(feature = "storage-local")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "storage-local")]
use sha2::{Digest, Sha256};
#[cfg(feature = "storage-local")]
use uuid::Uuid;
#[cfg(feature = "storage-local")]
use vsr_runtime::storage::{StorageKey, local::LocalFsStorage};

#[cfg(feature = "storage-local")]
use crate::{auth::UserContext, errors, runtime::RuntimeConfig};

// ── Runtime types (storage-local) ────────────────────────────────────────────

#[cfg(feature = "storage-local")]
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
struct StoredObjectMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    content_type: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    user_metadata: BTreeMap<String, String>,
    size_bytes: usize,
    etag: String,
}

#[cfg(feature = "storage-local")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StorageObjectInfo {
    content_type: Option<String>,
    user_metadata: BTreeMap<String, String>,
    size_bytes: usize,
    etag: String,
    last_modified: DateTime<Utc>,
}

#[cfg(feature = "storage-local")]
#[derive(Debug)]
pub struct StorageError {
    message: String,
    not_found: bool,
}

#[cfg(feature = "storage-local")]
impl StorageError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            not_found: false,
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            not_found: true,
        }
    }

    fn is_not_found(&self) -> bool {
        self.not_found
    }
}

#[cfg(feature = "storage-local")]
impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

#[cfg(feature = "storage-local")]
impl std::error::Error for StorageError {}

#[cfg(feature = "storage-local")]
impl From<std::io::Error> for StorageError {
    fn from(error: std::io::Error) -> Self {
        Self {
            not_found: error.kind() == ErrorKind::NotFound,
            message: error.to_string(),
        }
    }
}

#[cfg(feature = "storage-local")]
#[derive(Clone, Default)]
pub struct StorageRegistry {
    backends: Arc<HashMap<String, StorageBackendHandle>>,
}

#[cfg(feature = "storage-local")]
#[derive(Clone)]
enum StorageBackendHandle {
    Local(LocalStorageBackend),
}

#[cfg(feature = "storage-local")]
#[derive(Clone)]
struct LocalStorageBackend {
    storage: LocalFsStorage,
}

// ── StorageRegistry impl ──────────────────────────────────────────────────────

#[cfg(feature = "storage-local")]
impl StorageRegistry {
    pub fn from_config(config: &StorageConfig) -> Result<Self, StorageError> {
        let mut backends = HashMap::with_capacity(config.backends.len());
        for backend in &config.backends {
            let handle = match backend.kind {
                StorageBackendKind::Local => {
                    let root_dir = PathBuf::from(&backend.resolved_root_dir);
                    let storage = LocalFsStorage::new(&root_dir).map_err(|error| {
                        StorageError::new(format!(
                            "failed to initialize local storage backend `{}` at `{}`: {error}",
                            backend.name,
                            root_dir.display()
                        ))
                    })?;
                    StorageBackendHandle::Local(LocalStorageBackend { storage })
                }
            };

            backends.insert(backend.name.clone(), handle);
        }

        Ok(Self {
            backends: Arc::new(backends),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.backends.is_empty()
    }

    pub async fn put_bytes(
        &self,
        backend_name: &str,
        object_key: &str,
        bytes: impl Into<Vec<u8>>,
    ) -> Result<(), StorageError> {
        let location = parse_storage_key(object_key)
            .map_err(|error| StorageError::new(format!("invalid storage object key: {error}")))?;
        let backend = self.backends.get(backend_name).ok_or_else(|| {
            StorageError::new(format!("unknown storage backend `{backend_name}`"))
        })?;
        backend.put_bytes(&location, bytes.into()).await
    }

    pub(crate) async fn put_bytes_with_metadata(
        &self,
        backend_name: &str,
        object_key: &str,
        bytes: Vec<u8>,
        content_type: Option<String>,
        user_metadata: BTreeMap<String, String>,
    ) -> Result<StorageObjectInfo, StorageError> {
        let location = parse_storage_key(object_key)
            .map_err(|error| StorageError::new(format!("invalid storage object key: {error}")))?;
        let backend = self.backends.get(backend_name).ok_or_else(|| {
            StorageError::new(format!("unknown storage backend `{backend_name}`"))
        })?;
        backend
            .put_bytes_with_metadata(&location, bytes, content_type, user_metadata)
            .await
    }

    pub(crate) fn read_object(
        &self,
        backend_name: &str,
        object_key: &str,
    ) -> Result<(Vec<u8>, StorageObjectInfo), StorageError> {
        let location = parse_storage_key(object_key)
            .map_err(|error| StorageError::new(format!("invalid storage object key: {error}")))?;
        let backend = self.backends.get(backend_name).ok_or_else(|| {
            StorageError::new(format!("unknown storage backend `{backend_name}`"))
        })?;
        backend.read_object(&location)
    }

    pub(crate) fn object_info(
        &self,
        backend_name: &str,
        object_key: &str,
    ) -> Result<StorageObjectInfo, StorageError> {
        let location = parse_storage_key(object_key)
            .map_err(|error| StorageError::new(format!("invalid storage object key: {error}")))?;
        let backend = self.backends.get(backend_name).ok_or_else(|| {
            StorageError::new(format!("unknown storage backend `{backend_name}`"))
        })?;
        backend.object_info(&location)
    }

    pub(crate) fn delete_object(
        &self,
        backend_name: &str,
        object_key: &str,
    ) -> Result<bool, StorageError> {
        let location = parse_storage_key(object_key)
            .map_err(|error| StorageError::new(format!("invalid storage object key: {error}")))?;
        let backend = self.backends.get(backend_name).ok_or_else(|| {
            StorageError::new(format!("unknown storage backend `{backend_name}`"))
        })?;
        backend.delete_object(&location)
    }

    pub(crate) fn list_objects(
        &self,
        backend_name: &str,
        prefix: &str,
    ) -> Result<Vec<(String, StorageObjectInfo)>, StorageError> {
        let backend = self.backends.get(backend_name).ok_or_else(|| {
            StorageError::new(format!("unknown storage backend `{backend_name}`"))
        })?;
        backend.list_objects(prefix)
    }

    fn local_path_for(
        &self,
        backend_name: &str,
        object_key: &StorageKey,
    ) -> Result<PathBuf, StorageError> {
        let backend = self.backends.get(backend_name).ok_or_else(|| {
            StorageError::new(format!("unknown storage backend `{backend_name}`"))
        })?;
        match backend {
            StorageBackendHandle::Local(backend) => {
                let tx = backend.transaction()?;
                let path = backend.object_path(object_key).map_err(|error| {
                    StorageError::new(format!(
                        "failed to resolve object path `{}` for backend `{backend_name}`: {error}",
                        object_key.as_str()
                    ))
                })?;
                tx.validate(&path, false)?;
                Ok(path)
            }
        }
    }

    pub fn local_root_dir(&self, backend_name: &str) -> Option<&Path> {
        match self.backends.get(backend_name) {
            Some(StorageBackendHandle::Local(backend)) => Some(backend.storage.root()),
            None => None,
        }
    }
}

// ── StorageBackendHandle impl ─────────────────────────────────────────────────

#[cfg(feature = "storage-local")]
impl StorageBackendHandle {
    async fn put_bytes(
        &self,
        object_key: &StorageKey,
        bytes: Vec<u8>,
    ) -> Result<(), StorageError> {
        match self {
            StorageBackendHandle::Local(backend) => backend
                .put_bytes_with_metadata(object_key, bytes, None, BTreeMap::new())
                .map(|_| ()),
        }
    }

    async fn put_bytes_with_metadata(
        &self,
        object_key: &StorageKey,
        bytes: Vec<u8>,
        content_type: Option<String>,
        user_metadata: BTreeMap<String, String>,
    ) -> Result<StorageObjectInfo, StorageError> {
        match self {
            StorageBackendHandle::Local(backend) => {
                backend.put_bytes_with_metadata(object_key, bytes, content_type, user_metadata)
            }
        }
    }

    fn read_object(
        &self,
        object_key: &StorageKey,
    ) -> Result<(Vec<u8>, StorageObjectInfo), StorageError> {
        match self {
            StorageBackendHandle::Local(backend) => backend.read_object(object_key),
        }
    }

    fn object_info(&self, object_key: &StorageKey) -> Result<StorageObjectInfo, StorageError> {
        match self {
            StorageBackendHandle::Local(backend) => backend.object_info(object_key),
        }
    }

    fn delete_object(&self, object_key: &StorageKey) -> Result<bool, StorageError> {
        match self {
            StorageBackendHandle::Local(backend) => backend.delete_object(object_key),
        }
    }

    fn list_objects(&self, prefix: &str) -> Result<Vec<(String, StorageObjectInfo)>, StorageError> {
        match self {
            StorageBackendHandle::Local(backend) => backend.list_objects(prefix),
        }
    }
}

// ── LocalStorageBackend impl ──────────────────────────────────────────────────

#[cfg(feature = "storage-local")]
impl LocalStorageBackend {
    fn transaction(
        &self,
    ) -> Result<vsr_runtime::storage::transaction::LocalTransaction, StorageError> {
        Ok(vsr_runtime::storage::transaction::LocalTransaction::lock(
            self.storage.root(),
        )?)
    }

    fn object_path(&self, object_key: &StorageKey) -> Result<PathBuf, StorageError> {
        self.storage
            .object_path(object_key)
            .map_err(|error| StorageError::new(format!("failed to resolve local object path: {error}")))
    }

    fn metadata_path(&self, object_key: &StorageKey) -> Result<PathBuf, StorageError> {
        self.storage
            .metadata_path(object_key)
            .map_err(|error| StorageError::new(format!("failed to resolve local metadata path: {error}")))
    }

    fn put_bytes_with_metadata(
        &self,
        object_key: &StorageKey,
        bytes: Vec<u8>,
        content_type: Option<String>,
        user_metadata: BTreeMap<String, String>,
    ) -> Result<StorageObjectInfo, StorageError> {
        let tx = self.transaction()?;
        let filesystem_path = self.object_path(object_key)?;
        let info = StorageObjectInfo {
            content_type,
            user_metadata,
            size_bytes: bytes.len(),
            etag: quoted_sha256(&bytes),
            last_modified: Utc::now(),
        };
        let metadata = StoredObjectMetadata {
            content_type: info.content_type.clone(),
            user_metadata: info.user_metadata.clone(),
            size_bytes: info.size_bytes,
            etag: info.etag.clone(),
        };
        let payload =
            serde_json::to_vec(&metadata).map_err(|e| StorageError::new(e.to_string()))?;
        tx.put(
            &filesystem_path,
            &self.metadata_path(object_key)?,
            &bytes,
            &payload,
        )?;
        Ok(info)
    }

    fn read_object(
        &self,
        object_key: &StorageKey,
    ) -> Result<(Vec<u8>, StorageObjectInfo), StorageError> {
        let tx = self.transaction()?;
        let filesystem_path = self.object_path(object_key)?;
        tx.validate(&filesystem_path, false)?;
        tx.validate(&self.metadata_path(object_key)?, false)?;
        let bytes = fs::read(&filesystem_path).map_err(|error| {
            let message = format!(
                "failed to read local storage object `{}`: {error}",
                filesystem_path.display()
            );
            if error.kind() == ErrorKind::NotFound {
                StorageError::not_found(message)
            } else {
                StorageError::new(message)
            }
        })?;
        Ok((bytes, self.object_info_unlocked(object_key)?))
    }

    fn object_info(&self, object_key: &StorageKey) -> Result<StorageObjectInfo, StorageError> {
        let tx = self.transaction()?;
        let path = self.object_path(object_key)?;
        tx.validate(&path, false)?;
        tx.validate(&self.metadata_path(object_key)?, false)?;
        self.object_info_unlocked(object_key)
    }

    fn object_info_unlocked(
        &self,
        object_key: &StorageKey,
    ) -> Result<StorageObjectInfo, StorageError> {
        let filesystem_path = self.object_path(object_key)?;
        let metadata = fs::metadata(&filesystem_path).map_err(|error| {
            let message = format!(
                "failed to stat local storage object `{}`: {error}",
                filesystem_path.display()
            );
            if error.kind() == ErrorKind::NotFound {
                StorageError::not_found(message)
            } else {
                StorageError::new(message)
            }
        })?;
        let stored = self.read_metadata(object_key)?;
        let last_modified: DateTime<Utc> = metadata
            .modified()
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(|_| Utc::now());
        Ok(StorageObjectInfo {
            content_type: stored.content_type,
            user_metadata: stored.user_metadata,
            size_bytes: stored.size_bytes,
            etag: stored.etag,
            last_modified,
        })
    }

    fn delete_object(&self, object_key: &StorageKey) -> Result<bool, StorageError> {
        let tx = self.transaction()?;
        let filesystem_path = self.object_path(object_key)?;
        tx.validate(&filesystem_path, false)?;
        let deleted = filesystem_path.exists();
        let metadata_path = self.metadata_path(object_key)?;
        tx.delete(&filesystem_path, &metadata_path)?;
        Ok(deleted)
    }

    fn list_objects(&self, prefix: &str) -> Result<Vec<(String, StorageObjectInfo)>, StorageError> {
        let tx = self.transaction()?;
        let mut objects = Vec::new();
        self.walk_objects(
            &tx,
            self.storage.root(),
            PathBuf::new(),
            prefix.trim_matches('/'),
            &mut objects,
        )?;
        objects.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(objects)
    }

    fn walk_objects(
        &self,
        tx: &vsr_runtime::storage::transaction::LocalTransaction,
        current_dir: &Path,
        relative_dir: PathBuf,
        prefix: &str,
        objects: &mut Vec<(String, StorageObjectInfo)>,
    ) -> Result<(), StorageError> {
        let entries = match fs::read_dir(current_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(StorageError::new(format!(
                    "failed to read local storage directory `{}`: {error}",
                    current_dir.display()
                )));
            }
        };

        for entry in entries {
            let entry = entry.map_err(|error| {
                StorageError::new(format!(
                    "failed to inspect local storage directory `{}`: {error}",
                    current_dir.display()
                ))
            })?;
            let file_name = entry.file_name();
            if file_name.to_string_lossy() == ".vsr-meta" {
                continue;
            }
            let file_type = entry.file_type().map_err(|error| {
                StorageError::new(format!(
                    "failed to inspect local storage path `{}`: {error}",
                    entry.path().display()
                ))
            })?;
            let next_relative = relative_dir.join(&file_name);
            if file_type.is_dir() {
                self.walk_objects(tx, entry.path().as_path(), next_relative, prefix, objects)?;
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            let key = next_relative
                .iter()
                .filter_map(|segment| segment.to_str())
                .collect::<Vec<_>>()
                .join("/");
            if !prefix.is_empty() && !key.starts_with(prefix) {
                continue;
            }
            let object_key = parse_storage_key(&key).map_err(|error| {
                StorageError::new(format!("invalid local storage key `{key}`: {error}"))
            })?;
            tx.validate(&self.metadata_path(&object_key)?, false)?;
            objects.push((key, self.object_info_unlocked(&object_key)?));
        }

        Ok(())
    }

    fn read_metadata(
        &self,
        object_key: &StorageKey,
    ) -> Result<StoredObjectMetadata, StorageError> {
        let metadata_path = self.metadata_path(object_key)?;
        match fs::read(&metadata_path) {
            Ok(bytes) => serde_json::from_slice::<StoredObjectMetadata>(&bytes).map_err(|error| {
                StorageError::new(format!("failed to parse object metadata: {error}"))
            }),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let filesystem_path = self.object_path(object_key)?;
                let bytes = fs::read(&filesystem_path).map_err(|read_error| {
                    StorageError::new(format!(
                        "failed to read local storage object `{}`: {read_error}",
                        filesystem_path.display()
                    ))
                })?;
                let info = build_storage_object_info(
                    &filesystem_path,
                    None,
                    BTreeMap::new(),
                    Some(&bytes),
                )?;
                Ok(StoredObjectMetadata {
                    content_type: info.content_type,
                    user_metadata: info.user_metadata,
                    size_bytes: info.size_bytes,
                    etag: info.etag,
                })
            }
            Err(error) => Err(StorageError::new(format!(
                "failed to read local storage metadata `{}`: {error}",
                metadata_path.display()
            ))),
        }
    }
}

// ── Internal helpers ──────────────────────────────────────────────────────────

#[cfg(feature = "storage-local")]
fn build_storage_object_info(
    filesystem_path: &Path,
    content_type: Option<String>,
    user_metadata: BTreeMap<String, String>,
    bytes: Option<&[u8]>,
) -> Result<StorageObjectInfo, StorageError> {
    let metadata = fs::metadata(filesystem_path).map_err(|error| {
        StorageError::new(format!(
            "failed to stat local storage object `{}`: {error}",
            filesystem_path.display()
        ))
    })?;
    let size_bytes = metadata.len() as usize;
    let last_modified: DateTime<Utc> = metadata
        .modified()
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(|_| Utc::now());
    let etag = match bytes {
        Some(bytes) => quoted_sha256(bytes),
        None => quoted_sha256(&fs::read(filesystem_path).map_err(|error| {
            StorageError::new(format!(
                "failed to read local storage object `{}`: {error}",
                filesystem_path.display()
            ))
        })?),
    };
    Ok(StorageObjectInfo {
        content_type,
        user_metadata,
        size_bytes,
        etag,
        last_modified,
    })
}

#[cfg(feature = "storage-local")]
fn quoted_sha256(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(bytes);
    format!("\"{}\"", hex::encode(digest.finalize()))
}

// ── Public configure functions ────────────────────────────────────────────────

#[cfg(feature = "storage-local")]
pub fn configure_public_mounts(
    cfg: &mut web::ServiceConfig,
    storage: &StorageRegistry,
    mounts: &[StoragePublicMount],
) {
    configure_public_mounts_with_runtime(cfg, storage, mounts, &RuntimeConfig::default());
}

#[cfg(feature = "storage-local")]
pub fn configure_public_mounts_with_runtime(
    cfg: &mut web::ServiceConfig,
    storage: &StorageRegistry,
    mounts: &[StoragePublicMount],
    _runtime: &RuntimeConfig,
) {
    let mut ordered = mounts.to_vec();
    ordered.sort_by_key(|mount| std::cmp::Reverse(mount.mount_path.len()));

    for mount in ordered {
        register_public_mount(cfg, storage.clone(), mount);
    }
}

#[cfg(feature = "storage-local")]
pub fn configure_upload_endpoints(
    cfg: &mut web::ServiceConfig,
    storage: &StorageRegistry,
    public_mounts: &[StoragePublicMount],
    uploads: &[StorageUploadEndpoint],
) {
    configure_upload_endpoints_with_runtime(
        cfg,
        storage,
        public_mounts,
        uploads,
        &RuntimeConfig::default(),
    );
}

#[cfg(feature = "storage-local")]
pub fn configure_upload_endpoints_with_runtime(
    cfg: &mut web::ServiceConfig,
    storage: &StorageRegistry,
    public_mounts: &[StoragePublicMount],
    uploads: &[StorageUploadEndpoint],
    _runtime: &RuntimeConfig,
) {
    for upload in uploads {
        register_upload_endpoint(cfg, storage.clone(), public_mounts.to_vec(), upload.clone());
    }
}

#[cfg(feature = "storage-local")]
pub fn configure_s3_compat(
    cfg: &mut web::ServiceConfig,
    storage: &StorageRegistry,
    s3_compat: Option<&StorageS3CompatConfig>,
) {
    configure_s3_compat_with_runtime(cfg, storage, s3_compat, &RuntimeConfig::default());
}

#[cfg(feature = "storage-local")]
pub fn configure_s3_compat_with_runtime(
    cfg: &mut web::ServiceConfig,
    storage: &StorageRegistry,
    s3_compat: Option<&StorageS3CompatConfig>,
    _runtime: &RuntimeConfig,
) {
    let Some(s3_compat) = s3_compat else {
        return;
    };
    let storage_for_bucket = storage.clone();
    let storage_for_bucket_head = storage.clone();
    let storage_for_object_get = storage.clone();
    let storage_for_object_head = storage.clone();
    let storage_for_object_put = storage.clone();
    let storage_for_object_delete = storage.clone();
    let bucket_config = s3_compat.clone();
    let bucket_head_config = s3_compat.clone();
    let object_get_config = s3_compat.clone();
    let object_head_config = s3_compat.clone();
    let object_put_config = s3_compat.clone();
    let object_delete_config = s3_compat.clone();

    let bucket_path = format!("{}/{{bucket}}", s3_compat.mount_path);
    let object_path = format!("{}/{{bucket}}/{{tail:.*}}", s3_compat.mount_path);

    cfg.service(
        web::resource(bucket_path)
            .route(web::get().to(move |req: HttpRequest| {
                handle_s3_bucket_request(req, storage_for_bucket.clone(), bucket_config.clone())
            }))
            .route(web::head().to(move |req: HttpRequest| {
                handle_s3_bucket_head(
                    req,
                    storage_for_bucket_head.clone(),
                    bucket_head_config.clone(),
                )
            })),
    );
    cfg.service(
        web::resource(object_path)
            .route(
                web::get().to(move |req: HttpRequest, tail: web::Path<(String, String)>| {
                    handle_s3_get_object(
                        req,
                        storage_for_object_get.clone(),
                        object_get_config.clone(),
                        tail,
                    )
                }),
            )
            .route(
                web::head().to(move |req: HttpRequest, tail: web::Path<(String, String)>| {
                    handle_s3_head_object(
                        req,
                        storage_for_object_head.clone(),
                        object_head_config.clone(),
                        tail,
                    )
                }),
            )
            .route(web::put().to(
                move |req: HttpRequest, body: web::Bytes, tail: web::Path<(String, String)>| {
                    handle_s3_put_object(
                        req,
                        body,
                        storage_for_object_put.clone(),
                        object_put_config.clone(),
                        tail,
                    )
                },
            ))
            .route(web::delete().to(move |tail: web::Path<(String, String)>| {
                handle_s3_delete_object(
                    storage_for_object_delete.clone(),
                    object_delete_config.clone(),
                    tail,
                )
            })),
    );
}

// ── Route registration helpers ────────────────────────────────────────────────

#[cfg(feature = "storage-local")]
fn register_public_mount(
    cfg: &mut web::ServiceConfig,
    storage: StorageRegistry,
    mount: StoragePublicMount,
) {
    let exact_mount = mount.clone();
    let exact_storage = storage.clone();
    let exact_head_mount = exact_mount.clone();
    let exact_head_storage = exact_storage.clone();
    cfg.service(
        web::resource(mount.mount_path.clone())
            .route(web::get().to(move |req: HttpRequest| {
                serve_public_request(req, exact_storage.clone(), exact_mount.clone(), None)
            }))
            .route(web::head().to(move |req: HttpRequest| {
                serve_public_request(
                    req,
                    exact_head_storage.clone(),
                    exact_head_mount.clone(),
                    None,
                )
            })),
    );

    let tail_mount = mount.clone();
    let tail_storage = storage;
    let tail_head_mount = tail_mount.clone();
    let tail_head_storage = tail_storage.clone();
    let tail_path = if mount.mount_path == "/" {
        "/{tail:.*}".to_owned()
    } else {
        format!("{}/{{tail:.*}}", mount.mount_path)
    };
    cfg.service(
        web::resource(tail_path)
            .route(
                web::get().to(move |req: HttpRequest, tail: web::Path<String>| {
                    serve_public_request(
                        req,
                        tail_storage.clone(),
                        tail_mount.clone(),
                        Some(tail.into_inner()),
                    )
                }),
            )
            .route(
                web::head().to(move |req: HttpRequest, tail: web::Path<String>| {
                    serve_public_request(
                        req,
                        tail_head_storage.clone(),
                        tail_head_mount.clone(),
                        Some(tail.into_inner()),
                    )
                }),
            ),
    );
}

#[cfg(feature = "storage-local")]
fn register_upload_endpoint(
    cfg: &mut web::ServiceConfig,
    storage: StorageRegistry,
    public_mounts: Vec<StoragePublicMount>,
    upload: StorageUploadEndpoint,
) {
    let storage_for_post = storage.clone();
    let mounts_for_post = public_mounts.clone();
    let upload_for_post = upload.clone();
    cfg.service(
        web::resource(format!("/{}", upload.path)).route(web::post().to(
            move |user: Option<UserContext>, multipart: Multipart| {
                handle_upload(
                    user,
                    multipart,
                    storage_for_post.clone(),
                    mounts_for_post.clone(),
                    upload_for_post.clone(),
                )
            },
        )),
    );

    if upload.object_references_view.is_some() {
        cfg.service(
            web::resource(format!("/{}/{{key:.*}}", upload.path))
                .app_data(web::Data::new(upload))
                .app_data(web::Data::new(storage))
                .route(web::get().to(handle_upload_object))
                .route(web::delete().to(handle_upload_object)),
        );
    }
}

// ── Request handlers ──────────────────────────────────────────────────────────

#[cfg(feature = "storage-local")]
async fn handle_upload(
    user: Option<UserContext>,
    mut multipart: Multipart,
    storage: StorageRegistry,
    public_mounts: Vec<StoragePublicMount>,
    upload: StorageUploadEndpoint,
) -> actix_web::Result<HttpResponse> {
    let user = match authorize_upload(user, &upload) {
        Ok(user) => user,
        Err(response) => return Ok(response),
    };
    let _ = user;

    let mut file_name = None;
    let mut content_type = None;
    let mut bytes = Vec::new();
    let mut file_found = false;
    let mut consumed = 0usize;

    while let Some(item) = multipart.next().await {
        let mut field = match item {
            Ok(field) => field,
            Err(_) => {
                return Ok(errors::bad_request(
                    "invalid_multipart",
                    "Multipart upload is invalid",
                ));
            }
        };
        let field_name = field
            .content_disposition()
            .and_then(|value| value.get_name())
            .unwrap_or("");
        if field_name != "file" || file_found {
            while let Some(chunk) = field.next().await {
                let Ok(chunk) = chunk else {
                    return Ok(errors::bad_request(
                        "invalid_multipart",
                        "Multipart upload is invalid",
                    ));
                };
                consumed = consumed.saturating_add(chunk.len());
                if consumed > upload.max_bytes {
                    return Ok(HttpResponse::PayloadTooLarge().finish());
                }
            }
            continue;
        }

        file_found = true;
        file_name = field
            .content_disposition()
            .and_then(|value| value.get_filename())
            .map(sanitize_file_name)
            .filter(|value| !value.is_empty());
        content_type = field.content_type().map(ToOwned::to_owned);

        while let Some(chunk) = field.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(_) => {
                    return Ok(errors::bad_request(
                        "invalid_multipart",
                        "Multipart upload is invalid",
                    ));
                }
            };
            consumed = consumed.saturating_add(chunk.len());
            if consumed > upload.max_bytes {
                return Ok(errors::error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "Uploaded file exceeds the configured size limit",
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
    }

    if !file_found {
        return Ok(errors::validation_error(
            "file",
            "Multipart upload must include a `file` field",
        ));
    }

    let file_name = file_name.unwrap_or_else(|| "upload.bin".to_owned());
    let object_key = build_upload_object_key(&upload, &file_name);
    let size_bytes = bytes.len();
    storage
        .put_bytes(upload.backend.as_str(), &object_key, bytes)
        .await
        .map_err(|error| actix_web::error::ErrorInternalServerError(error.to_string()))?;

    let backend = upload.backend.clone();
    Ok(HttpResponse::Created().json(StorageUploadResponse {
        backend,
        object_key: object_key.clone(),
        public_url: public_url_for_object(
            public_mounts.as_slice(),
            &object_key,
            upload.backend.as_str(),
        ),
        file_name,
        content_type: content_type.map(|value| value.to_string()),
        size_bytes,
    }))
}

#[cfg(feature = "storage-local")]
async fn handle_upload_object(
    req: HttpRequest,
    user: UserContext,
    key: web::Path<String>,
    upload: web::Data<StorageUploadEndpoint>,
    storage: web::Data<StorageRegistry>,
) -> actix_web::Result<HttpResponse> {
    let Some(view) = &upload.object_references_view else {
        return Ok(HttpResponse::NotFound().finish());
    };
    if !upload.require_auth || upload.roles.is_empty() {
        return Err(actix_web::error::ErrorServiceUnavailable("object authorization unavailable"));
    }
    if let Err(response) = authorize_upload(Some(user), &upload) {
        return Ok(response);
    }

    let path = sanitize_requested_path(&key.into_inner())?;
    let object = resolve_object_path("", &path)?;
    let referenced = storage_key_is_listed(&req, view, &object).await?;
    if req.method() == actix_web::http::Method::DELETE {
        if !upload.key_prefix.is_empty()
            && !object.as_str().strip_prefix(upload.key_prefix.as_str()).is_some_and(|tail| tail.starts_with('/'))
        {
            return Ok(HttpResponse::NotFound().finish());
        }
        if referenced {
            return Ok(errors::error_response(
                StatusCode::CONFLICT,
                "storage_object_in_use",
                "The uploaded file is attached to a record",
            ));
        }
        storage
            .delete_object(&upload.backend, object.as_str())
            .map_err(actix_web::error::ErrorInternalServerError)?;
        return Ok(HttpResponse::NoContent().finish());
    }
    if !referenced {
        return Ok(HttpResponse::NotFound().finish());
    }
    serve_local_object(&req, &storage, &upload.backend, &object, true, StaticCacheProfile::NoStore)
}

#[cfg(feature = "storage-local")]
async fn handle_s3_bucket_request(
    req: HttpRequest,
    storage: StorageRegistry,
    s3_compat: StorageS3CompatConfig,
) -> actix_web::Result<HttpResponse> {
    use std::collections::HashMap;
    let bucket_name = req.match_info().get("bucket").unwrap_or_default();
    let bucket = match lookup_s3_bucket(&s3_compat, bucket_name) {
        Some(bucket) => bucket,
        None => return Ok(HttpResponse::NotFound().finish()),
    };
    let query = web::Query::<HashMap<String, String>>::from_query(req.query_string())
        .map(|value| value.into_inner())
        .unwrap_or_default();

    let prefix = query.get("prefix").map(String::as_str).unwrap_or("");
    let max_keys = query
        .get("max-keys")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1000)
        .min(1000);
    let continuation_token = query.get("continuation-token").cloned().unwrap_or_default();
    let backend_prefix = bucket_prefixed_key(bucket, prefix);
    let mut objects = storage
        .list_objects(bucket.backend.as_str(), backend_prefix.as_str())
        .map_err(actix_web::error::ErrorInternalServerError)?;
    objects.retain(|(key, _)| key.starts_with(backend_prefix.as_str()));

    let mut normalized = objects
        .into_iter()
        .map(|(key, info)| (strip_bucket_prefix(bucket, key.as_str()), info))
        .filter(|(key, _)| key.starts_with(prefix))
        .collect::<Vec<_>>();
    normalized.sort_by(|left, right| left.0.cmp(&right.0));

    let start_index = if continuation_token.is_empty() {
        0
    } else {
        normalized
            .iter()
            .position(|(key, _)| key > &continuation_token)
            .unwrap_or(normalized.len())
    };
    let slice = normalized
        .iter()
        .skip(start_index)
        .take(max_keys)
        .collect::<Vec<_>>();
    let next_token = normalized
        .get(start_index.saturating_add(slice.len()))
        .map(|(key, _)| key.clone());
    let body = render_list_objects_v2_xml(
        bucket_name,
        prefix,
        continuation_token.as_str(),
        max_keys,
        slice.as_slice(),
        next_token.as_deref(),
    );

    Ok(HttpResponse::Ok()
        .insert_header((header::CONTENT_TYPE, "application/xml"))
        .body(body))
}

#[cfg(feature = "storage-local")]
async fn handle_s3_bucket_head(
    req: HttpRequest,
    _storage: StorageRegistry,
    s3_compat: StorageS3CompatConfig,
) -> actix_web::Result<HttpResponse> {
    let bucket_name = req.match_info().get("bucket").unwrap_or_default();
    if lookup_s3_bucket(&s3_compat, bucket_name).is_none() {
        return Ok(HttpResponse::NotFound().finish());
    }
    Ok(HttpResponse::Ok().finish())
}

#[cfg(feature = "storage-local")]
async fn handle_s3_get_object(
    _req: HttpRequest,
    storage: StorageRegistry,
    s3_compat: StorageS3CompatConfig,
    tail: web::Path<(String, String)>,
) -> actix_web::Result<HttpResponse> {
    let (bucket_name, tail) = tail.into_inner();
    let bucket = match lookup_s3_bucket(&s3_compat, bucket_name.as_str()) {
        Some(bucket) => bucket,
        None => return Ok(HttpResponse::NotFound().finish()),
    };
    let object_key = s3_object_key(bucket, tail.as_str())?;
    let (bytes, info) = match storage.read_object(bucket.backend.as_str(), object_key.as_str()) {
        Ok(object) => object,
        Err(error) if error.is_not_found() => {
            return Ok(HttpResponse::NotFound().finish());
        }
        Err(error) => return Err(actix_web::error::ErrorInternalServerError(error)),
    };
    Ok(s3_object_response(bytes, &info, false))
}

#[cfg(feature = "storage-local")]
async fn handle_s3_head_object(
    _req: HttpRequest,
    storage: StorageRegistry,
    s3_compat: StorageS3CompatConfig,
    tail: web::Path<(String, String)>,
) -> actix_web::Result<HttpResponse> {
    let (bucket_name, tail) = tail.into_inner();
    let bucket = match lookup_s3_bucket(&s3_compat, bucket_name.as_str()) {
        Some(bucket) => bucket,
        None => return Ok(HttpResponse::NotFound().finish()),
    };
    let object_key = s3_object_key(bucket, tail.as_str())?;
    let info = match storage.object_info(bucket.backend.as_str(), object_key.as_str()) {
        Ok(info) => info,
        Err(error) if error.is_not_found() => {
            return Ok(HttpResponse::NotFound().finish());
        }
        Err(error) => return Err(actix_web::error::ErrorInternalServerError(error)),
    };
    Ok(s3_object_response(Vec::new(), &info, true))
}

#[cfg(feature = "storage-local")]
async fn handle_s3_put_object(
    req: HttpRequest,
    body: web::Bytes,
    storage: StorageRegistry,
    s3_compat: StorageS3CompatConfig,
    tail: web::Path<(String, String)>,
) -> actix_web::Result<HttpResponse> {
    let (bucket_name, tail) = tail.into_inner();
    let bucket = match lookup_s3_bucket(&s3_compat, bucket_name.as_str()) {
        Some(bucket) => bucket,
        None => return Ok(HttpResponse::NotFound().finish()),
    };
    let object_key = s3_object_key(bucket, tail.as_str())?;
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    let user_metadata = extract_s3_user_metadata(req.headers());
    let info = storage
        .put_bytes_with_metadata(
            bucket.backend.as_str(),
            object_key.as_str(),
            body.to_vec(),
            content_type,
            user_metadata,
        )
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;

    Ok(HttpResponse::Ok()
        .insert_header((header::ETAG, info.etag))
        .finish())
}

#[cfg(feature = "storage-local")]
async fn handle_s3_delete_object(
    storage: StorageRegistry,
    s3_compat: StorageS3CompatConfig,
    tail: web::Path<(String, String)>,
) -> actix_web::Result<HttpResponse> {
    let (bucket_name, tail) = tail.into_inner();
    let bucket = match lookup_s3_bucket(&s3_compat, bucket_name.as_str()) {
        Some(bucket) => bucket,
        None => return Ok(HttpResponse::NotFound().finish()),
    };
    let object_key = s3_object_key(bucket, tail.as_str())?;
    storage
        .delete_object(bucket.backend.as_str(), object_key.as_str())
        .map_err(actix_web::error::ErrorInternalServerError)?;
    Ok(HttpResponse::NoContent().finish())
}

#[cfg(feature = "storage-local")]
fn s3_object_response(bytes: Vec<u8>, info: &StorageObjectInfo, head_only: bool) -> HttpResponse {
    let mut builder = HttpResponse::Ok();
    builder.insert_header((header::ETAG, info.etag.clone()));
    builder.insert_header((header::CONTENT_LENGTH, info.size_bytes.to_string()));
    if let Some(content_type) = &info.content_type {
        builder.insert_header((header::CONTENT_TYPE, content_type.clone()));
    }
    for (key, value) in &info.user_metadata {
        builder.insert_header((format!("x-amz-meta-{key}"), value.clone()));
    }
    if head_only {
        builder.finish()
    } else {
        builder.body(bytes)
    }
}

#[cfg(feature = "storage-local")]
async fn serve_public_request(
    req: HttpRequest,
    storage: StorageRegistry,
    mount: StoragePublicMount,
    tail: Option<String>,
) -> actix_web::Result<HttpResponse> {
    let Some(requested_path) = tail.as_deref() else {
        return Ok(HttpResponse::NotFound().finish());
    };

    let relative_path = sanitize_requested_path(requested_path)?;
    if relative_path.as_os_str().is_empty() {
        return Ok(HttpResponse::NotFound().finish());
    }

    let object_path = resolve_object_path(&mount.key_prefix, &relative_path)?;
    if let Some(view) = &mount.public_keys_view
        && !storage_key_is_listed(&req, view, &object_path).await?
    {
        return Ok(HttpResponse::NotFound().finish());
    }
    serve_local_object(
        &req, &storage, &mount.backend, &object_path, mount.public_keys_view.is_some(), mount.cache,
    )
}

#[cfg(feature = "storage-local")]
async fn storage_key_is_listed(req: &HttpRequest, view: &str, key: &StorageKey) -> actix_web::Result<bool> {
    let db = req.app_data::<web::Data<crate::db::DbPool>>()
        .ok_or_else(|| actix_web::error::ErrorServiceUnavailable("object authorization unavailable"))?;
    if view.is_empty() || !view.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(actix_web::error::ErrorInternalServerError("invalid storage reference view"));
    }
    let sql = format!("SELECT 1 FROM {view} WHERE object_key = ? LIMIT 1");
    let listed = crate::db::query(&sql).bind(key.as_str()).fetch_optional(db.get_ref()).await
        .map_err(|_| actix_web::error::ErrorServiceUnavailable("object authorization unavailable"))?;
    Ok(listed.is_some())
}

#[cfg(feature = "storage-local")]
fn serve_local_object(
    req: &HttpRequest,
    storage: &StorageRegistry,
    backend: &str,
    object_path: &StorageKey,
    force_download: bool,
    cache: StaticCacheProfile,
) -> actix_web::Result<HttpResponse> {
    let filesystem_path = storage
        .local_path_for(backend, object_path)
        .map_err(actix_web::error::ErrorInternalServerError)?;
    let metadata = match filesystem_path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HttpResponse::NotFound().finish());
        }
        Err(error) => {
            return Err(actix_web::error::ErrorInternalServerError(error));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Ok(HttpResponse::NotFound().finish());
    }

    let mut named_file = NamedFile::open(&filesystem_path)?;
    // Only passive media may render inline on the application origin.
    let as_download = force_download || !matches!(named_file.content_type().essence_str(),
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/avif" | "text/plain");
    if as_download {
        let mut disposition = named_file.content_disposition().clone();
        disposition.disposition = header::DispositionType::Attachment;
        named_file = named_file.set_content_type(actix_web::mime::APPLICATION_OCTET_STREAM)
            .set_content_disposition(disposition);
    }
    let mut response = named_file.into_response(req);
    response.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, header::HeaderValue::from_static("nosniff"));
    response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, header::HeaderValue::from_static("sandbox; default-src 'none'"));
    apply_cache_header(response.headers_mut(), cache);
    Ok(response)
}

#[cfg(feature = "storage-local")]
fn sanitize_requested_path(value: &str) -> actix_web::Result<PathBuf> {
    let trimmed = value.trim_matches('/');
    let path = if trimmed.is_empty() {
        PathBuf::new()
    } else {
        PathBuf::from(trimmed)
    };

    if path.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(actix_web::error::ErrorNotFound("invalid path"));
    }

    if path.components().any(|component| match component {
        Component::Normal(segment) => segment.to_string_lossy().starts_with('.'),
        _ => false,
    }) {
        return Err(actix_web::error::ErrorNotFound(
            "hidden files are not served",
        ));
    }

    Ok(path)
}

#[cfg(feature = "storage-local")]
fn resolve_object_path(prefix: &str, relative_path: &Path) -> actix_web::Result<StorageKey> {
    let mut segments = Vec::new();
    if !prefix.is_empty() {
        segments.extend(prefix.split('/').filter(|segment| !segment.is_empty()));
    }
    segments.extend(relative_path.iter().filter_map(|segment| segment.to_str()));
    let joined = segments.join("/");
    parse_storage_key(&joined)
        .map_err(|error| actix_web::error::ErrorNotFound(format!("invalid storage path: {error}")))
}

#[cfg(feature = "storage-local")]
fn parse_storage_key(value: &str) -> Result<StorageKey, StorageError> {
    let key = StorageKey::new(value).map_err(|e| StorageError::new(e.to_string()))?;
    if key.is_empty() {
        return Err(StorageError::new("empty object key"));
    }
    Ok(key)
}

#[cfg(feature = "storage-local")]
fn authorize_upload(
    user: Option<UserContext>,
    upload: &StorageUploadEndpoint,
) -> Result<Option<UserContext>, HttpResponse> {
    if !upload.require_auth && upload.roles.is_empty() {
        return Ok(user);
    }
    let Some(user) = user else {
        return Err(errors::unauthorized("missing_token", "Missing token"));
    };
    if upload.roles.is_empty() {
        return Ok(Some(user));
    }
    if upload
        .roles
        .iter()
        .any(|required| user.roles.iter().any(|role| role == required))
    {
        return Ok(Some(user));
    }
    Err(errors::forbidden(
        "forbidden",
        "You do not have permission to upload files",
    ))
}

#[cfg(feature = "storage-local")]
fn build_upload_object_key(upload: &StorageUploadEndpoint, file_name: &str) -> String {
    let object_name = format!(
        "{}-{}",
        Uuid::new_v4().simple(),
        sanitize_file_name(file_name)
    );
    if upload.key_prefix.is_empty() {
        object_name
    } else {
        format!("{}/{}", upload.key_prefix, object_name)
    }
}

#[cfg(feature = "storage-local")]
fn sanitize_file_name(value: &str) -> String {
    let raw = Path::new(value)
        .file_name()
        .and_then(|segment| segment.to_str())
        .unwrap_or("upload");
    let mut sanitized = String::with_capacity(raw.len());
    let mut previous_dash = false;

    for ch in raw.chars() {
        let allowed = ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-');
        if allowed {
            sanitized.push(ch);
            previous_dash = false;
            continue;
        }
        if !previous_dash {
            sanitized.push('-');
            previous_dash = true;
        }
    }

    let trimmed = sanitized.trim_matches(|ch| matches!(ch, '-' | '_' | '.'));
    if trimmed.is_empty() {
        "upload".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(feature = "storage-local")]
fn lookup_s3_bucket<'a>(
    config: &'a StorageS3CompatConfig,
    name: &str,
) -> Option<&'a StorageS3CompatBucket> {
    config.buckets.iter().find(|bucket| bucket.name == name)
}

#[cfg(feature = "storage-local")]
fn s3_object_key(bucket: &StorageS3CompatBucket, tail: &str) -> actix_web::Result<String> {
    let relative_path = sanitize_requested_path(tail)?;
    if relative_path.as_os_str().is_empty() {
        return Err(actix_web::error::ErrorNotFound("invalid object path"));
    }
    Ok(bucket_prefixed_key(
        bucket,
        &relative_path
            .iter()
            .filter_map(|segment| segment.to_str())
            .collect::<Vec<_>>()
            .join("/"),
    ))
}

#[cfg(feature = "storage-local")]
fn bucket_prefixed_key(bucket: &StorageS3CompatBucket, key: &str) -> String {
    let key = key.trim_matches('/');
    if bucket.key_prefix.is_empty() {
        key.to_owned()
    } else if key.is_empty() {
        bucket.key_prefix.clone()
    } else {
        format!("{}/{}", bucket.key_prefix, key)
    }
}

#[cfg(feature = "storage-local")]
fn strip_bucket_prefix(bucket: &StorageS3CompatBucket, key: &str) -> String {
    if bucket.key_prefix.is_empty() {
        key.to_owned()
    } else if key == bucket.key_prefix {
        String::new()
    } else {
        key.strip_prefix(bucket.key_prefix.as_str())
            .and_then(|suffix| suffix.strip_prefix('/'))
            .unwrap_or(key)
            .to_owned()
    }
}

#[cfg(feature = "storage-local")]
fn extract_s3_user_metadata(headers: &header::HeaderMap) -> BTreeMap<String, String> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            name.as_str()
                .strip_prefix("x-amz-meta-")
                .and_then(|suffix| {
                    value
                        .to_str()
                        .ok()
                        .map(|value| (suffix.to_owned(), value.to_owned()))
                })
        })
        .collect::<BTreeMap<_, _>>()
}

#[cfg(feature = "storage-local")]
fn render_list_objects_v2_xml(
    bucket_name: &str,
    prefix: &str,
    continuation_token: &str,
    max_keys: usize,
    objects: &[&(String, StorageObjectInfo)],
    next_token: Option<&str>,
) -> String {
    let mut body = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    body.push_str("<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");
    body.push_str("<Name>");
    body.push_str(xml_escape(bucket_name).as_str());
    body.push_str("</Name><Prefix>");
    body.push_str(xml_escape(prefix).as_str());
    body.push_str("</Prefix><KeyCount>");
    body.push_str(objects.len().to_string().as_str());
    body.push_str("</KeyCount><MaxKeys>");
    body.push_str(max_keys.to_string().as_str());
    body.push_str("</MaxKeys><IsTruncated>");
    body.push_str(if next_token.is_some() {
        "true"
    } else {
        "false"
    });
    body.push_str("</IsTruncated>");
    if !continuation_token.is_empty() {
        body.push_str("<ContinuationToken>");
        body.push_str(xml_escape(continuation_token).as_str());
        body.push_str("</ContinuationToken>");
    }
    if let Some(next_token) = next_token {
        body.push_str("<NextContinuationToken>");
        body.push_str(xml_escape(next_token).as_str());
        body.push_str("</NextContinuationToken>");
    }
    for (key, info) in objects {
        body.push_str("<Contents><Key>");
        body.push_str(xml_escape(key).as_str());
        body.push_str("</Key><LastModified>");
        body.push_str(info.last_modified.to_rfc3339().as_str());
        body.push_str("</LastModified><ETag>");
        body.push_str(xml_escape(info.etag.as_str()).as_str());
        body.push_str("</ETag><Size>");
        body.push_str(info.size_bytes.to_string().as_str());
        body.push_str("</Size><StorageClass>STANDARD</StorageClass></Contents>");
    }
    body.push_str("</ListBucketResult>");
    body
}

#[cfg(feature = "storage-local")]
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(feature = "storage-local")]
fn public_url_for_object(
    mounts: &[StoragePublicMount],
    object_key: &str,
    backend: &str,
) -> Option<String> {
    mounts
        .iter()
        .filter(|mount| mount.backend == backend)
        .filter_map(|mount| public_url_for_mount(mount, object_key))
        .max_by_key(|candidate| candidate.len())
}

#[cfg(feature = "storage-local")]
fn public_url_for_mount(mount: &StoragePublicMount, object_key: &str) -> Option<String> {
    let suffix = if mount.key_prefix.is_empty() {
        object_key
    } else if object_key == mount.key_prefix {
        return None;
    } else {
        object_key
            .strip_prefix(mount.key_prefix.as_str())
            .and_then(|suffix| suffix.strip_prefix('/'))?
    };

    Some(if suffix.is_empty() {
        mount.mount_path.clone()
    } else if mount.mount_path == "/" {
        format!("/{}", suffix)
    } else {
        format!("{}/{}", mount.mount_path, suffix)
    })
}

#[cfg(feature = "storage-local")]
fn apply_cache_header(headers: &mut header::HeaderMap, cache: StaticCacheProfile) {
    let value = match cache {
        StaticCacheProfile::NoStore => "no-store",
        StaticCacheProfile::Revalidate => "public, max-age=0, must-revalidate",
        StaticCacheProfile::Immutable => "public, max-age=31536000, immutable",
    };
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static(value),
    );
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(all(test, feature = "storage-local"))]
mod tests {
    #[actix_web::test]
    async fn journaled_legacy_storage_keeps_metadata_and_listing_consistent() {
        use super::*;
        let root = temp_root("legacy_journal");
        let config = StorageConfig {
            backends: vec![StorageBackendConfig {
                name: "local".into(),
                kind: StorageBackendKind::Local,
                root_dir: root.display().to_string(),
                resolved_root_dir: root.display().to_string(),
            }],
            public_mounts: vec![],
            uploads: vec![],
            s3_compat: None,
        };
        let registry = StorageRegistry::from_config(&config).unwrap();
        registry
            .put_bytes("local", "docs/item", b"old".to_vec())
            .await
            .unwrap();
        let metadata = BTreeMap::from([("revision".into(), "new".into())]);
        registry
            .put_bytes_with_metadata(
                "local",
                "docs/item",
                b"new content".to_vec(),
                Some("text/plain".into()),
                metadata.clone(),
            )
            .await
            .unwrap();
        let (bytes, info) = registry.read_object("local", "docs/item").unwrap();
        assert_eq!(bytes, b"new content");
        assert_eq!(info.size_bytes, bytes.len());
        assert_eq!(info.etag, quoted_sha256(&bytes));
        assert_eq!(info.user_metadata, metadata);
        assert_eq!(fs::read(root.join("docs/item")).unwrap(), bytes);
        let objects = registry.list_objects("local", "docs/").unwrap();
        assert_eq!(objects.len(), 1);
        assert_eq!(objects[0].0, "docs/item");
        assert_eq!(objects[0].1.etag, info.etag);
        assert!(
            registry
                .put_bytes("local", ".vsr-meta/.vsr-transaction/lock", b"bad".to_vec())
                .await
                .is_err()
        );
        assert!(registry.delete_object("local", "docs/item").unwrap());
        assert!(!registry.delete_object("local", "docs/item").unwrap());
        assert!(registry.list_objects("local", "").unwrap().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    use std::{
        fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    use actix_web::{
        App,
        http::{StatusCode, header},
        test,
    };

    use super::{
        StorageBackendConfig, StorageBackendKind, StorageConfig, StoragePublicMount,
        StorageRegistry, configure_public_mounts,
    };
    use crate::static_files::StaticCacheProfile;

    fn temp_root(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        std::env::temp_dir().join(format!("{name}_{stamp}"))
    }

    #[actix_web::test]
    async fn serves_local_storage_public_mounts() {
        let root = temp_root("storage_public_mount");
        let storage = StorageConfig {
            backends: vec![StorageBackendConfig {
                name: "uploads".to_owned(),
                kind: StorageBackendKind::Local,
                root_dir: "var/uploads".to_owned(),
                resolved_root_dir: root.join("var/uploads").display().to_string(),
            }],
            public_mounts: vec![StoragePublicMount {
                mount_path: "/uploads".to_owned(),
                backend: "uploads".to_owned(),
                key_prefix: String::new(),
                cache: StaticCacheProfile::Immutable,
                public_keys_view: None,
            }],
            uploads: Vec::new(),
            s3_compat: None,
        };
        let registry =
            StorageRegistry::from_config(&storage).expect("storage registry should initialize");
        registry
            .put_bytes("uploads", "images/logo.txt", b"hello storage".to_vec())
            .await
            .expect("object should write");

        let app = test::init_service(App::new().configure(|cfg| {
            configure_public_mounts(cfg, &registry, storage.public_mounts.as_slice());
        }))
        .await;

        let request = test::TestRequest::get()
            .uri("/uploads/images/logo.txt")
            .to_request();
        let response = test::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=31536000, immutable"
        );
        let body = test::read_body(response).await;
        assert_eq!(body.as_ref(), b"hello storage");

        let _ = fs::remove_dir_all(root);
    }

    #[actix_web::test]
    async fn rejects_hidden_and_parent_paths_for_public_mounts() {
        let root = temp_root("storage_public_mount_security");
        let storage = StorageConfig {
            backends: vec![StorageBackendConfig {
                name: "uploads".to_owned(),
                kind: StorageBackendKind::Local,
                root_dir: "var/uploads".to_owned(),
                resolved_root_dir: root.join("var/uploads").display().to_string(),
            }],
            public_mounts: vec![StoragePublicMount {
                mount_path: "/uploads".to_owned(),
                backend: "uploads".to_owned(),
                key_prefix: String::new(),
                cache: StaticCacheProfile::Revalidate,
                public_keys_view: None,
            }],
            uploads: Vec::new(),
            s3_compat: None,
        };
        let registry =
            StorageRegistry::from_config(&storage).expect("storage registry should initialize");
        registry
            .put_bytes("uploads", "ok.txt", b"hello".to_vec())
            .await
            .expect("object should write");

        let app = test::init_service(App::new().configure(|cfg| {
            configure_public_mounts(cfg, &registry, storage.public_mounts.as_slice());
        }))
        .await;

        let hidden = test::TestRequest::get().uri("/uploads/.env").to_request();
        let hidden_response = test::call_service(&app, hidden).await;
        assert_eq!(hidden_response.status(), StatusCode::NOT_FOUND);

        let parent = test::TestRequest::get()
            .uri("/uploads/../ok.txt")
            .to_request();
        let parent_response = test::call_service(&app, parent).await;
        assert_eq!(parent_response.status(), StatusCode::NOT_FOUND);

        let _ = fs::remove_dir_all(root);
    }

    #[::core::prelude::v1::test]
    fn registry_creates_missing_local_backend_dirs() {
        let root = temp_root("storage_backend_dir");
        let backend_root = root.join("var/uploads");
        let storage = StorageConfig {
            backends: vec![StorageBackendConfig {
                name: "uploads".to_owned(),
                kind: StorageBackendKind::Local,
                root_dir: "var/uploads".to_owned(),
                resolved_root_dir: backend_root.display().to_string(),
            }],
            public_mounts: Vec::new(),
            uploads: Vec::new(),
            s3_compat: None,
        };

        let registry =
            StorageRegistry::from_config(&storage).expect("storage registry should initialize");
        assert_eq!(
            registry.local_root_dir("uploads"),
            Some(fs::canonicalize(&backend_root).unwrap().as_path())
        );
        assert!(backend_root.is_dir(), "backend root dir should be created");

        let _ = fs::remove_dir_all(root);
    }
}
