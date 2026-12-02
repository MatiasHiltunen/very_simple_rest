//! OS-specific filesystem permission and path resolution helpers.

use std::path::{Path, PathBuf};

use vsr_core::error::VsrResult;

/// Restrict a sensitive file (such as a TLS private key) to owner read/write (`0o600`) on Unix.
///
/// On non-Unix targets (including Windows), this is currently a no-op because POSIX mode bits
/// do not apply.
pub fn set_owner_only_permissions(path: &Path) -> VsrResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(not(unix))]
    {
        let _ = path;
    }

    Ok(())
}

/// Resolve `path` relative to the current working directory if it is not already absolute.
pub fn absolutize_path(path: &Path) -> VsrResult<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

/// Resolve `path` against `base_dir` unless `path` is already absolute.
pub fn resolve_relative_path(base_dir: &Path, path: &str) -> PathBuf {
    let candidate = Path::new(path);
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        base_dir.join(candidate)
    }
}
