//! Project files embedded as private server data must never be published by static serving.
use std::{
    io,
    path::{Component, Path, PathBuf},
};

pub(super) fn resolve<'a>(
    root: &Path,
    name: &str,
    public: impl Iterator<Item = &'a Path>,
) -> io::Result<PathBuf> {
    let relative = Path::new(name);
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a private project file outside static mounts",
        )
    };
    if name.is_empty()
        || !relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(invalid());
    }
    let path = root.join(relative);
    let resolved = path.canonicalize()?;
    if resolved != path || !resolved.starts_with(root) || !resolved.is_file() {
        return Err(invalid());
    }
    for mount in public {
        if resolved.starts_with(mount.canonicalize()?) {
            return Err(invalid());
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn workflow_private_file_boundary() {
        let root = std::env::current_dir().unwrap().canonicalize().unwrap();
        let src = root.join("src");
        assert!(resolve(&root, "Cargo.toml", [src.as_path()].into_iter()).is_ok());
        for path in [
            "",
            "src",
            "../Cargo.toml",
            "/etc/passwd",
            "src/../Cargo.toml",
        ] {
            assert!(resolve(&root, path, std::iter::empty()).is_err());
        }
        assert!(resolve(&root, "Cargo.toml", [root.as_path()].into_iter()).is_err());
    }
}
