use std::collections::BTreeSet;
use std::env;
use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::data_manifest::{
    DataManifest, DataManifestError, DataVerificationReport, DATA_MANIFEST_FILE,
};

pub const FAT_DATA_DIR_ENV: &str = "FAT_DATA_DIR";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataRootOrigin {
    Explicit,
    Environment,
    ExecutableRelative,
    User,
    Development,
}

impl fmt::Display for DataRootOrigin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Explicit => "explicit",
            Self::Environment => "environment",
            Self::ExecutableRelative => "executable-relative",
            Self::User => "user",
            Self::Development => "development",
        };
        formatter.write_str(label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataRoot {
    pub path: PathBuf,
    pub origin: DataRootOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDataPath {
    pub path: PathBuf,
    pub root: PathBuf,
    pub origin: DataRootOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataResolutionError {
    pub relative_path: PathBuf,
    pub searched: Vec<DataRoot>,
}

impl fmt::Display for DataResolutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "FAT runtime resource '{}' was not found",
            self.relative_path.display()
        )?;
        if self.searched.is_empty() {
            return formatter.write_str("; no valid data roots were available");
        }
        formatter.write_str("; searched:")?;
        for candidate in &self.searched {
            write!(
                formatter,
                "\n  - {} ({})",
                candidate.path.join(&self.relative_path).display(),
                candidate.origin
            )?;
        }
        Ok(())
    }
}

impl Error for DataResolutionError {}

#[derive(Debug, Clone, Default)]
pub struct DataResolver {
    roots: Vec<DataRoot>,
}

impl DataResolver {
    pub fn from_paths(
        explicit_root: Option<PathBuf>,
        environment_root: Option<PathBuf>,
        executable: Option<PathBuf>,
        user_root: Option<PathBuf>,
        development_root: Option<PathBuf>,
    ) -> Self {
        let executable_root = executable
            .as_deref()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(|prefix| prefix.join("share").join("fat"));
        let portable_root = executable
            .as_deref()
            .and_then(Path::parent)
            .map(|directory| directory.join("share").join("fat"));
        let development_root = development_root.filter(|root| is_development_checkout(root));

        let candidates = [
            explicit_root.map(|path| (path, DataRootOrigin::Explicit)),
            environment_root.map(|path| (path, DataRootOrigin::Environment)),
            portable_root.map(|path| (path, DataRootOrigin::ExecutableRelative)),
            executable_root.map(|path| (path, DataRootOrigin::ExecutableRelative)),
            user_root.map(|path| (path, DataRootOrigin::User)),
            development_root.map(|path| (path, DataRootOrigin::Development)),
        ];

        let mut seen = BTreeSet::new();
        let roots = candidates
            .into_iter()
            .flatten()
            .filter_map(|(path, origin)| {
                if seen.insert(path.clone()) {
                    Some(DataRoot { path, origin })
                } else {
                    None
                }
            })
            .collect();
        Self { roots }
    }

    pub fn from_process(explicit_root: Option<PathBuf>, development_root: Option<PathBuf>) -> Self {
        Self::from_paths(
            explicit_root,
            env::var_os(FAT_DATA_DIR_ENV).map(PathBuf::from),
            env::current_exe().ok(),
            default_user_data_root(),
            development_root,
        )
    }

    /// Build the normal runtime resolver. The compile-time path is considered
    /// only as the final development fallback and is discarded unless the
    /// expected workspace markers still exist at runtime.
    pub fn for_current_process(explicit_root: Option<PathBuf>) -> Self {
        Self::from_process(explicit_root, development_checkout_root())
    }

    pub fn roots(&self) -> &[DataRoot] {
        &self.roots
    }

    pub fn resolve_required(
        &self,
        relative_path: impl AsRef<Path>,
    ) -> Result<ResolvedDataPath, DataResolutionError> {
        let relative_path = relative_path.as_ref();
        for (index, root) in self.roots.iter().enumerate() {
            let candidate_root = match active_version(&root.path) {
                Ok(Some(active)) => active.path,
                Ok(None) => root.path.clone(),
                Err(_) => {
                    return Err(DataResolutionError {
                        relative_path: relative_path.to_path_buf(),
                        searched: self.roots[..=index].to_vec(),
                    });
                }
            };
            let candidate = candidate_root.join(relative_path);
            if candidate.exists() {
                return Ok(ResolvedDataPath {
                    path: candidate,
                    root: candidate_root,
                    origin: root.origin,
                });
            }
        }
        Err(DataResolutionError {
            relative_path: relative_path.to_path_buf(),
            searched: self.roots.clone(),
        })
    }

    /// Verify the authoritative installation without discarding an active
    /// manifest's validation error or hashing its files a second time.
    pub fn verify_data(
        &self,
    ) -> Result<(&DataRoot, String, DataVerificationReport), DataManifestError> {
        for root in &self.roots {
            if let Some(active) = active_version(&root.path)? {
                return Ok((root, active.version, active.report));
            }
            if root.path.join(DATA_MANIFEST_FILE).exists() {
                let manifest = DataManifest::load(&root.path)?;
                let report = manifest.verify_tree(&root.path, env!("CARGO_PKG_VERSION"))?;
                return Ok((root, manifest.data_version, report));
            }
        }
        Err(DataManifestError::new(
            DataResolutionError {
                relative_path: DATA_MANIFEST_FILE.into(),
                searched: self.roots.clone(),
            }
            .to_string(),
        ))
    }
}

#[derive(Debug, Deserialize)]
struct ActiveDataRecord {
    data_version: String,
    relative_path: PathBuf,
}

struct ActiveVersion {
    path: PathBuf,
    version: String,
    report: DataVerificationReport,
}

fn active_version(root: &Path) -> Result<Option<ActiveVersion>, DataManifestError> {
    let path = root.join("active.json");
    // Only an absent record allows direct files or lower-priority roots.
    if let Err(error) = std::fs::symlink_metadata(&path) {
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(DataManifestError::new(format!(
            "failed to inspect {}: {error}",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(&path).map_err(|error| {
        DataManifestError::new(format!("failed to read {}: {error}", path.display()))
    })?;
    let active: ActiveDataRecord = serde_json::from_str(&text)
        .map_err(|error| DataManifestError::new(format!("invalid {}: {error}", path.display())))?;
    if active.relative_path.as_os_str().is_empty()
        || active.relative_path.is_absolute()
        || active
            .relative_path
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(DataManifestError::new(format!(
            "invalid relative_path in {}",
            path.display()
        )));
    }
    let candidate = root.join(active.relative_path);
    let manifest = DataManifest::load(&candidate)?;
    if manifest.data_version != active.data_version {
        return Err(DataManifestError::new(format!(
            "active FAT data version {} differs from manifest version {} in {}",
            active.data_version,
            manifest.data_version,
            candidate.display()
        )));
    }
    let report = manifest.verify_tree(&candidate, env!("CARGO_PKG_VERSION"))?;
    Ok(Some(ActiveVersion {
        path: candidate,
        version: manifest.data_version,
        report,
    }))
}

#[cfg(debug_assertions)]
fn development_checkout_root() -> Option<PathBuf> {
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    crate_root.join("../..").canonicalize().ok()
}

#[cfg(not(debug_assertions))]
fn development_checkout_root() -> Option<PathBuf> {
    None
}

fn is_development_checkout(root: &Path) -> bool {
    root.join("Cargo.toml").is_file() && root.join("profiles").is_dir()
}

pub fn default_user_data_root() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        return env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|path| path.join("FAT"));
    }

    #[cfg(target_os = "macos")]
    {
        return env::var_os("HOME")
            .map(PathBuf::from)
            .map(|path| path.join("Library").join("Application Support").join("FAT"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(path) = env::var_os("XDG_DATA_HOME") {
            return Some(PathBuf::from(path).join("fat"));
        }
        return env::var_os("HOME")
            .map(PathBuf::from)
            .map(|path| path.join(".local").join("share").join("fat"));
    }

    #[allow(unreachable_code)]
    None
}
