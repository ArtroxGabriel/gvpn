use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

const MAX_PROFILE_NAME_LEN: usize = 64;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot determine config directory: set XDG_CONFIG_HOME or HOME")]
    NoConfigDir,
    #[error("invalid profile name '{0}': use 1-64 characters from [a-zA-Z0-9_-]")]
    InvalidProfileName(String),
    #[error("profile '{0}' already exists (pass --force to overwrite)")]
    ProfileExists(String),
    #[error("profile '{0}' not found")]
    ProfileNotFound(String),
    #[error("cannot copy file '{0}': missing file name")]
    InvalidSourcePath(PathBuf),
    #[error("failed to read/write config at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config file '{path}': {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("failed to serialize config: {0}")]
    Serialize(#[from] toml::ser::Error),
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ConfigFile {
    #[serde(default)]
    profiles: BTreeMap<String, ProfileConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub config: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_user_pass: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_crypt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkcs12: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProfile {
    pub name: String,
    pub config: PathBuf,
    pub ca: Option<PathBuf>,
    pub auth_user_pass: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub tls_crypt: Option<PathBuf>,
    pub pkcs12: Option<PathBuf>,
    pub working_dir: PathBuf,
    pub extra_args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileCheck {
    Ok,
    Missing,
    PermissionDenied,
}

#[derive(Debug, Clone)]
pub struct AddProfileRequest {
    pub name: String,
    pub config: PathBuf,
    pub ca: Option<PathBuf>,
    pub auth_user_pass: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub tls_crypt: Option<PathBuf>,
    pub pkcs12: Option<PathBuf>,
    pub working_dir: Option<PathBuf>,
    pub extra_args: Vec<String>,
    pub copy: bool,
    pub force: bool,
}

#[derive(Debug, Clone)]
pub struct ConfigStore {
    root: PathBuf,
}

impl ConfigStore {
    pub fn from_env() -> Result<Self, ConfigError> {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return Ok(Self::new(PathBuf::from(xdg).join("gvpn")));
        }
        let home = std::env::var("HOME").map_err(|_| ConfigError::NoConfigDir)?;
        if home.is_empty() {
            return Err(ConfigError::NoConfigDir);
        }
        Ok(Self::new(PathBuf::from(home).join(".config").join("gvpn")))
    }

    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    pub fn profiles_root(&self) -> PathBuf {
        self.root.join("profiles")
    }

    pub fn profile_dir(&self, name: &str) -> PathBuf {
        self.profiles_root().join(name)
    }

    pub fn load(&self) -> Result<BTreeMap<String, ProfileConfig>, ConfigError> {
        let path = self.config_path();
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = fs::read_to_string(&path).map_err(|source| ConfigError::Io {
            path: path.clone(),
            source,
        })?;
        let parsed: ConfigFile =
            toml::from_str(&raw).map_err(|source| ConfigError::Parse { path, source })?;
        Ok(parsed.profiles)
    }

    fn save(&self, profiles: &BTreeMap<String, ProfileConfig>) -> Result<(), ConfigError> {
        fs::create_dir_all(&self.root).map_err(|source| ConfigError::Io {
            path: self.root.clone(),
            source,
        })?;
        let path = self.config_path();
        let file = ConfigFile {
            profiles: profiles.clone(),
        };
        let rendered = toml::to_string_pretty(&file)?;
        fs::write(&path, rendered).map_err(|source| ConfigError::Io { path, source })
    }

    pub fn get_resolved(&self, name: &str) -> Result<ResolvedProfile, ConfigError> {
        validate_profile_name(name)?;
        let profiles = self.load()?;
        let entry = profiles
            .get(name)
            .ok_or_else(|| ConfigError::ProfileNotFound(name.to_string()))?;
        Ok(self.resolve_entry(name, entry))
    }

    pub fn resolve_entry(&self, name: &str, entry: &ProfileConfig) -> ResolvedProfile {
        let base_dir = self.profile_dir(name);
        let config = resolve_path(&entry.config, &base_dir);
        let working_dir = match &entry.working_dir {
            Some(dir) => resolve_path(dir, &base_dir),
            None => config
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| base_dir.clone()),
        };

        ResolvedProfile {
            name: name.to_string(),
            config,
            ca: entry.ca.as_deref().map(|p| resolve_path(p, &base_dir)),
            auth_user_pass: entry
                .auth_user_pass
                .as_deref()
                .map(|p| resolve_path(p, &base_dir)),
            cert: entry.cert.as_deref().map(|p| resolve_path(p, &base_dir)),
            key: entry.key.as_deref().map(|p| resolve_path(p, &base_dir)),
            tls_crypt: entry
                .tls_crypt
                .as_deref()
                .map(|p| resolve_path(p, &base_dir)),
            pkcs12: entry.pkcs12.as_deref().map(|p| resolve_path(p, &base_dir)),
            working_dir,
            extra_args: entry.extra_args.clone(),
        }
    }

    pub fn add(&self, req: AddProfileRequest) -> Result<ResolvedProfile, ConfigError> {
        validate_profile_name(&req.name)?;
        let mut profiles = self.load()?;
        if profiles.contains_key(&req.name) && !req.force {
            return Err(ConfigError::ProfileExists(req.name));
        }

        let profile_dir = self.profile_dir(&req.name);
        if req.copy {
            ensure_private_dir(&self.profiles_root())?;
            ensure_private_dir(&profile_dir)?;
        }

        let store_path = |src: &Path, is_secret: bool| -> Result<String, ConfigError> {
            if !req.copy {
                return Ok(src.to_string_lossy().into_owned());
            }
            let file_name = src
                .file_name()
                .ok_or_else(|| ConfigError::InvalidSourcePath(src.to_path_buf()))?;
            let dest = profile_dir.join(file_name);
            fs::copy(src, &dest).map_err(|source| ConfigError::Io {
                path: dest.clone(),
                source,
            })?;
            let is_secret_ext = dest.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                e.eq_ignore_ascii_case("key")
                    || e.eq_ignore_ascii_case("pfx")
                    || e.eq_ignore_ascii_case("p12")
            });
            if is_secret || is_secret_ext {
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o600)).map_err(
                    |source| ConfigError::Io {
                        path: dest.clone(),
                        source,
                    },
                )?;
            }
            Ok(file_name.to_string_lossy().into_owned())
        };

        let entry = ProfileConfig {
            config: store_path(&req.config, false)?,
            ca: req
                .ca
                .as_deref()
                .map(|p| store_path(p, false))
                .transpose()?,
            auth_user_pass: req
                .auth_user_pass
                .as_deref()
                .map(|p| store_path(p, true))
                .transpose()?,
            cert: req
                .cert
                .as_deref()
                .map(|p| store_path(p, false))
                .transpose()?,
            key: req
                .key
                .as_deref()
                .map(|p| store_path(p, true))
                .transpose()?,
            tls_crypt: req
                .tls_crypt
                .as_deref()
                .map(|p| store_path(p, true))
                .transpose()?,
            pkcs12: req
                .pkcs12
                .as_deref()
                .map(|p| store_path(p, true))
                .transpose()?,
            working_dir: req.working_dir.map(|p| p.to_string_lossy().into_owned()),
            extra_args: req.extra_args,
        };

        let resolved = self.resolve_entry(&req.name, &entry);
        profiles.insert(req.name, entry);
        self.save(&profiles)?;
        Ok(resolved)
    }

    pub fn remove(&self, name: &str, purge: bool) -> Result<(), ConfigError> {
        validate_profile_name(name)?;
        let mut profiles = self.load()?;
        if profiles.remove(name).is_none() {
            return Err(ConfigError::ProfileNotFound(name.to_string()));
        }
        self.save(&profiles)?;
        if purge {
            let dir = self.profile_dir(name);
            if dir.exists() {
                fs::remove_dir_all(&dir).map_err(|source| ConfigError::Io { path: dir, source })?;
            }
        }
        Ok(())
    }

    pub fn orphaned_profile_dirs(&self) -> Result<Vec<String>, ConfigError> {
        let profiles = self.load()?;
        let root = self.profiles_root();
        if !root.exists() {
            return Ok(Vec::new());
        }
        let mut orphans = Vec::new();
        for entry in fs::read_dir(&root).map_err(|source| ConfigError::Io {
            path: root.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| ConfigError::Io {
                path: root.clone(),
                source,
            })?;
            let path = entry.path();
            if path.is_dir()
                && let Some(name) = entry.file_name().to_str()
                && !profiles.contains_key(name)
            {
                orphans.push(name.to_string());
            }
        }
        orphans.sort();
        Ok(orphans)
    }
}

pub fn validate_profile_name(name: &str) -> Result<(), ConfigError> {
    let valid = !name.is_empty()
        && name.len() <= MAX_PROFILE_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(ConfigError::InvalidProfileName(name.to_string()))
    }
}

pub fn check_file(path: &Path) -> FileCheck {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => FileCheck::Ok,
        Ok(_) => FileCheck::Missing,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => FileCheck::PermissionDenied,
        Err(_) => FileCheck::Missing,
    }
}

pub fn check_loose_secret_permissions(profile: &ResolvedProfile) -> Vec<(PathBuf, u32)> {
    let mut warnings = Vec::new();
    for secret in [
        &profile.auth_user_pass,
        &profile.key,
        &profile.tls_crypt,
        &profile.pkcs12,
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(meta) = fs::metadata(secret) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                warnings.push((secret.clone(), mode));
            }
        }
    }
    warnings
}

fn ensure_private_dir(path: &Path) -> Result<(), ConfigError> {
    fs::create_dir_all(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn resolve_path(raw: &str, base_dir: &Path) -> PathBuf {
    if let Some(stripped) = raw.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(stripped);
    }
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        path
    } else {
        base_dir.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn rejects_invalid_profile_names() {
        for bad in ["", "../evil", "a/b", "has space", &"a".repeat(65)] {
            assert!(
                validate_profile_name(bad).is_err(),
                "expected err for {bad:?}"
            );
        }
        for good in ["huracan", "serpro_1", "work-vpn", "A0_-z"] {
            assert!(
                validate_profile_name(good).is_ok(),
                "expected ok for {good:?}"
            );
        }
    }

    #[test]
    fn resolves_relative_and_absolute_paths_and_working_dir() {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::new(dir.path().to_path_buf());

        store
            .add(AddProfileRequest {
                name: "serpro".into(),
                config: PathBuf::from("serpro.conf"),
                ca: Some(PathBuf::from("serpro.ca")),
                auth_user_pass: None,
                cert: None,
                key: None,
                tls_crypt: Some(PathBuf::from("serpro.tls.key")),
                pkcs12: None,
                working_dir: None,
                extra_args: vec![],
                copy: false,
                force: false,
            })
            .unwrap();

        let resolved = store.get_resolved("serpro").unwrap();
        let expected_dir = dir.path().join("profiles").join("serpro");
        assert_eq!(resolved.config, expected_dir.join("serpro.conf"));
        assert_eq!(resolved.ca, Some(expected_dir.join("serpro.ca")));
        assert_eq!(
            resolved.tls_crypt,
            Some(expected_dir.join("serpro.tls.key"))
        );
        assert_eq!(resolved.working_dir, expected_dir);

        store
            .add(AddProfileRequest {
                name: "external".into(),
                config: PathBuf::from("/etc/openvpn/client/serpro.conf"),
                ca: None,
                auth_user_pass: None,
                cert: None,
                key: None,
                tls_crypt: None,
                pkcs12: None,
                working_dir: None,
                extra_args: vec![],
                copy: false,
                force: false,
            })
            .unwrap();

        let ext = store.get_resolved("external").unwrap();
        assert_eq!(ext.config, PathBuf::from("/etc/openvpn/client/serpro.conf"));
        assert_eq!(ext.working_dir, PathBuf::from("/etc/openvpn/client"));
    }

    #[test]
    fn add_with_copy_sets_strict_permissions_and_stores_relative_names() {
        let src = TempDir::new().unwrap();
        let cfg_dir = TempDir::new().unwrap();

        let ovpn = src.path().join("huracan.ovpn");
        let ca = src.path().join("huracan-ca.crt");
        let pass = src.path().join("pass.txt");
        let key = src.path().join("client.key");
        let tls = src.path().join("serpro.tls.key");
        for f in [&ovpn, &ca, &pass, &key, &tls] {
            fs::write(f, "dummy").unwrap();
            fs::set_permissions(f, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let store = ConfigStore::new(cfg_dir.path().to_path_buf());
        store
            .add(AddProfileRequest {
                name: "huracan".into(),
                config: ovpn,
                ca: Some(ca),
                auth_user_pass: Some(pass),
                cert: None,
                key: Some(key),
                tls_crypt: Some(tls),
                pkcs12: None,
                working_dir: None,
                extra_args: vec![],
                copy: true,
                force: false,
            })
            .unwrap();

        let profiles = store.load().unwrap();
        let p = &profiles["huracan"];
        assert_eq!(p.config, "huracan.ovpn");
        assert_eq!(p.ca.as_deref(), Some("huracan-ca.crt"));
        assert_eq!(p.auth_user_pass.as_deref(), Some("pass.txt"));
        assert_eq!(p.key.as_deref(), Some("client.key"));
        assert_eq!(p.tls_crypt.as_deref(), Some("serpro.tls.key"));

        let prof_dir = store.profile_dir("huracan");
        assert_eq!(
            fs::metadata(&prof_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(prof_dir.join("pass.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(prof_dir.join("client.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(prof_dir.join("serpro.tls.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn add_refuses_duplicate_without_force_and_overwrites_with_force() {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::new(dir.path().to_path_buf());

        let base_req = |config: &str, force: bool| AddProfileRequest {
            name: "huracan".into(),
            config: PathBuf::from(config),
            ca: None,
            auth_user_pass: None,
            cert: None,
            key: None,
            tls_crypt: None,
            pkcs12: None,
            working_dir: None,
            extra_args: vec![],
            copy: false,
            force,
        };

        store.add(base_req("a.ovpn", false)).unwrap();
        assert!(store.add(base_req("b.ovpn", false)).is_err());
        store.add(base_req("b.ovpn", true)).unwrap();
        assert_eq!(store.load().unwrap()["huracan"].config, "b.ovpn");
    }

    #[test]
    fn remove_keeps_profile_dir_without_purge_and_orphaned_dirs_lists_it() {
        let src = TempDir::new().unwrap();
        let cfg_dir = TempDir::new().unwrap();
        let ovpn = src.path().join("serpro.conf");
        fs::write(&ovpn, "client\n").unwrap();

        let store = ConfigStore::new(cfg_dir.path().to_path_buf());
        store
            .add(AddProfileRequest {
                name: "serpro".into(),
                config: ovpn.clone(),
                ca: None,
                auth_user_pass: None,
                cert: None,
                key: None,
                tls_crypt: None,
                pkcs12: None,
                working_dir: None,
                extra_args: vec![],
                copy: true,
                force: false,
            })
            .unwrap();

        store.remove("serpro", false).unwrap();
        assert!(!store.load().unwrap().contains_key("serpro"));
        assert!(store.profile_dir("serpro").exists());
        assert_eq!(store.orphaned_profile_dirs().unwrap(), vec!["serpro"]);

        store
            .add(AddProfileRequest {
                name: "serpro".into(),
                config: ovpn,
                ca: None,
                auth_user_pass: None,
                cert: None,
                key: None,
                tls_crypt: None,
                pkcs12: None,
                working_dir: None,
                extra_args: vec![],
                copy: true,
                force: true,
            })
            .unwrap();
        store.remove("serpro", true).unwrap();
        assert!(!store.profile_dir("serpro").exists());
        assert!(store.orphaned_profile_dirs().unwrap().is_empty());
    }

    #[test]
    fn check_file_distinguishes_missing_and_permission_denied() {
        let dir = TempDir::new().unwrap();
        assert_eq!(
            check_file(&dir.path().join("nope.ovpn")),
            FileCheck::Missing
        );

        let locked = dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        let secret = locked.join("serpro.conf");
        fs::write(&secret, "client\n").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let result = check_file(&secret);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result, FileCheck::PermissionDenied);
    }

    #[test]
    fn detects_loose_secret_permissions() {
        let dir = TempDir::new().unwrap();
        let loose = dir.path().join("pass.txt");
        let strict = dir.path().join("client.key");
        fs::write(&loose, "u\np\n").unwrap();
        fs::write(&strict, "key\n").unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&strict, fs::Permissions::from_mode(0o600)).unwrap();

        let profile = ResolvedProfile {
            name: "huracan".into(),
            config: dir.path().join("huracan.ovpn"),
            ca: None,
            auth_user_pass: Some(loose.clone()),
            cert: None,
            key: Some(strict),
            tls_crypt: None,
            pkcs12: None,
            working_dir: dir.path().to_path_buf(),
            extra_args: vec![],
        };

        let warnings = check_loose_secret_permissions(&profile);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].0, loose);
        assert_eq!(warnings[0].1, 0o644);
    }

    #[test]
    fn add_with_pkcs12_copy_sets_0600_and_checks_permissions() {
        let src = TempDir::new().unwrap();
        let cfg_dir = TempDir::new().unwrap();
        let ovpn = src.path().join("serpro.conf");
        let pfx = src.path().join("client.pfx");
        fs::write(&ovpn, "client\n").unwrap();
        fs::write(&pfx, "pfx-bytes").unwrap();
        fs::set_permissions(&pfx, fs::Permissions::from_mode(0o644)).unwrap();

        let store = ConfigStore::new(cfg_dir.path().to_path_buf());
        let resolved = store
            .add(AddProfileRequest {
                name: "serpro".into(),
                config: ovpn,
                ca: None,
                auth_user_pass: None,
                cert: None,
                key: None,
                tls_crypt: None,
                pkcs12: Some(pfx),
                working_dir: None,
                extra_args: vec![],
                copy: true,
                force: false,
            })
            .unwrap();

        assert_eq!(
            store.load().unwrap()["serpro"].pkcs12.as_deref(),
            Some("client.pfx")
        );
        let copied_pfx = resolved.pkcs12.as_ref().expect("pkcs12 should resolve");
        assert_eq!(
            fs::metadata(copied_pfx).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(check_loose_secret_permissions(&resolved).is_empty());

        fs::set_permissions(copied_pfx, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(check_loose_secret_permissions(&resolved).len(), 1);
    }
}
