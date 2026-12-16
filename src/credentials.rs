//! Local interactive credential storage under `~/.config/sentrytower/` (`0600` file
//! plus optional macOS Keychain integration via `security` CLI).
//!
//! Compiled ONLY under `--features tui` (completely absent in headless builds) and
//! strictly independent of `~/.allen/` (D23).

use crate::config::config_home;
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
const KEYCHAIN_SERVICE: &str = "io.nationalcompute.sentrytower";
#[cfg(target_os = "macos")]
const KEYCHAIN_ACCOUNT: &str = "api-key";

pub fn credentials_file_path() -> PathBuf {
    config_home().join("credentials")
}

/// Reads a locally stored API key from `~/.config/sentrytower/credentials` or,
/// when `use_keychain` is enabled on macOS, the system keychain.
pub fn read_stored_api_key(use_keychain: bool) -> Option<(String, String)> {
    if use_keychain && let Some(val) = read_macos_keychain() {
        return Some((val, "keychain".to_owned()));
    }
    let path = credentials_file_path();
    let content = std::fs::read_to_string(&path).ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((_, rhs)) = trimmed.split_once('=') {
            let val = rhs.trim().trim_matches('"');
            if !val.is_empty() {
                return Some((val.to_owned(), format!("file: {}", path.display())));
            }
        }
    }
    None
}

/// Persists an API key atomically to `~/.config/sentrytower/credentials` with mode `0600`.
pub fn save_credentials_file(api_key: &str) -> Result<PathBuf, String> {
    let trimmed = api_key.trim();
    if trimmed.is_empty() {
        return Err("API key must not be empty".to_owned());
    }
    let path = credentials_file_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension("tmp");
    let body = format!(
        "# SentryTower local provider credential (mode 0600)\nSENTRYTOWER_API_KEY={trimmed}\n"
    );
    write_secret_file(&tmp, body.as_bytes())?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("cannot replace credentials: {e}"))?;
    Ok(path)
}

#[cfg(unix)]
fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot open credentials file: {e}"))?;
    file.write_all(bytes)
        .map_err(|e| format!("cannot write credentials: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("cannot sync credentials: {e}"))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("cannot write credentials: {e}"))
}

#[cfg(target_os = "macos")]
fn read_macos_keychain() -> Option<String> {
    let out = std::process::Command::new("security")
        .args([
            "find-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            KEYCHAIN_ACCOUNT,
            "-w",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg(not(target_os = "macos"))]
fn read_macos_keychain() -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
pub fn save_macos_keychain(api_key: &str) -> Result<(), String> {
    let status = std::process::Command::new("security")
        .args([
            "add-generic-password",
            "-U",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            KEYCHAIN_ACCOUNT,
            "-w",
            api_key.trim(),
        ])
        .status()
        .map_err(|e| format!("security command failed: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("macOS keychain rejected saving the API key".to_owned())
    }
}

#[cfg(not(target_os = "macos"))]
pub fn save_macos_keychain(_api_key: &str) -> Result<(), String> {
    Err("system keychain storage is available on macOS only".to_owned())
}

/// Non-secret summary of locally available credentials across supported providers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CredentialSummary {
    pub codex_source: Option<String>,
    pub codex_needs_relogin: bool,
    pub openai_env: bool,
    pub openrouter_env: bool,
    pub generic_env: bool,
    pub stored_file_or_keychain: Option<String>,
}

/// Detects available local credentials without returning any secret token values.
#[must_use]
pub fn detect_provider_credential_summary(use_keychain: bool) -> CredentialSummary {
    let codex = crate::codex::codex_auth_status();
    let has_nonempty_env = |name: &str| {
        std::env::var(name)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
    };
    CredentialSummary {
        codex_source: codex.source.clone(),
        codex_needs_relogin: codex.needs_relogin(),
        openai_env: has_nonempty_env("OPENAI_API_KEY"),
        openrouter_env: has_nonempty_env("OPENROUTER_API_KEY"),
        generic_env: has_nonempty_env("SENTRYTOWER_API_KEY"),
        stored_file_or_keychain: read_stored_api_key(use_keychain).map(|(_, src)| src),
    }
}
