//! Non-secret connection preferences, scoped to the normalized HTTPS origin.
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::{
    Args,
    browser::Browser,
    gateway,
    ssh::{self, Identity},
};

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    #[serde(skip)]
    path: Option<PathBuf>,
    pub last_server: Option<String>,
    pub last_ssh_server: Option<String>,
    servers: BTreeMap<String, Profile>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Profile {
    pub browser: Browser,
    pub keep_browser_open: bool,
    pub ssh_host: Option<String>,
    pub ssh_port: Option<u16>,
    pub settings: Settings,
    username: Option<String>,
    identity: Option<Identity>,
    recent: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Settings {
    pub theme: crate::theme::Theme,
    pub ssh: ssh::LoginText,
    pub sftp: SftpColumns,
    pub show_account: bool,
    pub show_disconnect: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: crate::theme::Theme::default(),
            ssh: ssh::LoginText::default(),
            sftp: SftpColumns::default(),
            show_account: true,
            show_disconnect: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct SftpColumns {
    pub permissions: bool,
    pub size: bool,
    pub owner: bool,
    pub group: bool,
    pub modified: bool,
}

impl Default for SftpColumns {
    fn default() -> Self {
        Self {
            permissions: true,
            size: true,
            owner: false,
            group: false,
            modified: false,
        }
    }
}

impl Config {
    pub fn recent(&self, origin: &str, username: &str) -> Vec<String> {
        self.servers
            .get(origin)
            .filter(|p| p.username.as_deref() == Some(username))
            .map(|p| p.recent.clone())
            .unwrap_or_default()
    }

    pub fn connected(&mut self, origin: &str, username: &str, name: &str) -> Result<()> {
        let profile = self.servers.entry(origin.into()).or_default();
        if profile.username.as_deref() != Some(username) {
            profile.recent.clear();
            profile.identity = None;
            profile.username = Some(username.into());
        }
        profile.recent.retain(|item| item != name);
        profile.recent.insert(0, name.into());
        profile.recent.truncate(10);
        self.last_ssh_server = Some(origin.into());
        if let Some(path) = &self.path {
            self.write(path)?;
        }
        Ok(())
    }

    pub fn temporary(&self) -> bool {
        self.path.is_none()
    }

    pub fn settings(&self, origin: &str) -> Settings {
        self.servers
            .get(origin)
            .map(|p| p.settings)
            .unwrap_or_default()
    }

    pub fn load() -> Result<Self> {
        let root = dirs::config_dir().context("Cannot locate the config directory")?;
        Self::load_from(&root)
    }

    fn load_from(root: &Path) -> Result<Self> {
        let path = root.join("warp/config.toml");
        if path.try_exists()? {
            return Self::read(path);
        }
        // Import previous settings on the first save, leaving the original intact.
        let mut cfg = Self::read(root.join("warpgate-tui/config.toml"))?;
        cfg.path = Some(path);
        Ok(cfg)
    }

    fn read(path: PathBuf) -> Result<Self> {
        let mut cfg = match fs::read_to_string(&path) {
            Ok(data) => toml::from_str::<Self>(&data)
                .with_context(|| format!("Invalid settings in {}", path.display()))?,
            Err(e) if e.kind() == ErrorKind::NotFound => Self::default(),
            Err(e) => return Err(e).with_context(|| format!("Cannot read {}", path.display())),
        };
        cfg.path = Some(path);
        Ok(cfg)
    }

    pub fn configure(&mut self, origin: &str, args: &Args) -> Result<Profile> {
        let profile = self.servers.entry(origin.into()).or_default();
        if let Some(browser) = args.browser {
            profile.browser = browser;
        }
        if let Some(keep) = args.keep_browser_open {
            profile.keep_browser_open = keep;
        }
        if let Some(host) = &args.ssh_host {
            profile.ssh_host = Some(host.clone());
        }
        if let Some(port) = args.ssh_port {
            profile.ssh_port = Some(port);
        }
        if let Some(host) = &profile.ssh_host {
            profile.ssh_host = Some(gateway::host(host)?);
        }
        ensure!(profile.ssh_port != Some(0), "Invalid saved SSH port");
        Ok(profile.clone())
    }

    pub fn remember(
        &mut self,
        origin: &str,
        username: &str,
        identity: Option<&Identity>,
    ) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        self.last_server = Some(origin.into());
        let profile = self.servers.entry(origin.into()).or_default();
        if profile.username.as_deref() != Some(username) {
            profile.recent.clear();
        }
        profile.username = Some(username.into());
        profile.identity = identity.cloned();

        self.write(path)
    }

    pub fn save_settings(&mut self, origin: &str, settings: Settings) -> Result<()> {
        self.servers.entry(origin.into()).or_default().settings = settings;
        if let Some(path) = &self.path {
            self.write(path)?;
        }
        Ok(())
    }

    fn write(&self, path: &Path) -> Result<()> {
        let parent = path.parent().context("Missing config directory")?;
        let mut dir = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.recursive(true).create(parent)?;
        let mut file = NamedTempFile::new_in(parent)?;
        file.write_all(toml::to_string_pretty(self)?.as_bytes())?;
        file.as_file().sync_all()?;
        file.persist(path)
            .with_context(|| format!("Cannot save {}", path.display()))?;
        Ok(())
    }
    pub fn identity(&self, origin: &str, username: &str) -> Result<Option<Identity>> {
        let Some(profile) = self.servers.get(origin) else {
            return Ok(None);
        };
        if profile.username.as_deref() != Some(username) {
            return Ok(None);
        }
        match &profile.identity {
            Some(Identity::File(path)) => {
                Ok(Some(Identity::File(ssh::identity_path(path, false)?)))
            }
            choice => Ok(choice.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    const A: &str = "https://gate.example:8888";
    const B: &str = "https://gate.example:9999";

    #[test]
    fn upgrade_reads_old_settings_and_saves_only_to_warp() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let legacy = dir.path().join("warpgate-tui/config.toml");
        Config::read(legacy.clone())?.remember(A, "alice", None)?;
        let original = fs::read(&legacy)?;

        let mut config = Config::load_from(dir.path())?;
        assert_eq!(config.last_server.as_deref(), Some(A));
        assert!(!dir.path().join("warp/config.toml").exists());
        config.remember(B, "bob", None)?;
        assert_eq!(fs::read(legacy)?, original);
        let saved = Config::load_from(dir.path())?;
        assert_eq!(saved.last_server.as_deref(), Some(B));
        assert_eq!(saved.servers[A].username.as_deref(), Some("alice"));
        Ok(())
    }

    #[test]
    fn round_trip_keeps_settings_scoped_to_server_and_key_to_account() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("app/config.toml");
        let key = dir.path().join("key");
        fs::write(&key, "private-test-data")?;
        let identity = Identity::File(key.clone());
        let mut config = Config::read(file.clone())?;
        let args = Args::try_parse_from([
            "tui",
            "--browser",
            "firefox",
            "--ssh-host",
            "ssh.example",
            "--ssh-port",
            "2201",
            "--keep-browser-open",
        ])?;
        config.configure(A, &args)?;
        assert!(!file.exists());
        config.remember(A, "alex", Some(&identity))?;
        let data = fs::read_to_string(&file)?;
        assert!(!data.contains("private-test-data"));
        assert!(!data.contains("token"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(file.metadata()?.permissions().mode() & 0o077, 0);
        }

        let mut config = Config::read(file.clone())?;
        assert_eq!(config.last_server.as_deref(), Some(A));
        let plain = Args::try_parse_from(["tui"])?;
        let profile = config.configure(A, &plain)?;
        assert!(profile.keep_browser_open);
        assert_eq!(profile.browser, Browser::Firefox);
        assert_eq!(profile.ssh_port, Some(2201));
        assert_eq!(profile.ssh_host.as_deref(), Some("ssh.example"));
        assert_eq!(config.identity(A, "alex")?, Some(identity));
        assert_eq!(config.identity(A, "bob")?, None);
        let other = config.configure(B, &plain)?;
        assert_eq!(other.browser, Browser::Auto);
        assert!(other.ssh_host.is_none() && other.ssh_port.is_none());
        assert_eq!(config.identity(B, "alex")?, None);
        config.remember(B, "alex", Some(&Identity::Defaults))?;

        let mut config = Config::read(file)?;
        assert_eq!(config.last_server.as_deref(), Some(B));
        assert_eq!(config.identity(B, "alex")?, Some(Identity::Defaults));
        let args = Args::try_parse_from([
            "tui",
            "--browser",
            "auto",
            "--ssh-port",
            "2202",
            "--keep-browser-open=false",
        ])?;
        let updated = config.configure(A, &args)?;
        assert_eq!(updated.browser, Browser::Auto);
        assert_eq!(updated.ssh_port, Some(2202));
        assert!(!updated.keep_browser_open);
        fs::remove_file(key)?;
        assert!(config.identity(A, "alex").is_err());
        Ok(())
    }

    #[test]
    fn recent_connections_are_bounded_ordered_and_private_to_the_account() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("settings.toml");
        let mut cfg = Config::read(path.clone())?;
        for i in 0..12 {
            cfg.connected(A, "alex", &format!("vm{i}"))?;
        }
        cfg.connected(A, "alex", "vm8")?;
        cfg.remember(B, "alex", None)?;
        let mut cfg = Config::read(path)?;
        assert_eq!(cfg.last_ssh_server.as_deref(), Some(A));
        let names = cfg.recent(A, "alex");
        assert_eq!(names.len(), 10);
        assert_eq!(names[..2], ["vm8", "vm11"]);
        assert_eq!(names.iter().filter(|n| n.as_str() == "vm8").count(), 1);
        assert!(cfg.recent(B, "alex").is_empty());
        assert!(cfg.recent(A, "new-user").is_empty());
        cfg.remember(A, "new-user", None)?;
        assert!(cfg.recent(A, "new-user").is_empty());
        Ok(())
    }

    #[test]
    fn settings_default_clean_and_persist_per_server() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config.toml");
        fs::write(&path, format!("[servers.'{A}']\nssh_port = 2222\n"))?;
        let mut config = Config::read(path.clone())?;
        let mut settings = config.settings(A);
        assert_eq!(settings, Settings::default());
        settings.theme = crate::theme::Theme::Paper;
        assert!(settings.sftp.permissions && settings.sftp.size);
        settings.sftp.permissions = false;
        settings.sftp.modified = true;
        settings.ssh.route = true;
        settings.ssh.motd = true;
        settings.show_account = false;
        config.save_settings(A, settings)?;
        let config = Config::read(path)?;
        assert_eq!(config.settings(A), settings);
        assert_eq!(config.settings(B), Settings::default());
        assert_eq!(config.servers[A].ssh_port, Some(2222));
        Ok(())
    }

    #[test]
    fn malformed_config_is_not_replaced_and_no_save_does_not_write() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("config.toml");
        fs::write(&path, "broken = [")?;
        assert!(Config::read(path.clone()).is_err());
        assert_eq!(fs::read_to_string(path)?, "broken = [");
        let mut config = Config::default();
        config.remember(A, "alex", Some(&Identity::Defaults))?;
        assert!(config.last_server.is_none());
        assert_eq!(config.identity(A, "alex")?, None);
        Ok(())
    }
}
