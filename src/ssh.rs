//! OpenSSH owns all private key operations, passphrase prompts and SSH sessions.
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use sha2::{Digest, Sha256};

use crate::gateway::{Account, Target, host};

mod login;
pub use login::LoginText;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Identity {
    File(PathBuf),
    Defaults,
}

impl Identity {
    pub fn label(&self) -> String {
        match self {
            Self::File(path) => path.display().to_string(),
            Self::Defaults => "OpenSSH default keys and agent".to_owned(),
        }
    }
}

pub fn directory() -> Result<PathBuf> {
    Ok(env::home_dir()
        .context("Cannot locate home directory")?
        .join(".ssh"))
}

fn companion(path: &Path) -> PathBuf {
    let mut filename = path.as_os_str().to_owned();
    filename.push(".pub");
    PathBuf::from(filename)
}

pub fn identity_path(input: &Path, new: bool) -> Result<PathBuf> {
    ensure!(!input.as_os_str().is_empty(), "Enter a key path");
    let mut path = if let Ok(suffix) = input.strip_prefix("~") {
        env::home_dir()
            .context("Cannot locate home directory")?
            .join(suffix)
    } else {
        std::path::absolute(input)?
    };
    let name = path.to_str().context("Use a UTF-8 key path")?;
    ensure!(
        !name.contains(char::is_control) && !name.contains('%') && !name.contains("${"),
        "Use a plain filename without control characters or SSH substitutions"
    );
    if path.extension().is_some_and(|e| e == "pub") {
        ensure!(!new, "Choose a private key filename without .pub");
        path.set_extension("");
    }
    if new {
        for candidate in [path.clone(), companion(&path)] {
            match candidate.symlink_metadata() {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
                Ok(_) => bail!(
                    "{} already exists. Choose another filename.",
                    candidate.display()
                ),
            }
        }
    } else {
        ensure!(
            path.is_file(),
            "Private key file not found at {}",
            path.display()
        );
    }
    Ok(path)
}

pub fn discover(dir: &Path) -> Result<Vec<PathBuf>> {
    if !dir.is_dir() {
        return Ok(vec![]);
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".pub")
            && !name.contains(char::is_control)
            && (name.starts_with("id_") || companion(&path).is_file())
            && path.is_file()
        {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

#[derive(Debug, PartialEq)]
pub struct PublicKey {
    pub openssh: String,
    pub fingerprint: String,
}

impl PublicKey {
    pub fn parse(data: &[u8]) -> Result<Self> {
        // Ignore comments. The first field inside the SSH wire blob is the key type.
        let mut parts = data
            .split(|c| c.is_ascii_whitespace())
            .filter(|s| !s.is_empty());
        let kind = std::str::from_utf8(parts.next().context("Missing key type")?)?;
        let encoded = std::str::from_utf8(parts.next().context("Missing key data")?)?;
        let blob = STANDARD
            .decode(encoded)
            .context("Invalid OpenSSH public key")?;
        ensure!(
            kind.is_ascii()
                && blob.len() > 4 + kind.len()
                && blob[..4] == (kind.len() as u32).to_be_bytes()
                && &blob[4..4 + kind.len()] == kind.as_bytes(),
            "Invalid SSH key type"
        );
        let digest = STANDARD_NO_PAD.encode(Sha256::digest(blob));
        Ok(Self {
            openssh: format!("{kind} {encoded}"),
            fingerprint: format!("SHA256:{digest}"),
        })
    }

    pub fn abbreviated(&self) -> String {
        let s = &self.openssh;
        if s.len() <= 10 {
            return s.clone();
        }
        format!("{}...{}", &s[..10], &s[s.len() - 10..])
    }
}

// A sidecar is sufficient for deciding whether to offer registration. Never
// prompt for a passphrase or send this potentially stale file to Warpgate.
pub fn public_key_hint(path: &Path) -> Option<PublicKey> {
    let file = companion(path);
    if file.is_file()
        && let Ok(data) = fs::read(file)
        && let Ok(key) = PublicKey::parse(&data)
    {
        return Some(key);
    }
    derive_public_key(path, false).ok()
}

pub fn public_key(path: &Path) -> Result<PublicKey> {
    // Always derive the actual key before registering it.
    derive_public_key(path, true)
}

fn derive_public_key(path: &Path, interactive: bool) -> Result<PublicKey> {
    let mut command = Command::new("ssh-keygen");
    if interactive {
        command.stdin(Stdio::inherit()).stderr(Stdio::inherit());
    } else {
        command
            .args(["-P", ""])
            .stdin(Stdio::null())
            .stderr(Stdio::null());
    }
    let output = command
        .args(["-y", "-f"])
        .arg(identity_path(path, false)?)
        .output()
        .context("Could not run ssh-keygen")?;
    ensure!(
        output.status.success(),
        "Could not unlock the selected SSH key"
    );
    PublicKey::parse(&output.stdout)
}

pub fn generate(path: &Path) -> Result<PublicKey> {
    generate_with(path, Command::new("ssh-keygen"))
}

fn generate_with(path: &Path, mut keygen: Command) -> Result<PublicKey> {
    let path = identity_path(path, true)?;
    let parent = path.parent().context("Missing parent directory")?;
    let mut dirs = fs::DirBuilder::new();
    let mut staging = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        dirs.mode(0o700);
        staging.permissions(fs::Permissions::from_mode(0o700));
    }
    dirs.recursive(true).create(parent)?;
    let dir = staging.prefix(".warpgate-").tempdir_in(parent)?;
    let tmp = dir.path().join("identity");
    let status = keygen
        .args(["-q", "-t", "ed25519", "-C", "warp", "-f"])
        .arg(&tmp)
        .status()
        .context("Could not run ssh-keygen")?;
    ensure!(
        status.success(),
        "Key creation canceled or ssh-keygen failed"
    );
    let key = PublicKey::parse(&fs::read(companion(&tmp))?)?;
    // hard_link never replaces an existing file, even if it appeared during keygen.
    fs::hard_link(&tmp, &path)
        .context("Could not save the private key without overwriting a file")?;
    fs::hard_link(companion(&tmp), companion(&path)).with_context(|| {
        format!(
            "Private key saved at {}, but could not save the public file",
            path.display()
        )
    })?;
    Ok(key)
}

pub fn command(
    account: &Account,
    target: &Target,
    identity: &Identity,
    login: LoginText,
) -> Result<Command> {
    let mut cmd = transport(
        account,
        target,
        identity,
        if login.remote_command().is_some() {
            &["-t"]
        } else {
            &[]
        },
    )?;
    if let Some(script) = login.remote_command() {
        cmd.arg(script);
    }
    Ok(cmd)
}

pub fn transport(
    account: &Account,
    target: &Target,
    identity: &Identity,
    options: &[&str],
) -> Result<Command> {
    let mut cmd = Command::new("ssh");
    cmd.args(["-F", "none", "-p"]).arg(account.port.to_string());
    if let Identity::File(path) = identity {
        cmd.args(["-o", "IdentitiesOnly=yes", "-i"])
            .arg(identity_path(path, false)?);
    }
    cmd.args(options);
    cmd.arg("-l")
        .arg(format!("{}:{}", account.username, target.name))
        .arg("--")
        .arg(host(&account.host)?);
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn account() -> Account {
        Account {
            username: "alice@work".into(),
            host: "gate.example".into(),
            port: 2222,
            can_enroll: true,
        }
    }
    fn target(name: &str) -> Target {
        Target {
            name: name.into(),
            group: String::new(),
            description: String::new(),
        }
    }

    #[test]
    fn discovery_and_paths() {
        let dir = tempdir().unwrap();
        for file in [
            "work key",
            "work key.pub",
            "id_rsa",
            "config",
            "known_hosts",
            "orphan.pub",
        ] {
            fs::write(dir.path().join(file), "").unwrap();
        }
        let path = dir.path().join("work key");
        assert_eq!(
            discover(dir.path()).unwrap(),
            vec![dir.path().join("id_rsa"), path.clone()]
        );
        assert_eq!(identity_path(&companion(&path), false).unwrap(), path);
        assert!(identity_path(&dir.path().join("orphan.pub"), false).is_err());
        assert!(identity_path(&dir.path().join("id_%h"), true).is_err());
    }

    #[test]
    fn refuses_existing_private_or_public_half() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("key");
        for existing in [&path, &companion(&path)] {
            fs::write(existing, "keep").unwrap();
            assert!(generate(&path).is_err());
            assert_eq!(fs::read_to_string(existing).unwrap(), "keep");
            fs::remove_file(existing).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_dangling_link() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("id_test");
        std::os::unix::fs::symlink("missing", companion(&path)).unwrap();
        assert!(generate(&path).is_err());
        assert!(companion(&path).is_symlink());
    }

    #[test]
    fn key_and_device_are_passed_as_arguments() {
        let command = command(
            &account(),
            &target("vm; echo 'test'"),
            &Identity::Defaults,
            LoginText {
                system_banner: true,
                ..Default::default()
            },
        )
        .unwrap();
        let args = command
            .get_args()
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            args,
            [
                "-F",
                "none",
                "-p",
                "2222",
                "-l",
                "alice@work:vm; echo 'test'",
                "--",
                "gate.example"
            ]
        );
    }

    #[test]
    fn clean_login_uses_a_fixed_command_and_a_terminal() -> Result<()> {
        let cmd = command(
            &account(),
            &target("vm; echo 'test'"),
            &Identity::Defaults,
            LoginText::default(),
        )?;
        let args = cmd
            .get_args()
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            &args[4..],
            &[
                "-t",
                "-l",
                "alice@work:vm; echo 'test'",
                "--",
                "gate.example",
                r#"printf '\033[2J\033[H'; exec "$SHELL" -l"#
            ]
        );
        Ok(())
    }

    #[test]
    fn registration_check_does_not_need_to_unlock_an_encrypted_key() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("locked");
        let mut keygen = Command::new("ssh-keygen");
        keygen.args(["-N", "test-only"]);
        let key = generate_with(&path, keygen)?;
        assert_eq!(public_key_hint(&path), Some(key));
        fs::remove_file(companion(&path))?;
        assert_eq!(public_key_hint(&path), None);
        Ok(())
    }

    #[test]
    fn real_openssh_fingerprint_and_configuration() -> Result<()> {
        let dir = tempdir()?;
        let path = dir.path().join("temporary key");
        // Only the disposable test key gets a non-interactive passphrase.
        let mut keygen = Command::new("ssh-keygen");
        keygen.args(["-N", ""]);
        let generated = generate_with(&path, keygen)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o077, 0);
        }
        assert_eq!(generated, PublicKey::parse(&fs::read(companion(&path))?)?);
        assert_eq!(public_key_hint(&path).as_ref(), Some(&generated));
        let fingerprint = Command::new("ssh-keygen")
            .arg("-lf")
            .arg(companion(&path))
            .output()?;
        assert!(String::from_utf8(fingerprint.stdout)?.contains(&generated.fingerprint));
        fs::remove_file(companion(&path))?;
        assert_eq!(public_key_hint(&path).as_ref(), Some(&generated));
        assert_eq!(generated, public_key(&path)?);
        assert_eq!(generated.openssh.split_whitespace().count(), 2);
        let command = command(
            &account(),
            &target("edge router"),
            &Identity::File(path.clone()),
            LoginText::default(),
        )?;
        let output = Command::new("ssh")
            .arg("-G")
            .args(command.get_args())
            .output()?;
        assert!(output.status.success());
        let config = String::from_utf8(output.stdout)?;
        for expected in [
            "user alice@work:edge router",
            "port 2222",
            "hostname gate.example",
            "identitiesonly yes",
            "stricthostkeychecking ask",
            "requesttty true",
            &format!("identityfile {}", path.display()),
        ] {
            assert!(config.lines().any(|line| line == expected), "{expected}");
        }
        Ok(())
    }

    #[test]
    fn rejects_non_public_data() {
        assert!(PublicKey::parse(b"-----BEGIN OPENSSH PRIVATE KEY-----").is_err());
        assert!(PublicKey::parse(b"ssh-ed25519 AA==").is_err());
        assert!(PublicKey::parse(b"").is_err());
    }
}
