//! Commands that don't need the full-screen picker.
use std::{
    ffi::OsStr,
    io::{self, IsTerminal, Write},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use clap_complete::{CompletionCandidate, Shell, env::Shells};

use crate::{
    Args, Config, Gateway, Target,
    browser::{self, Browser, Driver, LoginUi, SavedLogin},
    gateway, sign_in, signed_out,
};

pub const COMPLETE_VAR: &str = "WARP_COMPLETE";

pub fn completions(shell: Shell) -> Result<()> {
    Shells::builtins()
        .completer(&shell.to_string())
        .context("Unsupported shell")?
        .write_registration(
            COMPLETE_VAR,
            "warp",
            "warp",
            "warp",
            &mut io::stdout().lock(),
        )?;
    Ok(())
}

pub fn complete_device(current: &OsStr) -> Vec<CompletionCandidate> {
    // Completion must never open the browser or prompt to unlock a keyring.
    let words = std::env::args_os().skip_while(|s| s != "--").skip(1);
    let Ok(args) = Args::try_parse_from(words) else {
        return Vec::new();
    };
    if args.no_save {
        return Vec::new();
    }
    let Ok((config, origin)) = settings(&args) else {
        return Vec::new();
    };
    let prefix = current.to_string_lossy().to_lowercase();
    config
        .device_names(&origin)
        .iter()
        .filter(|name| name.to_lowercase().starts_with(&prefix))
        .map(CompletionCandidate::new)
        .collect()
}

fn settings(args: &Args) -> Result<(Config, String)> {
    let config = if args.no_save {
        Config::default()
    } else {
        Config::load()?
    };
    let address = args
        .server
        .as_ref()
        .or(config.last_server.as_ref())
        .context("No Warpgate server selected. Run warp first or set WARPGATE_URL.")?;
    let origin = gateway::origin(address)?;
    Ok((config, origin))
}

struct ConsoleLogin {
    interactive: bool,
    last_hint: String,
}

impl LoginUi for ConsoleLogin {
    fn message(&mut self, title: &str, hint: &str) -> Result<()> {
        if self.interactive && hint != self.last_hint {
            eprintln!("{title}\n{hint}");
            self.last_hint = hint.to_owned();
        }
        Ok(())
    }

    fn wait_for_login(&self, timeout: Duration) -> Result<()> {
        std::thread::sleep(timeout);
        Ok(())
    }
}

pub fn list(args: &Args, json: bool, group: Option<&str>) -> Result<()> {
    let (mut config, origin) = settings(args)?;
    let mut profile = config.configure(&origin, args);
    profile.browser = profile.browser.resolve(&origin)?;
    let interactive = io::stdin().is_terminal() && io::stderr().is_terminal();
    let mut login = None;
    let mut cached = None;
    if !args.no_save && profile.browser == Browser::System {
        match SavedLogin::resume(&origin) {
            Ok((store, saved)) => {
                cached = saved;
                login = Some(store);
            }
            Err(err) if !interactive => return Err(err),
            Err(_) => eprintln!("Keyring unavailable. Login is temporary."),
        }
    }

    let (mut api, account, targets) = loop {
        let resuming = cached.is_some();
        ensure!(
            resuming || interactive,
            "No valid saved login. Run warp in a terminal to sign in."
        );
        let mut ui = ConsoleLogin {
            interactive: !resuming,
            last_hint: String::new(),
        };
        let result =
            sign_in(&mut ui, &profile, &origin, cached.take()).and_then(|(api, account)| {
                let targets = api.targets(&account)?;
                Ok((api, account, targets))
            });
        match result {
            Err(err) if resuming && signed_out(&err) => {
                if let Some(store) = &login {
                    store.clear()?;
                }
            }
            result => break result?,
        }
    };
    config.cache_devices(&origin, &account.username, &targets);
    if let Err(err) = config.save() {
        eprintln!("Could not save settings: {err}");
    } else if let (Some(store), Driver::System(user)) = (login, &mut api.browser)
        && user.save(&store).is_err()
    {
        eprintln!("Could not save login. Login is temporary.");
    }
    write_targets(io::stdout().lock(), &targets, json, group)
}

fn write_targets(
    mut out: impl Write,
    targets: &[Target],
    json: bool,
    group: Option<&str>,
) -> Result<()> {
    let selected: Vec<_> = targets
        .iter()
        .filter(|t| group.is_none_or(|g| t.group.eq_ignore_ascii_case(g)))
        .collect();
    if json {
        serde_json::to_writer(&mut out, &selected)?;
        writeln!(out)?;
    } else {
        let names = selected
            .iter()
            .map(|t| t.name.chars().count())
            .max()
            .unwrap_or(0)
            .max(4);
        let groups = selected
            .iter()
            .map(|t| t.group.chars().count())
            .max()
            .unwrap_or(0)
            .max(5);
        writeln!(out, "{:names$}  {:groups$}  DESCRIPTION", "NAME", "GROUP")?;
        for t in selected {
            writeln!(
                out,
                "{:names$}  {:groups$}  {}",
                t.name, t.group, t.description
            )?;
        }
    }
    Ok(())
}

pub fn doctor(args: &Args) -> Result<()> {
    let mut failed = false;
    for binary in ["ssh", "ssh-keygen"] {
        match which::which(binary) {
            Ok(path) => println!("[ok] {binary}  {}", path.display()),
            Err(_) => {
                failed = true;
                println!("[fail] {binary} missing from PATH. Install OpenSSH.");
            }
        }
    }
    let (mut config, origin) = settings(args)?;
    let profile = config.configure(&origin, args);
    browser::probe(&origin)
        .with_context(|| format!("Cannot reach the Warpgate API at {origin}"))?;
    println!("[ok] Warpgate API  {origin}");
    let browser = profile.browser.resolve(&origin)?;
    if browser == Browser::System {
        println!("[ok] Sign-in mode  default browser");
        if !args.no_save {
            match SavedLogin::open(&origin).and_then(|store| store.load())? {
                None => println!("[info] No saved login. Run warp to sign in."),
                Some(user) => {
                    let api = Gateway {
                        browser: user,
                        origin: origin.clone(),
                    };
                    let account = api
                        .account()?
                        .context("Saved login expired. Run warp to sign in again.")?;
                    println!("[ok] Saved login  {}", account.address());
                    let targets = api.targets(&account)?;
                    println!("[ok] {} accessible SSH devices", targets.len());
                    if let Some(key) = config.identity(&origin, &account.username)? {
                        println!("[ok] SSH identity  {}", key.label());
                    }
                }
            }
        }
    } else {
        let (_, executable) = browser.executable()?;
        println!("[ok] Managed sign-in  {}", executable.display());
    }
    ensure!(!failed, "Missing OpenSSH dependencies");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Command;

    #[test]
    fn list_supports_group_filter_and_json() -> Result<()> {
        let args = Args::try_parse_from(["warp", "list", "--group", "OPS", "--json"])?;
        let Some(Command::List { json, group }) = args.command else {
            panic!("expected list")
        };
        let targets = [
            Target {
                name: "Docker VM".into(),
                group: "Ops".into(),
                description: "A \"test\"".into(),
            },
            Target {
                name: "Staging".into(),
                group: "Dev".into(),
                description: String::new(),
            },
        ];
        let mut out = Vec::new();
        write_targets(&mut out, &targets, json, group.as_deref())?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out)?,
            serde_json::json!([{"name":"Docker VM","group":"Ops","description":"A \"test\""}])
        );
        out.clear();
        write_targets(&mut out, &targets, true, Some("Missing"))?;
        assert_eq!(out, b"[]\n");
        out.clear();
        write_targets(&mut out, &targets, false, None)?;
        let table = String::from_utf8(out)?;
        assert_eq!(table.lines().count(), 3);
        assert_eq!(
            table.find("GROUP"),
            table.lines().nth(1).unwrap().find("Ops")
        );
        Ok(())
    }

    #[test]
    fn commands_accept_quoted_names_and_server_selection() -> Result<()> {
        let args =
            Args::try_parse_from(["warp", "gate.example", "ssh", "Docker VM", "-i", "id_test"])?;
        assert_eq!(args.server.as_deref(), Some("gate.example"));
        assert!(matches!(args.command, Some(Command::Ssh { device: Some(d) }) if d == "Docker VM"));
        assert_eq!(args.identity.unwrap().to_str(), Some("id_test"));
        assert!(matches!(
            Args::try_parse_from(["warp", "sftp"])?.command,
            Some(Command::Sftp { device: None })
        ));
        assert!(
            matches!(Args::try_parse_from(["warp", "logout", "gate.example"])?.command,
                         Some(Command::Logout {server: Some(s)}) if s == "gate.example")
        );
        assert!(matches!(
            Args::try_parse_from(["warp", "doctor"])?.command,
            Some(Command::Doctor)
        ));
        assert!(matches!(
            Args::try_parse_from(["warp", "completions", "zsh"])?.command,
            Some(Command::Completions { shell: Shell::Zsh })
        ));
        Ok(())
    }
}
