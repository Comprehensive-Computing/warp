mod browser;
mod cli;
mod config;
mod gateway;
mod ssh;
mod theme;
mod ui;

use std::{
    io::{self, IsTerminal},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use clap::{CommandFactory, Parser};
use clap_complete::ArgValueCompleter;

use browser::{Browser, Driver, LoginUi, SavedLogin};
use config::{Config, Profile};
use gateway::{AccessError, Account, Gateway, KeyHints, Target, Transport};
use ssh::{Identity, PublicKey};
use ui::{Action, Picker, Quit, Ui};

#[derive(Parser)]
#[command(name = "warp", version, about)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    /// Warpgate web address. Defaults to the last server used.
    #[arg(env = "WARPGATE_URL")]
    server: Option<String>,
    /// Start with an existing private key or matching .pub path.
    #[arg(short, long, global = true)]
    identity: Option<PathBuf>,
    /// Override the saved browser preference (default: auto).
    #[arg(long, value_enum, global = true)]
    browser: Option<Browser>,
    /// Keep the managed browser open for refreshes, key registration and approvals.
    #[arg(long, global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    keep_browser_open: Option<bool>,
    /// Ignore saved settings and logins and leave this run unsaved.
    #[arg(long, global = true)]
    no_save: bool,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Connect to an SSH device by name or fuzzy search.
    Ssh {
        #[arg(add = ArgValueCompleter::new(cli::complete_device))]
        device: Option<String>,
    },
    /// Open the SFTP browser for a device by name or fuzzy search.
    Sftp {
        #[arg(add = ArgValueCompleter::new(cli::complete_device))]
        device: Option<String>,
    },
    /// List accessible SSH devices.
    List {
        /// Print a JSON array for scripts.
        #[arg(long)]
        json: bool,
        /// Only list devices in this group.
        #[arg(long)]
        group: Option<String>,
    },
    /// Connect to the last successful SSH target.
    Reconnect,
    /// Check dependencies, server connectivity and saved authentication.
    Doctor,
    /// Generate shell completions, including cached device names.
    #[command(
        after_help = "For Zsh, run `source <(warp completions zsh)` after compinit.
For Bash, run `source <(warp completions bash)`.
For Fish, run `warp completions fish | source`."
    )]
    Completions { shell: clap_complete::Shell },
    /// Revoke and remove a saved login.
    Logout {
        /// Warpgate web address. Defaults to the last server used.
        server: Option<String>,
    },
}

fn main() -> Result<()> {
    clap_complete::CompleteEnv::with_factory(Args::command)
        .var(cli::COMPLETE_VAR)
        .complete();
    let result = dispatch(Args::parse());
    if browser::REVOCATION_FAILED.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!(
            "Couldn't confirm token revocation. Check your Warpgate profile under API tokens and remove the warp token for this run."
        );
    }
    match result {
        Err(err) if err.is::<Quit>() => Ok(()),
        result => result,
    }
}

fn dispatch(args: Args) -> Result<()> {
    match &args.command {
        Some(Command::Completions { shell }) => return cli::completions(*shell),
        Some(Command::Logout { server }) => {
            ensure!(!args.no_save, "Logout requires saved credentials.");
            let mut config = Config::load()?;
            let address = server
                .as_ref()
                .or(args.server.as_ref())
                .or(config.last_server.as_ref())
                .context("Specify the Warpgate server to log out of")?;
            let origin = gateway::origin(address)?;
            SavedLogin::open(&origin)?.logout()?;
            return config.forget_devices(&origin);
        }
        Some(Command::List { json, group }) => return cli::list(&args, *json, group.as_deref()),
        Some(Command::Doctor) => return cli::doctor(&args),
        Some(Command::Reconnect) => ensure!(!args.no_save, "Reconnect requires saved history."),
        _ => {}
    }
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Run warp in an interactive terminal"
    );
    // Ctrl+C is a raw key in Ratatui. Let OpenSSH handle it during a session.
    ctrlc::set_handler(|| {})?;
    run(&mut Ui::start()?, args)
}

struct SessionState {
    command: Option<Command>,
    config: Config,
    login: Option<SavedLogin>,
    initial_identity: Option<Identity>,
    notice: String,
}

struct Preferences<'a> {
    settings: &'a mut config::Settings,
    config: &'a mut Config,
    origin: &'a str,
}

impl Preferences<'_> {
    fn edit(&mut self, ui: &mut Ui, from_files: bool) -> Result<String> {
        let previous = *self.settings;
        let temporary = self.config.temporary();
        ui.settings(self.settings, temporary, from_files)?;
        if *self.settings == previous {
            return Ok(String::new());
        }
        if self
            .config
            .save_settings(self.origin, *self.settings)
            .is_err()
        {
            return Ok("Settings applied for this session only. Save failed.".into());
        }
        Ok(if temporary {
            "Settings applied for this session.".into()
        } else {
            "Settings saved.".into()
        })
    }
}

fn run(ui: &mut Ui, args: Args) -> Result<()> {
    let mut config = if args.no_save {
        Config::default()
    } else {
        Config::load()?
    };
    let reconnect = matches!(args.command, Some(Command::Reconnect));
    let origin = if reconnect {
        gateway::origin(
            args.server
                .as_ref()
                .or(config.last_ssh_server.as_ref())
                .context("No previous SSH connection. Connect from the picker first.")?,
        )?
    } else if let Some(server) = args.server.as_ref().or(config.last_server.as_ref()) {
        gateway::origin(server)?
    } else {
        let mut hint = "Example  https://gate.example.org:8888".to_owned();
        loop {
            let Some(server) = ui.prompt("Connect", "Warpgate web address", &hint, "")? else {
                return Ok(());
            };
            match gateway::origin(&server) {
                Ok(url) => break url,
                Err(err) => hint = err.to_string(),
            }
        }
    };
    let identity = args
        .identity
        .as_ref()
        .map(|p| ssh::identity_path(p, false).map(Identity::File))
        .transpose()?;
    let mut profile = config.configure(&origin, &args);
    ui.set_theme(profile.settings.theme);
    if profile.browser == Browser::Auto {
        ui.message("Checking Warpgate browser support", &origin)?;
    }
    profile.browser = profile.browser.resolve(&origin)?;
    let mut state = SessionState {
        command: args.command,
        config,
        login: None,
        initial_identity: identity,
        notice: String::new(),
    };
    let mut cached = None;
    if !args.no_save && profile.browser == Browser::System {
        ui.message("Checking saved login", &origin)?;
        match SavedLogin::resume(&origin) {
            Ok((store, saved)) => {
                cached = saved;
                state.login = Some(store);
            }
            Err(_) => state.notice = "Keyring unavailable. Login is temporary.".into(),
        }
    }
    loop {
        let resuming = cached.is_some();
        let result = sign_in(ui, &profile, &origin, cached.take())
            .and_then(|(api, account)| session(ui, &profile, api, account, &mut state));
        match result {
            Err(err) if signed_out(&err) => {
                if let Some(store) = &state.login {
                    store.clear()?;
                }
                if resuming {
                    state.notice = "Saved login expired. Signed in again.".into();
                    continue;
                }
                if ui.menu(
                    "Session ended",
                    &err.to_string(),
                    &[
                        ("Sign in again".into(), origin.clone()),
                        ("Quit".into(), String::new()),
                    ],
                    0,
                )? != Some(0)
                {
                    return Ok(());
                }
            }
            result => return result,
        }
    }
}

fn signed_out(error: &anyhow::Error) -> bool {
    error.downcast_ref() == Some(&AccessError::SignedOut)
}

fn sign_in(
    ui: &mut dyn LoginUi,
    args: &Profile,
    origin: &str,
    cached: Option<Driver>,
) -> Result<(Gateway<Driver>, Account)> {
    let title = format!("Sign in to {origin}");
    let system = matches!(args.browser, Browser::System);
    let hint = if cached.is_some() {
        "Validating saved login…"
    } else if system {
        "Contacting Warpgate before opening your default browser…"
    } else if args.keep_browser_open {
        "Complete sign-in in the new browser window. Keep it open for approvals."
    } else {
        "Complete sign-in in the new browser window. It will close automatically."
    };
    ui.message(&title, hint)?;
    let api = Gateway {
        browser: match cached {
            Some(driver) => driver,
            None => Driver::launch(args.browser, origin, ui)?,
        },
        origin: origin.to_owned(),
    };
    let start = Instant::now();
    let account = loop {
        if let Some(account) = api.account()? {
            break account;
        }
        ensure!(!system, AccessError::SignedOut);
        ensure!(
            start.elapsed() < Duration::from_secs(300),
            "Browser sign-in timed out"
        );
        ui.message(&title, hint)?;
        ui.wait_for_login(Duration::from_millis(950))?;
    };
    Ok((api, account))
}

struct WebSession<'a> {
    args: &'a Profile,
    origin: &'a str,
    retained: Option<Gateway<Driver>>,
    cached_keys: Option<KeyHints>,
}

impl WebSession<'_> {
    fn with_api<R>(
        &self,
        ui: &mut Ui,
        expected: &Account,
        action: impl FnOnce(&Gateway<Driver>) -> Result<R>,
    ) -> Result<R> {
        if let Some(api) = &self.retained {
            return action(api);
        }
        let (api, account) = sign_in(ui, self.args, self.origin, None)?;
        ensure!(
            &account == expected,
            "Account or SSH settings changed. Sign in as {} or restart the picker.",
            expected.username
        );
        action(&api)
    }
}

struct LoadedTargets<T> {
    targets: Vec<Target>,
    retained: Option<Gateway<T>>,
    cached_keys: Option<KeyHints>,
}

fn picker_data(
    api: &Gateway<impl Transport>,
    account: &Account,
    keep_open: bool,
) -> Result<(Vec<Target>, Option<KeyHints>)> {
    let targets = api.targets(account)?;
    // Fetch hints before closing a temporary browser. A restricted profile
    // must not prevent the user from connecting with an existing identity.
    let keys = if keep_open {
        None
    } else {
        api.key_hints().ok()
    };
    Ok((targets, keys))
}

fn load_targets<T: Transport>(
    api: Gateway<T>,
    account: &Account,
    keep_open: bool,
) -> Result<LoadedTargets<T>> {
    let (targets, cached_keys) = picker_data(&api, account, keep_open)?;
    // Dropping the driver closes its temporary window before the picker opens.
    Ok(LoadedTargets {
        targets,
        retained: keep_open.then_some(api),
        cached_keys,
    })
}

fn session(
    ui: &mut Ui,
    args: &Profile,
    api: Gateway<Driver>,
    account: Account,
    state: &mut SessionState,
) -> Result<()> {
    let origin = api.origin.clone();
    ui.message("Loading SSH targets", &account.address())?;
    let retain = args.keep_browser_open || matches!(args.browser, Browser::System);
    let LoadedTargets {
        targets,
        mut retained,
        cached_keys,
    } = load_targets(api, &account, retain)?;
    state
        .config
        .cache_devices(&origin, &account.username, &targets);
    let mut notice = std::mem::take(&mut state.notice);
    let mut identity = state.initial_identity.take();
    if identity.is_none() {
        match state.config.identity(&origin, &account.username) {
            Ok(saved) => identity = saved,
            Err(_) => notice = "Saved SSH identity unavailable. Choose another key.".into(),
        }
    }
    if state
        .config
        .remember(&origin, &account.username, identity.as_ref())
        .is_err()
    {
        notice = "Could not save connection settings.".into();
    } else if let Some(store) = &state.login
        && let Some(Gateway {
            browser: Driver::System(api),
            ..
        }) = &mut retained
        && api.save(store).is_err()
    {
        notice = "Keyring unavailable. Login is temporary.".into();
    }
    let mut web = WebSession {
        args,
        origin: &origin,
        retained,
        cached_keys,
    };
    let mut picker = Picker::default();
    picker.settings = state.config.settings(&origin);
    picker.recent = state.config.recent(&origin, &account.username);
    picker.replace(targets);
    let direct = matches!(
        state.command,
        Some(Command::Ssh { .. } | Command::Sftp { .. })
    );
    let mut pending = match state.command.take() {
        Some(Command::Reconnect) => {
            let index = picker.select_last_target();
            if index.is_none() {
                notice = "Last target unavailable. Choose a device.".into();
            }
            index.map(Action::Connect)
        }
        Some(Command::Ssh { device }) => picker.open_device(device.as_deref(), false),
        Some(Command::Sftp { device }) => picker.open_device(device.as_deref(), true),
        _ => None,
    };

    loop {
        let key = identity
            .as_ref()
            .map(Identity::label)
            .unwrap_or_else(|| "Choose on first connection  ·  Ctrl+K to set now".into());
        let action = if let Some(action) = pending.take() {
            action
        } else {
            ui.picker(&mut picker, &account.address(), &key, &notice)?
        };
        if action == Action::Quit {
            return Ok(());
        }
        let one_shot = direct && matches!(action, Action::Files(_) | Action::Connect(_));
        let result = (|| -> Result<String> {
            if action == Action::Settings {
                return Preferences {
                    settings: &mut picker.settings,
                    config: &mut state.config,
                    origin: &origin,
                }
                .edit(ui, false);
            }
            if action == Action::Refresh {
                ui.message("Refreshing SSH targets", &account.address())?;
                let (targets, cached_keys) =
                    web.with_api(ui, &account, |api| picker_data(api, &account, retain))?;
                state
                    .config
                    .cache_devices(&origin, &account.username, &targets);
                picker.replace(targets);
                web.cached_keys = cached_keys;
                state.config.save()?;
                return Ok(format!("Loaded {} SSH targets.", picker.targets.len()));
            }
            if action == Action::Keys || identity.is_none() {
                let Some(choice) = choose_key(ui, &mut web, &account, identity.as_ref())? else {
                    return Ok(String::new());
                };
                identity = Some(choice);
                if state
                    .config
                    .remember(&origin, &account.username, identity.as_ref())
                    .is_err()
                {
                    ui.menu(
                        "Settings unavailable",
                        "Could not save the identity for the next run.",
                        &[(
                            "Continue".into(),
                            "Use this identity for this session".into(),
                        )],
                        0,
                    )?;
                }
            }
            let Some(key) = &identity else {
                return Ok(String::new());
            };
            match action {
                Action::Files(i) => {
                    return ui.files(
                        &account,
                        &picker.targets[i],
                        key,
                        &mut Preferences {
                            settings: &mut picker.settings,
                            config: &mut state.config,
                            origin: &origin,
                        },
                    );
                }
                Action::Forward(i) => return ui.forward(&account, &picker.targets[i], key),
                Action::Connect(i) => {
                    let (success, message) = connect(
                        ui,
                        &account,
                        &picker.targets[i],
                        key,
                        picker.settings,
                        one_shot,
                    )?;
                    if success {
                        let result = state.config.connected(
                            &origin,
                            &account.username,
                            &picker.targets[i].name,
                        );
                        picker.update_recent(state.config.recent(&origin, &account.username), i);
                        if result.is_err() {
                            return Ok("Could not save recent connections.".into());
                        }
                    }
                    return Ok(message);
                }
                _ => (),
            }
            Ok(String::new())
        })();
        if one_shot {
            return result.map(|_| ());
        }
        notice = match result {
            Ok(text) => text,
            Err(e) if signed_out(&e) || e.is::<Quit>() => return Err(e),
            Err(e) => {
                ui.menu(
                    "Action failed",
                    &format!("{e:#}"),
                    &[("Return to targets".into(), String::new())],
                    0,
                )?;
                String::new()
            }
        };
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyStatus {
    Match,
    NoMatch,
    Unknown,
}

impl KeyStatus {
    fn check(path: &Path, hints: Option<&KeyHints>) -> Self {
        let Some(hints) = hints else {
            return Self::Unknown;
        };
        match ssh::public_key_hint(path) {
            Some(key) if hints.matches(&key) => Self::Match,
            Some(_) => Self::NoMatch,
            None => Self::Unknown,
        }
    }
}

fn initial_key(statuses: &[KeyStatus], current: Option<usize>) -> usize {
    if let Some(index) = current {
        return index;
    }
    let mut matches = statuses
        .iter()
        .enumerate()
        .filter_map(|(i, status)| (*status == KeyStatus::Match).then_some(i));
    match (matches.next(), matches.next()) {
        (Some(index), None) => index,
        _ => 0,
    }
}

fn choose_key(
    ui: &mut Ui,
    web: &mut WebSession<'_>,
    account: &Account,
    current: Option<&Identity>,
) -> Result<Option<Identity>> {
    let dir = ssh::directory()?;
    let mut paths = ssh::discover(&dir)?;
    let current_index = current.map(|identity| match identity {
        Identity::File(path) => paths.iter().position(|p| p == path).unwrap_or_else(|| {
            paths.insert(0, path.clone());
            0
        }),
        Identity::Defaults => paths.len() + 2,
    });
    if let Some(api) = &web.retained {
        ui.message("Checking registered SSH keys", &account.address())?;
        web.cached_keys = api.key_hints().ok();
    }
    let statuses: Vec<_> = paths
        .iter()
        .map(|path| KeyStatus::check(path, web.cached_keys.as_ref()))
        .collect();
    let initial = initial_key(&statuses, current_index);
    let mut choices: Vec<_> = paths
        .iter()
        .zip(&statuses)
        .map(|(p, &status)| {
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            (ui.key_label(&name, status), p.display().to_string())
        })
        .collect();
    choices.extend([
        (
            "Create an Ed25519 key".into(),
            "Choose a new file and passphrase".into(),
        ),
        (
            "Enter a key path".into(),
            "Private key or matching .pub file".into(),
        ),
        (
            "OpenSSH defaults".into(),
            "Default keys and SSH agent".into(),
        ),
    ]);
    let details = format!(
        "{}\nChoose a local key to authenticate to Warpgate.",
        account.address()
    );
    let Some(selected) = ui.menu("SSH identity", &details, &choices, initial)? else {
        return Ok(None);
    };
    let mut generated = None;
    let (path, status) = if let Some(existing) = paths.get(selected) {
        (ssh::identity_path(existing, false)?, statuses[selected])
    } else if selected == paths.len() {
        let default = dir.join("id_ed25519_warpgate");
        let Some(value) = ui.prompt(
            "Create an Ed25519 key",
            "New private key path",
            "OpenSSH will prompt for a passphrase. Existing files are never replaced.",
            &default.to_string_lossy(),
        )?
        else {
            return Ok(None);
        };
        let path = ssh::identity_path(Path::new(&value), true)?;
        generated = Some(
            ui.with_terminal(Some(&format!("Create key at {}", path.display())), || {
                ssh::generate(&path)
            })?,
        );
        (path, KeyStatus::Unknown)
    } else if selected == paths.len() + 1 {
        let Some(value) = ui.prompt(
            "SSH identity",
            "Private key path",
            "Example  ~/.ssh/work  ·  A matching .pub path also works.",
            "",
        )?
        else {
            return Ok(None);
        };
        let path = ssh::identity_path(Path::new(&value), false)?;
        let status = KeyStatus::check(&path, web.cached_keys.as_ref());
        (path, status)
    } else {
        return Ok(Some(Identity::Defaults));
    };
    let status = match status {
        KeyStatus::Match => return Ok(Some(Identity::File(path))),
        KeyStatus::NoMatch => "No matching key listed by Warpgate.",
        KeyStatus::Unknown => "Couldn’t check registration.",
    };
    if account.can_enroll {
        let key = if let Some(key) = generated {
            key
        } else {
            let details = format!("{}\n{}\n{status}", path.display(), account.address());
            match ui.menu(
                "Use SSH identity",
                &details,
                &[
                    ("Use this key".into(), "Skip registration".into()),
                    (
                        "Register public key…".into(),
                        "Check the fingerprint before adding".into(),
                    ),
                ],
                0,
            )? {
                None => return Ok(None),
                Some(0) => return Ok(Some(Identity::File(path))),
                _ => ui.with_terminal(
                    Some(&format!("Verify public key for {}", path.display())),
                    || ssh::public_key(&path),
                )?,
            }
        };
        if web
            .cached_keys
            .as_ref()
            .is_some_and(|keys| keys.matches(&key))
        {
            return Ok(Some(Identity::File(path)));
        }
        match register(ui, web, account, &path, &key) {
            Ok(confirmed) => return Ok(confirmed.then_some(Identity::File(path))),
            Err(e) if e.downcast_ref() == Some(&AccessError::Forbidden) => (),
            Err(e) => return Err(e),
        }
    }
    let details = format!(
        "This server restricts key registration. Ask an administrator to add the public key if needed.\nSelected identity  {}",
        path.display()
    );
    let choice = ui.menu(
        "Key registration restricted",
        &details,
        &[(
            "Use this key".into(),
            "Continue with the local identity".into(),
        )],
        0,
    )?;
    Ok(choice.map(|_| Identity::File(path)))
}

fn register(
    ui: &mut Ui,
    web: &mut WebSession<'_>,
    account: &Account,
    path: &Path,
    key: &PublicKey,
) -> Result<bool> {
    let system = matches!(web.args.browser, Browser::System);
    let details = format!(
        "Add this public key to {} on {}?\n{}\n{}",
        account.username,
        web.origin,
        path.display(),
        key.fingerprint
    );
    let choice = ui.menu(
        "Register public key",
        &details,
        &[
            if system {
                (
                    "Open credentials page".into(),
                    "Copy the public key into your profile".into(),
                )
            } else {
                (
                    "Register and use".into(),
                    "Send only the public key to Warpgate".into(),
                )
            },
            (
                "Use without registering".into(),
                "Make no changes to the account".into(),
            ),
        ],
        0,
    )?;
    if choice != Some(0) {
        return Ok(choice.is_some());
    }
    if system {
        // The token API cannot enroll a public key. Show it as one copyable
        // line in the normal terminal, even when it's wider than the TUI.
        let url = format!("{}/@warpgate#/profile/credentials", web.origin);
        open::that_detached(&url).context("Could not open Warpgate credentials")?;
        return ui.with_terminal(Some("Register public key"), || {
            println!(
                "Check that you are signed in as {} at {url}",
                account.username
            );
            println!(
                "Add this public key and verify {}\n\n{}\n",
                key.fingerprint, key.openssh
            );
            println!("Press Enter to use this key or type q to cancel.");
            let mut answer = String::new();
            Ok(io::stdin().read_line(&mut answer)? > 0 && answer.trim().is_empty())
        });
    }
    ui.message("Registering public key", &key.fingerprint)?;
    let name = path
        .file_name()
        .context("Missing key filename")?
        .to_string_lossy();
    web.cached_keys = Some(web.with_api(ui, account, |api| {
        let mut hints = api.key_hints()?;
        if !hints.matches(key) {
            api.enroll(account, key, &format!("warp / {name}"))?;
            hints.remember(key);
        }
        Ok(hints)
    })?);
    Ok(true)
}

fn connect(
    ui: &mut Ui,
    account: &Account,
    target: &Target,
    identity: &Identity,
    settings: config::Settings,
    one_shot: bool,
) -> Result<(bool, String)> {
    let mut command = ssh::command(account, target, identity, settings.ssh)?;
    ui.with_terminal(None, || {
        let status = settings
            .ssh
            .run(&mut command, &account.username)
            .context("Could not run ssh. Check your OpenSSH installation")?;
        if status.success() {
            Ok((
                true,
                if settings.show_disconnect {
                    format!("Disconnected from {}.", target.name)
                } else {
                    String::new()
                },
            ))
        } else {
            ensure!(!one_shot, "SSH exited with {status}.");
            println!("SSH exited with {status}.");
            println!("Press Enter to return to the picker.");
            io::stdin().read_line(&mut String::new())?;
            Ok((false, format!("SSH exited with {status}.")))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::Reply;
    use serde_json::{Value, json};
    use std::cell::Cell;

    struct TestBrowser<'a>(&'a Cell<bool>);

    impl Drop for TestBrowser<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    impl Transport for TestBrowser<'_> {
        fn request(&self, _: &str, path: &str, _: Option<Value>) -> Result<Reply> {
            let data = match path {
                "info" => json!({"username":"alex"}),
                "targets" => json!([{"kind":"ssh", "name":"edge-01"}]),
                "profile/credentials" => json!({"public_keys":[]}),
                _ => panic!("Unexpected request {path}"),
            };
            Ok(Reply { status: 200, data })
        }
    }

    #[test]
    fn only_a_unique_match_changes_the_default_key() {
        use KeyStatus::*;
        assert_eq!(initial_key(&[], None), 0);
        assert_eq!(initial_key(&[Unknown, NoMatch], None), 0);
        assert_eq!(initial_key(&[NoMatch, Match, Unknown], None), 1);
        assert_eq!(initial_key(&[NoMatch, Match, Match], None), 0);
        assert_eq!(initial_key(&[NoMatch, Match], Some(0)), 0);
        assert_eq!(initial_key(&[NoMatch, Match], Some(4)), 4);
    }

    #[test]
    fn key_status_distinguishes_missing_data_from_no_match() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("work");
        std::fs::write(
            path.with_extension("pub"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA test",
        )?;
        let api = Gateway {
            browser: TestBrowser(&Cell::new(false)),
            origin: "https://gate.example".into(),
        };
        let mut hints = api.key_hints()?;
        assert_eq!(KeyStatus::check(&path, None), KeyStatus::Unknown);
        assert_eq!(KeyStatus::check(&path, Some(&hints)), KeyStatus::NoMatch);
        hints.remember(&ssh::public_key_hint(&path).unwrap());
        assert_eq!(KeyStatus::check(&path, Some(&hints)), KeyStatus::Match);
        assert_eq!(
            KeyStatus::check(&dir.path().join("missing"), Some(&hints)),
            KeyStatus::Unknown
        );
        Ok(())
    }

    #[test]
    fn closes_after_loading_targets_unless_explicitly_kept_open() -> Result<()> {
        for keep in [false, true] {
            let mut flags = vec!["warp"];
            if keep {
                flags.push("--keep-browser-open");
            }
            let args = Args::try_parse_from(flags)?;
            let closed = Cell::new(false);
            let api = Gateway {
                browser: TestBrowser(&closed),
                origin: "https://gate.example".into(),
            };
            let account = api.account()?.unwrap();
            let LoadedTargets {
                targets,
                retained,
                cached_keys,
            } = load_targets(api, &account, args.keep_browser_open.unwrap_or_default())?;
            assert_eq!(cached_keys.is_some(), !keep);
            assert_eq!(closed.get(), !keep);
            assert_eq!(targets[0].name, "edge-01");
            if let Some(api) = retained {
                assert_eq!(api.targets(&account)?, targets);
            }
            assert!(closed.get());
        }
        Ok(())
    }

    #[test]
    fn auto_is_default_and_explicit_browsers_skip_detection() -> Result<()> {
        assert_eq!(
            Args::try_parse_from(["warp"])?.browser.unwrap_or_default(),
            Browser::Auto
        );
        for browser in ["system", "managed", "firefox", "chrome", "msedge"] {
            let args = Args::try_parse_from(["warp", "--browser", browser])?;
            assert_ne!(args.browser, Some(Browser::Auto));
            assert_eq!(args.browser.unwrap().resolve("")?, args.browser.unwrap());
        }
        Ok(())
    }

    #[test]
    fn parses_cli_settings() {
        let args = Args::try_parse_from([
            "warp",
            "--browser",
            "firefox",
            "-i",
            "~/.ssh/work",
            "gate.example.org",
        ])
        .unwrap();
        assert!(matches!(args.browser, Some(Browser::Firefox)));
        assert_eq!(args.identity, Some(PathBuf::from("~/.ssh/work")));
    }

    #[test]
    fn rejects_removed_options() {
        for option in ["--ssh-host", "--ssh-port", "--logout"] {
            assert!(Args::try_parse_from(["warp", option, "2222"]).is_err());
        }
    }
}
