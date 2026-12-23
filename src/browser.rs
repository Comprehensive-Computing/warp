//! Managed profiles use loopback WebDriver. The system browser stays under
//! user control and authorizes the picker through a separate user API token.
mod callback;
mod firefox;
mod system;
pub use system::{REVOCATION_FAILED, SavedLogin, probe};

use std::{
    net::{Ipv4Addr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use clap::ValueEnum;
use reqwest::{blocking::Client, redirect::Policy};
use serde_json::{Value, json};

use crate::gateway::{AccessError, Reply, Transport};

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Browser {
    /// Use regular browser approval, with a managed window on older servers.
    #[default]
    Auto,
    /// Always approve in your default browser (Warpgate 0.31 or newer).
    System,
    /// Always use a temporary window with an available browser driver.
    Managed,
    Firefox,
    #[value(alias = "chromium")]
    Chrome,
    Msedge,
}

impl Browser {
    pub fn resolve(self, origin: &str) -> Result<Self> {
        if self != Self::Auto {
            return Ok(self);
        }
        system::detect_browser(origin)
    }

    pub fn executable(self) -> Result<(&'static str, PathBuf)> {
        self.find(|name| {
            which::which(name).ok().or_else(|| {
                if name != "firefox" {
                    return None;
                }
                #[cfg(target_os = "macos")]
                let mut roots = [Some(PathBuf::from("/")), dirs::home_dir()]
                    .into_iter()
                    .flatten()
                    .map(|root| root.join("Applications/Firefox.app/Contents/MacOS/firefox"));
                #[cfg(windows)]
                let mut roots = ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
                    .into_iter()
                    .filter_map(std::env::var_os)
                    .map(|root| PathBuf::from(root).join("Mozilla Firefox/firefox.exe"));
                #[cfg(not(any(target_os = "macos", windows)))]
                let mut roots = std::iter::empty::<PathBuf>();
                roots.find(|path| path.is_file())
            })
        })
    }

    fn find(self, lookup: impl Fn(&str) -> Option<PathBuf>) -> Result<(&'static str, PathBuf)> {
        let candidates: &[&str] = match self {
            Self::Auto | Self::System => bail!("Expected a managed browser"),
            Self::Managed => &["geckodriver", "chromedriver", "msedgedriver", "firefox"],
            Self::Firefox => &["geckodriver", "firefox"],
            Self::Chrome => &["chromedriver"],
            Self::Msedge => &["msedgedriver"],
        };
        candidates
            .iter()
            .find_map(|&name| lookup(name).map(|path| (name, path)))
            .with_context(|| match self {
                Self::Auto | Self::System | Self::Managed => {
                    "Managed sign-in requires Firefox or a matching WebDriver on PATH."
                }
                Self::Firefox => "Firefox was not found. Put firefox or geckodriver on PATH.",
                Self::Chrome => "Install chromedriver on PATH or use --browser firefox.",
                Self::Msedge => "Install msedgedriver on PATH or use --browser firefox.",
            })
    }
}

/// Sign-in feedback goes to the terminal picker or the CLI's stderr.
pub trait LoginUi {
    fn message(&mut self, title: &str, hint: &str) -> Result<()>;
    fn wait_for_login(&self, timeout: Duration) -> Result<()>;
}

pub enum Driver {
    System(Box<system::UserApi>),
    Managed(Box<dyn Transport>),
}

impl Driver {
    pub fn launch(browser: Browser, origin: &str, ui: &mut dyn LoginUi) -> Result<Self> {
        if matches!(browser, Browser::System) {
            return Ok(Self::System(Box::new(system::UserApi::authorize(
                origin, ui,
            )?)));
        }
        let (name, path) = browser.executable()?;
        if name == "firefox" {
            return Ok(Self::Managed(Box::new(firefox::Firefox::launch(
                &path, origin,
            )?)));
        }
        Ok(Self::Managed(Box::new(WebDriver::launch(
            name, &path, origin,
        )?)))
    }
}

impl Transport for Driver {
    fn request(&self, origin: &str, path: &str, body: Option<Value>) -> Result<Reply> {
        match self {
            Self::System(api) => api.request(origin, path, body),
            Self::Managed(browser) => browser.request(origin, path, body),
        }
    }
}

fn browser_command(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    // An interrupt in an OpenSSH prompt should not terminate the browser.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

struct WebDriver {
    child: Child,
    client: Client,
    base: String,
    session: Option<String>,
}

impl WebDriver {
    fn launch(program: &str, path: &Path, origin: &str) -> Result<Self> {
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(35))
            .build()?;
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .context("Cannot allocate a loopback port for WebDriver")?
            .local_addr()?
            .port();

        let mut cmd = browser_command(path);
        if program == "geckodriver" {
            cmd.arg("--host=127.0.0.1");
        }
        let child = cmd
            .arg(format!("--port={port}"))
            .spawn()
            .with_context(|| format!("Could not start {program}"))?;
        let mut driver = Self {
            child,
            client,
            base: format!("http://127.0.0.1:{port}"),
            session: None,
        };
        driver.open(origin).with_context(|| format!(
            "Could not open Warpgate via {program}. Check your desktop, browser version and HTTPS address"
        ))?;
        Ok(driver)
    }

    fn open(&mut self, origin: &str) -> Result<()> {
        let start = Instant::now();
        loop {
            ensure!(
                self.child.try_wait()?.is_none(),
                "WebDriver exited during startup"
            );
            let ready = self
                .client
                .get(format!("{}/status", self.base))
                .timeout(Duration::from_millis(400))
                .send()
                .and_then(|response| response.json::<Value>())
                .is_ok_and(|status| status["value"]["ready"] == true);
            if ready {
                break;
            }
            ensure!(
                start.elapsed() < Duration::from_secs(10),
                "WebDriver did not start"
            );
            thread::sleep(Duration::from_millis(75));
        }

        let session = self.post(
            "/session",
            json!({
                "capabilities": {"alwaysMatch": {
                    "acceptInsecureCerts": false,
                    "pageLoadStrategy": "eager",
                    "timeouts": {"script": 18000, "pageLoad": 30000}
                }}
            }),
        )?;
        let id = session["sessionId"]
            .as_str()
            .context("Missing WebDriver session ID")?;
        ensure!(
            !id.is_empty() && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'),
            "Invalid WebDriver session ID"
        );
        self.session = Some(format!("/session/{id}"));
        self.command("url", json!({"url": format!("{origin}/@warpgate")}))?;
        Ok(())
    }

    fn command(&self, command: &str, body: Value) -> Result<Value> {
        let session = self.session.as_ref().context("Browser not running")?;
        self.post(&format!("{session}/{command}"), body)
    }

    fn post(&self, path: &str, body: Value) -> Result<Value> {
        let response = self
            .client
            .post(format!("{}{path}", self.base))
            .json(&body)
            .send()
            .map_err(|_| anyhow::anyhow!("WebDriver did not respond"))?;
        let status = response.status();
        let mut payload = response
            .json::<Value>()
            .context("Malformed WebDriver response")?;
        let value = payload
            .get_mut("value")
            .context("Missing WebDriver result")?
            .take();
        if !status.is_success() {
            // Driver diagnostics can include SSO redirect URLs. Don't display them.
            match value["error"].as_str() {
                Some("invalid session id" | "no such window") => bail!(AccessError::SignedOut),
                Some("timeout" | "script timeout") => bail!("Browser request timed out"),
                _ => bail!("Browser command failed ({status})"),
            }
        }
        Ok(value)
    }
}

impl Transport for WebDriver {
    fn request(&self, origin: &str, path: &str, body: Option<Value>) -> Result<Reply> {
        let result = self.command(
            "execute/async",
            json!({
                "script": include_str!("request.js"),
                "args": [origin, path, body]
            }),
        )?;
        if result.is_null() && path == "info" {
            // The page can navigate while an SSO login is in progress.
            return Ok(Reply {
                status: 401,
                data: Value::Null,
            });
        }
        serde_json::from_value(result).context("Unexpected response from browser")
    }
}

impl Drop for WebDriver {
    fn drop(&mut self) {
        if let Some(path) = &self.session {
            let _ = self
                .client
                .delete(format!("{}{path}", self.base))
                .timeout(Duration::from_secs(5))
                .send();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn installed(names: &[&str]) -> impl Fn(&str) -> Option<PathBuf> {
        |name| {
            names
                .contains(&name)
                .then(|| PathBuf::from("/bin").join(name))
        }
    }

    #[test]
    fn firefox_alone_is_enough_for_managed_and_explicit_selection() {
        for browser in [Browser::Managed, Browser::Firefox] {
            let (backend, path) = browser.find(installed(&["firefox"])).unwrap();
            assert_eq!(backend, "firefox");
            assert_eq!(path, Path::new("/bin/firefox"));
        }
    }

    #[test]
    fn respects_browser_selection_and_existing_drivers() {
        let available = installed(&["firefox", "geckodriver", "chromedriver", "msedgedriver"]);
        assert_eq!(Browser::Managed.find(&available).unwrap().0, "geckodriver");
        assert_eq!(Browser::Firefox.find(&available).unwrap().0, "geckodriver");
        assert_eq!(Browser::Chrome.find(&available).unwrap().0, "chromedriver");
        assert_eq!(Browser::Msedge.find(&available).unwrap().0, "msedgedriver");
        assert!(Browser::Chrome.find(installed(&["firefox"])).is_err());
        assert!(Browser::Managed.find(installed(&[])).is_err());
    }
}
