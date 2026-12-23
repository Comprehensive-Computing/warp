//! Callback tokens are temporary until the picker successfully loads and
//! the operating system keyring confirms it stored the grant.
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{
    blocking::{Client, Request},
    header::HeaderValue,
    redirect::Policy,
};
use serde_json::Value;
use uuid::Uuid;

use super::{
    Browser, Driver, LoginUi,
    callback::{self, Grant},
};
use crate::gateway::{self, Reply, Transport};

pub static REVOCATION_FAILED: AtomicBool = AtomicBool::new(false);

// Keep the original service ID so upgrades can reuse and revoke saved logins.
const KEYRING_SERVICE: &str = "warpgate-tui";

pub struct UserApi {
    client: Client,
    origin: String,
    grant: Grant,
    saved: bool,
}

pub struct SavedLogin {
    origin: String,
    entry: keyring::Entry,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct StoredGrant<'a> {
    origin: &'a str,
    id: Uuid,
    token: &'a str,
}

impl SavedLogin {
    pub fn open(origin: &str) -> Result<Self> {
        ensure!(
            gateway::origin(origin)? == origin,
            "Invalid Warpgate origin"
        );
        let entry = keyring::Entry::new(KEYRING_SERVICE, origin)
            .map_err(|_| anyhow::anyhow!("Cannot open the operating system keyring"))?;
        Ok(Self {
            origin: origin.to_owned(),
            entry,
        })
    }

    pub fn resume(origin: &str) -> Result<(Self, Option<Driver>)> {
        let store = Self::open(origin)?;
        let driver = store.load()?.map(|api| Driver::System(Box::new(api)));
        Ok((store, driver))
    }

    pub fn load(&self) -> Result<Option<UserApi>> {
        let bytes = match self.entry.get_secret() {
            Ok(bytes) => bytes,
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(_) => bail!("Cannot access the saved Warpgate login"),
        };
        let stored: StoredGrant = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("Invalid Warpgate keyring entry"))?;
        ensure!(
            stored.origin == self.origin,
            "Saved login belongs to another server"
        );
        ensure!(
            !stored.token.is_empty() && stored.token.bytes().all(|b| b.is_ascii_graphic()),
            "Invalid saved token"
        );
        let mut token = HeaderValue::from_str(stored.token)?;
        token.set_sensitive(true);
        Ok(Some(UserApi {
            client: client()?,
            origin: self.origin.clone(),
            grant: Grant {
                token,
                id: stored.id,
            },
            saved: true,
        }))
    }

    pub fn clear(&self) -> Result<()> {
        match self.entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => bail!("Could not remove the Warpgate login from your keyring"),
        }
    }

    pub fn logout(&self) -> Result<()> {
        let Some(api) = self.load()? else {
            println!("No saved login for {}.", self.origin);
            return Ok(());
        };
        let revoked = api.revoke();
        self.clear()?;
        ensure!(
            revoked,
            "Removed the local login. Could not confirm revocation on {}. Check API tokens in your Warpgate profile.",
            self.origin
        );
        println!("Signed out of {}.", self.origin);
        Ok(())
    }
}

fn client() -> Result<Client> {
    Ok(Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(20))
        .build()?)
}

fn browser_for_version(version: &str) -> Option<Browser> {
    // Warpgate uses git describe, e.g. v0.31.0-12-gabc1234-modified.
    let version = version.trim();
    let version = semver::Version::parse(version.strip_prefix('v').unwrap_or(version)).ok()?;
    Some(if (version.major, version.minor) < (0, 31) {
        Browser::Managed
    } else {
        Browser::System
    })
}

pub fn probe(origin: &str) -> Result<()> {
    let response = client()?
        .get(format!("{origin}/@warpgate/api/info"))
        .timeout(Duration::from_secs(5))
        .send()?;
    if response.status() != reqwest::StatusCode::UNAUTHORIZED {
        let data: Value = response.error_for_status()?.json()?;
        ensure!(data.is_object(), "Expected Warpgate server information");
    }
    Ok(())
}

pub(super) fn detect_browser(origin: &str) -> Result<Browser> {
    let client = client()?;
    Ok(select_browser(|path| {
        let response = client
            .get(format!("{origin}/@warpgate/api/{path}"))
            .timeout(Duration::from_secs(5))
            .send()
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        response.json().ok()
    }))
}

fn select_browser(mut metadata: impl FnMut(&str) -> Option<Value>) -> Browser {
    // The OpenAPI document publishes the release even when /info redacts
    // it before login. A proxy may disable access to the schema.
    for (path, field) in [("openapi.json", "/info/version"), ("info", "/version")] {
        if let Some(data) = metadata(path)
            && let Some(browser) = data
                .pointer(field)
                .and_then(Value::as_str)
                .and_then(browser_for_version)
        {
            return browser;
        }
    }
    // An unknown version is not evidence that the callback is unsupported.
    Browser::System
}

impl UserApi {
    pub(super) fn authorize(origin: &str, ui: &mut dyn LoginUi) -> Result<Self> {
        ensure!(
            gateway::origin(origin)? == origin,
            "Invalid Warpgate origin"
        );
        let client = client()?;
        // Cluster logins can move to the control plane. Trust only a host
        // advertised over HTTPS by the server the user chose.
        let mut origins = vec![HeaderValue::from_str(origin)?];
        let info = client
            .get(format!("{origin}/@warpgate/api/info"))
            .send()
            .context("Could not reach Warpgate. Check the URL and system certificate trust")?;
        if info.status().is_success() {
            let data: Value = info.json().context("Expected JSON from Warpgate /info")?;
            if let Some(host) = data["control_plane_host"].as_str()
                && let Ok(other) = gateway::origin(host)
                && other != origin
            {
                origins.push(HeaderValue::from_str(&other)?);
            }
        }
        let grant = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(callback::authorize(ui, origin, origins))?;
        Ok(Self {
            client,
            origin: origin.into(),
            grant,
            saved: false,
        })
    }

    pub fn save(&mut self, login: &SavedLogin) -> Result<()> {
        ensure!(
            self.origin == login.origin,
            "Cannot save a login for a different server"
        );
        if !self.saved {
            let bytes = serde_json::to_vec(&StoredGrant {
                origin: &self.origin,
                id: self.grant.id,
                token: self.grant.token.to_str()?,
            })?;
            login.entry.set_secret(&bytes).map_err(|_| {
                anyhow::anyhow!("Could not save the Warpgate login in your keyring")
            })?;
            self.saved = true;
        }
        Ok(())
    }

    fn get(&self, origin: &str, path: &str) -> Result<Request> {
        ensure!(
            origin == self.origin && matches!(path, "info" | "targets" | "profile/credentials"),
            "Picker requests are limited to this server's info, targets and credentials"
        );
        Ok(self
            .client
            .get(format!("{origin}/@warpgate/api/{path}"))
            .header("x-warpgate-token", self.grant.token.clone())
            .build()?)
    }

    fn revoke(&self) -> bool {
        self.client
            .delete(format!(
                "{}/@warpgate/api/profile/api-tokens/{}",
                self.origin, self.grant.id
            ))
            .header("x-warpgate-token", self.grant.token.clone())
            .timeout(Duration::from_secs(4))
            .send()
            .is_ok_and(|r| r.status().is_success())
    }
}

impl Drop for UserApi {
    fn drop(&mut self) {
        if !self.saved && !self.revoke() {
            REVOCATION_FAILED.store(true, Ordering::Relaxed);
        }
    }
}

impl Transport for UserApi {
    fn request(&self, origin: &str, path: &str, body: Option<Value>) -> Result<Reply> {
        ensure!(body.is_none(), "Picker requests must be read-only");
        let response = self.client.execute(self.get(origin, path)?)?;
        let status = response.status();
        let data = if status.is_success() {
            response
                .json()
                .context("Expected JSON from the Warpgate API")?
        } else {
            Value::Null
        };
        Ok(Reply {
            status: status.as_u16(),
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyring_core::api::CredentialStoreApi;
    use serde_json::json;

    #[test]
    fn saved_grant_round_trip_is_bound_to_the_https_origin() -> Result<()> {
        let store = keyring_core::mock::Store::new()?;
        let login = |origin: &str| -> Result<SavedLogin> {
            let inner = store.build(KEYRING_SERVICE, origin, None)?;
            Ok(SavedLogin {
                origin: origin.into(),
                entry: keyring::Entry { inner },
            })
        };
        let a = "https://gate.example:8443";
        let b = "https://gate.example:8444";
        let id = Uuid::new_v4();
        assert!(login(a)?.load()?.is_none());
        let mut api = UserApi {
            client: client()?,
            origin: a.into(),
            grant: Grant {
                token: HeaderValue::from_static("sample-token"),
                id,
            },
            saved: false,
        };
        api.save(&login(a)?)?;
        assert!(api.saved);
        drop(api);
        let mut resumed = login(a)?.load()?.unwrap();
        assert_eq!(resumed.grant.id, id);
        assert!(resumed.saved);
        let request = resumed.get(a, "targets")?;
        assert_eq!(request.headers()["x-warpgate-token"], "sample-token");
        assert!(request.headers()["x-warpgate-token"].is_sensitive());
        assert!(!format!("{request:?}").contains("sample-token"));
        assert!(resumed.get(b, "targets").is_err());
        assert!(resumed.save(&login(b)?).is_err());
        assert!(login(b)?.load()?.is_none());
        login(b)?.entry.set_secret(&login(a)?.entry.get_secret()?)?;
        assert!(login(b)?.load().is_err());
        login(a)?.clear()?;
        assert!(login(a)?.load()?.is_none());
        Ok(())
    }

    #[test]
    fn bad_saved_data_is_never_in_the_error() -> Result<()> {
        let inner = keyring_core::mock::Store::new()?.build(KEYRING_SERVICE, "test", None)?;
        let login = SavedLogin {
            origin: "https://gate.example".into(),
            entry: keyring::Entry { inner },
        };
        login.entry.set_secret(b"secret-test-value")?;
        let error = login.load().err().unwrap();
        assert!(!format!("{error:#}").contains("secret-test-value"));
        Ok(())
    }

    #[test]
    fn release_boundary_uses_numeric_versions_and_git_tags() {
        for (version, expected) in [
            ("v0.9.0", Browser::Managed),
            ("0.30.11", Browser::Managed),
            ("v0.30.4-12-gabc1234-modified", Browser::Managed),
            ("v0.31.0", Browser::System),
            ("v0.31.0-3-gabc1234", Browser::System),
            ("0.32.0", Browser::System),
            ("1.0.0", Browser::System),
        ] {
            let selected = select_browser(|path| {
                assert_eq!(path, "openapi.json");
                Some(json!({"openapi":"3.0.0","info":{"version":version}}))
            });
            assert_eq!(selected, expected, "{version}");
        }
    }

    #[test]
    fn checks_info_when_schema_is_hidden_and_defaults_to_callback_if_unknown() {
        assert_eq!(
            select_browser(|path| match path {
                "openapi.json" => None,
                "info" => Some(json!({"version":"v0.29.2"})),
                _ => panic!("Unexpected endpoint"),
            }),
            Browser::Managed
        );
        assert_eq!(select_browser(|_| None), Browser::System);
        assert_eq!(
            select_browser(|_| Some(json!({"info":{"version":"unknown"}, "version":null}))),
            Browser::System
        );
    }
}
