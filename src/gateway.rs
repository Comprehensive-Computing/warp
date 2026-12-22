//! Warpgate's user API. All endpoints are relative to /@warpgate/api/.
use std::{collections::HashSet, net::Ipv6Addr};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::ssh::PublicKey;

// Only retain the abbreviated public keys from the profile response. A match
// can save a registration prompt, but SSH must still authenticate the identity.
#[derive(Debug)]
pub struct KeyHints(HashSet<String>);

impl KeyHints {
    pub fn matches(&self, key: &PublicKey) -> bool {
        self.0.contains(&key.abbreviated())
    }

    pub fn remember(&mut self, key: &PublicKey) {
        self.0.insert(key.abbreviated());
    }
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum AccessError {
    #[error("The browser session ended or the account changed. Sign in again.")]
    SignedOut,
    #[error("Warpgate denied access to this operation.")]
    Forbidden,
}

pub fn host(value: &str) -> Result<String> {
    let ip = value
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(value);
    if let Ok(addr) = ip.parse::<Ipv6Addr>() {
        return Ok(addr.to_string());
    }
    ensure!(
        !value.is_empty()
            && !value.starts_with(['-', '.'])
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
        "Use a hostname or IP address without a port"
    );
    Ok(value.to_owned())
}

pub fn origin(value: &str) -> Result<String> {
    let value = value.trim();
    ensure!(
        !value.contains(['\\', '\n', '\r', '\t']),
        "Invalid server address"
    );
    let url = if value.contains("://") {
        Url::parse(value)?
    } else {
        Url::parse(&format!("https://{value}"))?
    };
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.port() != Some(0)
            && url.query().is_none()
            && matches!(url.fragment(), None | Some("" | "/"))
            && matches!(url.path().trim_end_matches('/'), "" | "/@warpgate"),
        "Use a Warpgate HTTPS address such as https://gate.example.org:8888"
    );
    host(url.host_str().context("Missing server hostname")?)?;
    Ok(url.origin().ascii_serialization())
}

#[derive(Debug, Clone, PartialEq)]
pub struct Account {
    pub username: String,
    pub host: String,
    pub port: u16,
    pub can_enroll: bool,
}

impl Account {
    pub fn address(&self) -> String {
        let name = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{} @ {name}:{}", self.username, self.port)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub name: String,
    pub group: String,
    pub description: String,
}

impl Target {
    pub fn score(&self, matcher: &impl fuzzy_matcher::FuzzyMatcher, terms: &[&str]) -> Option<i64> {
        terms
            .iter()
            .map(|term| {
                [&self.name, &self.group, &self.description]
                    .iter()
                    .enumerate()
                    .filter_map(|(i, field)| {
                        let score = matcher.fuzzy_match(field, term)?;
                        let exact = field.to_lowercase().contains(term);
                        Some(score + 100 * i64::from(exact) + 30 * i64::from(i == 0))
                    })
                    .max()
            })
            .sum()
    }
}

#[derive(Deserialize)]
pub struct Reply {
    pub status: u16,
    #[serde(default)]
    pub data: Value,
}

pub trait Transport {
    fn request(&self, origin: &str, path: &str, body: Option<Value>) -> Result<Reply>;
}

pub struct Gateway<T> {
    pub browser: T,
    pub origin: String,
    pub ssh_host: Option<String>,
    pub ssh_port: Option<u16>,
}

impl<T: Transport> Gateway<T> {
    fn call(&self, path: &str, body: Option<Value>) -> Result<Value> {
        let reply = self.browser.request(&self.origin, path, body)?;
        match reply.status {
            200..=299 => Ok(reply.data),
            401 if path == "info" => Ok(json!({})),
            401 => bail!(AccessError::SignedOut),
            403 => bail!(AccessError::Forbidden),
            0 => {
                bail!("Could not load the Warpgate {path} API. Check the URL and browser session.")
            }
            code => bail!("Warpgate returned HTTP {code} for {path}"),
        }
    }

    pub fn account(&self) -> Result<Option<Account>> {
        let data = self.call("info", None)?;
        ensure!(data.is_object(), "Invalid server information");
        let Some(user) = data["username"].as_str().filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        if data["needs_mfa_setup"] == true {
            return Ok(None);
        }
        ensure!(
            data["authorized_via_ticket"] != true,
            "Use a user login instead of a ticket"
        );
        ensure!(
            !user.contains(':') && printable(user),
            "Invalid SSH username"
        );
        let url = Url::parse(&self.origin)?;
        let endpoint = self
            .ssh_host
            .as_deref()
            .or_else(|| data["external_hosts"]["ssh"].as_str())
            .or_else(|| data["external_host"].as_str())
            .or_else(|| url.host_str())
            .context("Missing SSH host")?;
        let port = match (self.ssh_port, data["ports"].get("ssh")) {
            (Some(value), _) => value,
            (_, Some(Value::Null)) => bail!("SSH is disabled on this Warpgate server"),
            (_, Some(number)) => {
                serde_json::from_value(number.clone()).context("Invalid SSH port")?
            }
            (_, None) => 2222,
        };
        ensure!(port > 0, "Invalid SSH port");
        Ok(Some(Account {
            username: user.to_owned(),
            host: host(endpoint)?,
            port,
            can_enroll: data["own_credential_management_allowed"]
                .as_bool()
                .unwrap_or(true),
        }))
    }

    fn check_account(&self, expected: &Account) -> Result<()> {
        ensure!(
            self.account()?.as_ref() == Some(expected),
            AccessError::SignedOut
        );
        Ok(())
    }

    pub fn targets(&self, expected: &Account) -> Result<Vec<Target>> {
        self.check_account(expected)?;
        let data = self.call("targets", None)?;
        let mut list = Vec::new();
        for item in data.as_array().context("Expected a target list")? {
            if !item["kind"]
                .as_str()
                .is_some_and(|k| k.eq_ignore_ascii_case("ssh"))
            {
                continue;
            }
            let name = item["name"].as_str().context("Missing SSH target name")?;
            ensure!(
                printable(name) && !name.trim().is_empty(),
                "Invalid SSH target name"
            );
            list.push(Target {
                name: name.to_owned(),
                group: clean(
                    item["group"]["name"]
                        .as_str()
                        .or_else(|| item["group"].as_str()),
                ),
                description: clean(item["description"].as_str()),
            });
        }
        list.sort_by_cached_key(|t| (t.group.to_lowercase(), t.name.to_lowercase()));
        Ok(list)
    }

    pub fn key_hints(&self) -> Result<KeyHints> {
        let data = self.call("profile/credentials", None)?;
        let keys = data["public_keys"]
            .as_array()
            .context("Missing public key list")?;
        let hints = keys
            .iter()
            .map(|item| {
                item["abbreviated"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .context("Missing public key abbreviation")
            })
            .collect::<Result<_>>()?;
        Ok(KeyHints(hints))
    }

    pub fn enroll(&self, account: &Account, key: &PublicKey, label: &str) -> Result<()> {
        ensure!(account.can_enroll, AccessError::Forbidden);
        self.check_account(account)?;
        self.call(
            "profile/credentials/public-keys",
            Some(json!({
                "label": label, "openssh_public_key": key.openssh,
            })),
        )?;
        Ok(())
    }
}

fn printable(s: &str) -> bool {
    !s.chars()
        .any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

fn clean(text: Option<&str>) -> String {
    text.unwrap_or_default()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(char::is_control, " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::VecDeque};

    struct MockBrowser {
        replies: RefCell<VecDeque<Reply>>,
        calls: RefCell<Vec<(String, Option<Value>)>>,
    }

    impl Transport for MockBrowser {
        fn request(&self, origin: &str, path: &str, body: Option<Value>) -> Result<Reply> {
            assert_eq!(origin, "https://gate.example:8888");
            self.calls.borrow_mut().push((path.into(), body));
            Ok(self
                .replies
                .borrow_mut()
                .pop_front()
                .expect("unexpected request"))
        }
    }

    fn mock(replies: Vec<Reply>) -> Gateway<MockBrowser> {
        Gateway {
            origin: "https://gate.example:8888".into(),
            ssh_host: None,
            ssh_port: None,
            browser: MockBrowser {
                replies: RefCell::new(replies.into()),
                calls: RefCell::default(),
            },
        }
    }
    fn ok(data: Value) -> Reply {
        Reply { status: 200, data }
    }
    fn status(code: u16) -> Reply {
        Reply {
            status: code,
            data: Value::Null,
        }
    }
    fn info() -> Reply {
        ok(json!({"username":"alice@work", "ports":{"ssh":2022},
            "external_hosts":{"ssh":"ssh.example"}, "external_host":"gate.example",
            "own_credential_management_allowed": true
        }))
    }
    fn key() -> PublicKey {
        PublicKey {
            openssh: "ssh-ed25519 abcdefghijklmnopqrstuvwxyz".into(),
            fingerprint: "SHA256:example".into(),
        }
    }

    #[test]
    fn normalizes_server_address() {
        assert_eq!(
            origin("GATE.EXAMPLE:8888/@warpgate#/").unwrap(),
            "https://gate.example:8888"
        );
        assert_eq!(origin("https://[::1]:443/").unwrap(), "https://[::1]");
        for value in [
            "http://gate",
            "ssh://gate",
            "https://user:secret@gate",
            "host:0",
            "host:65536",
            "gate?token=abc",
            "a\\b",
            "user@host",
            "a/path",
            "a\nb",
        ] {
            assert!(origin(value).is_err(), "{value}");
        }
    }

    #[test]
    fn rejects_invalid_ssh_hosts() {
        assert_eq!(host("[::1]").unwrap(), "::1");
        for value in [
            "-oProxyCommand=bad",
            "-F",
            "a:b",
            "a b",
            "user@host",
            "host:2222",
            "a\nb",
            "",
        ] {
            assert!(host(value).is_err());
        }
    }

    #[test]
    fn waits_for_login_and_mfa() {
        let gateway = mock(vec![
            status(401),
            ok(json!({"username":null})),
            ok(json!({"username":"alice","needs_mfa_setup":true})),
            info(),
        ]);
        for _ in 0..3 {
            assert!(gateway.account().unwrap().is_none());
        }
        let account = gateway.account().unwrap().unwrap();
        assert_eq!(account.address(), "alice@work @ ssh.example:2022");
        assert!(account.can_enroll);
    }

    #[test]
    fn defaults_and_overrides() {
        let mut gateway = mock(vec![
            ok(json!({"username":"alex"})),
            ok(
                json!({"username":"alex","external_host":"alt","own_credential_management_allowed":false}),
            ),
            info(),
        ]);
        assert_eq!(
            gateway.account().unwrap().unwrap().address(),
            "alex @ gate.example:2222"
        );
        let account = gateway.account().unwrap().unwrap();
        assert_eq!(account.host, "alt");
        assert!(!account.can_enroll);
        assert!(gateway.enroll(&account, &key(), "laptop").is_err());
        gateway.ssh_host = Some("bastion".into());
        gateway.ssh_port = Some(2223);
        assert_eq!(
            gateway.account().unwrap().unwrap().address(),
            "alice@work @ bastion:2223"
        );
    }

    #[test]
    fn rejects_invalid_or_unsupported_accounts() {
        for data in [
            json!({"username":"alex","ports":{"ssh":null}}),
            json!({"username":"alex","ports":{"ssh":65536}}),
            json!({"username":"alex:admin"}),
            json!({"username":"alex","authorized_via_ticket":true}),
            json!({"username":"alex","external_host":"-F"}),
        ] {
            assert!(mock(vec![ok(data)]).account().is_err());
        }
    }

    #[test]
    fn filters_ssh_and_cleans_text() {
        let gateway = mock(vec![
            info(),
            info(),
            ok(json!([
                {"name":"db","kind":"SSH", "description":"Build\nworker", "group":{"name":"Tools"}},
                {"name":"web","kind":"Http"}, {"name":"database","kind":"Postgres"},
                {"name":"edge","kind":"Ssh","group":null}
            ])),
        ]);
        let user = gateway.account().unwrap().unwrap();
        let targets = gateway.targets(&user).unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].name, "edge");
        assert_eq!(targets[1].description, "Build worker");
        let matcher = fuzzy_matcher::skim::SkimMatcherV2::default().ignore_case();
        assert!(
            targets[1]
                .score(&matcher, &["db", "tools", "worker"])
                .is_some()
        );
        assert!(targets[1].score(&matcher, &["db", "network"]).is_none());
    }

    #[test]
    fn rejects_control_characters_in_device_name() {
        let gateway = mock(vec![
            info(),
            info(),
            ok(json!([{"kind":"ssh","name":"bad\x1b[0m"}])),
        ]);
        let user = gateway.account().unwrap().unwrap();
        assert!(gateway.targets(&user).is_err());
    }

    #[test]
    fn refuses_registration_or_refresh_after_account_change() {
        for second in [ok(json!({"username":"other"})), status(401)] {
            let gateway = mock(vec![info(), second]);
            let user = gateway.account().unwrap().unwrap();
            let e = gateway.enroll(&user, &key(), "laptop").unwrap_err();
            assert_eq!(e.downcast_ref(), Some(&AccessError::SignedOut));
            assert!(
                gateway
                    .browser
                    .calls
                    .borrow()
                    .iter()
                    .all(|(path, body)| path == "info" && body.is_none())
            );
        }
        let gateway = mock(vec![info(), ok(json!({}))]);
        let user = gateway.account().unwrap().unwrap();
        assert!(gateway.targets(&user).is_err());
    }

    #[test]
    fn duplicate_hint_and_public_only_enrollment() {
        let gateway = mock(vec![
            info(),
            ok(json!({"public_keys":[{"abbreviated":"ssh-ed2551...qrstuvwxyz"}]})),
            info(),
            status(201),
        ]);
        let user = gateway.account().unwrap().unwrap();
        let hints = gateway.key_hints().unwrap();
        assert!(hints.matches(&key()));
        let mut other = key();
        other.openssh.push('a');
        assert!(!hints.matches(&other));
        gateway.enroll(&user, &key(), "laptop").unwrap();
        let calls = gateway.browser.calls.borrow();
        assert_eq!(calls[1], ("profile/credentials".into(), None));
        assert_eq!(
            calls[3],
            (
                "profile/credentials/public-keys".into(),
                Some(json!({"label":"laptop","openssh_public_key":key().openssh}))
            )
        );
    }

    #[test]
    fn distinguishes_missing_keys_from_unreadable_registrations() {
        let gateway = mock(vec![
            ok(json!({"public_keys":[]})),
            ok(json!({"public_keys":[{"label":"work"}]})),
            ok(json!({})),
        ]);
        let mut hints = gateway.key_hints().unwrap();
        assert!(!hints.matches(&key()));
        hints.remember(&key());
        assert!(hints.matches(&key()));
        assert!(gateway.key_hints().is_err());
        assert!(gateway.key_hints().is_err());
    }

    #[test]
    fn handles_forbidden_redirect_and_bad_response() {
        let gateway = mock(vec![status(403), status(302), status(0)]);
        let e = gateway.key_hints().unwrap_err();
        assert_eq!(e.downcast_ref(), Some(&AccessError::Forbidden));
        assert!(gateway.account().unwrap_err().to_string().contains("302"));
        assert!(gateway.account().is_err());
    }
}
