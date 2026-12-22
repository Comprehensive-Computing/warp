//! Firefox serves WebDriver BiDi directly. Start a new browser instance and
//! discover its ephemeral socket only from the profile we created for it.
use std::{
    cell::RefCell,
    fs,
    io::{ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    path::Path,
    process::Child,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use tungstenite::{Message, WebSocket};

use super::browser_command;
use crate::gateway::{AccessError, Reply, Transport};

struct Instance {
    child: Child,
    profile: TempDir,
}

impl Instance {
    fn start(executable: &Path) -> Result<Self> {
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let profile = builder.prefix("warpgate-firefox-").tempdir()?;
        let child = browser_command(executable)
            .arg("--new-instance")
            .arg("--profile")
            .arg(profile.path())
            .args(["--remote-debugging-port", "0", "about:blank"])
            .spawn()
            .context("Could not start Firefox")?;
        Ok(Self { child, profile })
    }

    fn endpoint(&mut self) -> Result<SocketAddr> {
        let file = self.profile.path().join("WebDriverBiDiServer.json");
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait()? {
                bail!("Firefox exited during startup ({status}). Check your graphical session.");
            }
            match fs::read(&file) {
                // Firefox can create the file before it finishes writing JSON.
                Ok(bytes) => match endpoint(&bytes) {
                    Err(e)
                        if e.downcast_ref::<serde_json::Error>()
                            .is_some_and(|e| e.is_eof()) => {}
                    result => return result,
                },
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
            ensure!(
                start.elapsed() < Duration::from_secs(20),
                "Firefox did not start its built-in WebDriver. Update Firefox or install geckodriver."
            );
            thread::sleep(Duration::from_millis(75));
        }
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        // Also clean up when session setup or navigation fails.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn endpoint(data: &[u8]) -> Result<SocketAddr> {
    #[derive(Deserialize)]
    struct Address {
        ws_host: String,
        ws_port: u16,
    }
    let info: Address = serde_json::from_slice(data).context("Invalid Firefox startup data")?;
    let host = match info.ws_host.as_str() {
        "localhost" => IpAddr::V4(Ipv4Addr::LOCALHOST),
        "[::1]" => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        name => name
            .parse::<IpAddr>()
            .context("Invalid Firefox loopback address")?,
    };
    ensure!(
        host.is_loopback() && info.ws_port != 0,
        "Invalid Firefox loopback address"
    );
    Ok(SocketAddr::new(host, info.ws_port))
}

// Both browser backends run exactly the same origin-checked fetch. Pass all
// values as protocol arguments, never as executable JavaScript. A JSON string
// keeps nested API objects independent of BiDi's remote-value encoding.
const FETCH: &str = concat!(
    "(args) => new Promise(done => (function () {\n",
    include_str!("../request.js"),
    "\n})(...JSON.parse(args), done)).then(value => JSON.stringify(value))"
);

struct Connection<S> {
    socket: WebSocket<S>,
    id: u64,
}

impl<S: Read + Write> Connection<S> {
    fn command(&mut self, method: &str, params: Value) -> Result<Value> {
        self.id += 1;
        let packet = json!({"id": self.id, "method": method, "params": params});
        self.socket
            .send(Message::text(packet.to_string()))
            .map_err(|_| AccessError::SignedOut)?;
        loop {
            let message = self.socket.read().map_err(|_| AccessError::SignedOut)?;
            let Message::Text(text) = message else {
                if message.is_close() {
                    bail!(AccessError::SignedOut)
                }
                continue;
            };
            let mut reply: Value = serde_json::from_str(&text)?;
            if reply["type"] == "event" {
                continue;
            }
            ensure!(reply["id"] == self.id, "Unexpected Firefox response");
            match reply["type"].as_str() {
                Some("success") => {
                    return reply
                        .get_mut("result")
                        .map(Value::take)
                        .context("Missing Firefox result");
                }
                _ if matches!(
                    reply["error"].as_str(),
                    Some("no such frame" | "invalid session id")
                ) =>
                {
                    bail!(AccessError::SignedOut)
                }
                // Error messages may contain URLs from the sign-in flow.
                _ => bail!("Firefox failed to run {method}"),
            }
        }
    }

    fn open(&mut self, origin: &str) -> Result<String> {
        self.command(
            "session.new",
            json!({"capabilities":{"alwaysMatch":{"acceptInsecureCerts":false}}}),
        )?;
        let tree = self.command("browsingContext.getTree", json!({"maxDepth":0}))?;
        let context = tree["contexts"][0]["context"]
            .as_str()
            .context("Firefox did not open a tab")?;
        self.command(
            "browsingContext.navigate",
            json!({
                "context":context, "url":format!("{origin}/@warpgate"), "wait":"interactive"
            }),
        )?;
        Ok(context.to_owned())
    }

    fn fetch(
        &mut self,
        context: &str,
        origin: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Reply> {
        let args = json!([origin, path, body]).to_string();
        let value = self.command(
            "script.callFunction",
            json!({
                "target":{"context":context}, "awaitPromise":true,
                "functionDeclaration":FETCH,
                "arguments":[{"type":"string", "value":args}]
            }),
        )?;
        let text = value["result"]["value"]
            .as_str()
            .context("Firefox could not query Warpgate")?;
        serde_json::from_str(text).context("Unexpected response from Warpgate")
    }
}

pub(super) struct Firefox {
    instance: Instance,
    connection: RefCell<Connection<TcpStream>>,
    context: String,
}

impl Firefox {
    pub(super) fn launch(path: &Path, origin: &str) -> Result<Self> {
        let mut instance = Instance::start(path)?;
        let address = instance.endpoint()?;
        let stream = TcpStream::connect_timeout(&address, Duration::from_secs(3))
            .context("Could not connect to the temporary Firefox window")?;
        stream.set_read_timeout(Some(Duration::from_secs(35)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let (socket, _) = tungstenite::client(format!("ws://{address}/session"), stream)
            .map_err(|_| anyhow::anyhow!("Could not open the Firefox WebDriver BiDi session"))?;
        let mut connection = Connection { socket, id: 0 };
        let context = connection.open(origin)?;
        Ok(Self {
            instance,
            connection: RefCell::new(connection),
            context,
        })
    }
}

impl Transport for Firefox {
    fn request(&self, origin: &str, path: &str, body: Option<Value>) -> Result<Reply> {
        self.connection
            .borrow_mut()
            .fetch(&self.context, origin, path, body)
    }
}

impl Drop for Firefox {
    fn drop(&mut self) {
        let connection = self.connection.get_mut();
        let _ = connection
            .socket
            .get_mut()
            .set_read_timeout(Some(Duration::from_secs(1)));
        let _ = connection.command("browser.close", json!({}));
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2)
            && matches!(self.instance.child.try_wait(), Ok(None))
        {
            thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};
    use tungstenite::protocol::Role;

    #[cfg(unix)]
    #[test]
    fn launches_an_isolated_profile_and_removes_it_on_setup_failure() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let program = dir.path().join("firefox");
        fs::write(
            &program,
            r#"#!/bin/sh
set -e
test "$1" = --new-instance
test "$2" = --profile
test "$4" = --remote-debugging-port
test "$5" = 0
test "$6" = about:blank
printf '%s' '{"ws_host":"example.org","ws_port":9876}' > "$3/WebDriverBiDiServer.json"
exec sleep 10
"#,
        )?;
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700))?;
        let mut instance = Instance::start(&program)?;
        let profile = instance.profile.path().to_owned();
        assert_eq!(profile.metadata()?.permissions().mode() & 0o077, 0);
        let err = instance.endpoint().unwrap_err();
        assert!(err.to_string().contains("loopback"), "{err:#}");
        drop(instance);
        assert!(!profile.exists());
        Ok(())
    }

    #[test]
    fn accepts_only_local_profile_endpoints() {
        for host in ["localhost", "127.0.0.1", "::1", "[::1]"] {
            let data = json!({"ws_host":host,"ws_port":54321}).to_string();
            let addr = endpoint(data.as_bytes()).unwrap();
            assert!(addr.ip().is_loopback());
            assert_eq!(addr.port(), 54321);
        }
        for invalid in [
            json!({"ws_host":"localhost","ws_port":0}),
            json!({"ws_host":"127.0.0.1","ws_port":65536}),
            json!({"ws_host":"example.org","ws_port":4444}),
            json!({"ws_host":"10.0.0.1","ws_port":4444}),
            json!({"ws_host":"0.0.0.0","ws_port":4444}),
        ] {
            assert!(endpoint(invalid.to_string().as_bytes()).is_err());
        }
    }

    // Exercise the real WebSocket framing without opening a network socket.
    #[derive(Default)]
    struct Wire {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Wire {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Wire {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn connection(replies: Vec<Value>) -> Connection<Wire> {
        let mut peer = WebSocket::from_raw_socket(Wire::default(), Role::Server, None);
        for reply in replies {
            peer.send(Message::text(reply.to_string())).unwrap();
        }
        let wire = Wire {
            input: Cursor::new(std::mem::take(&mut peer.get_mut().output)),
            ..Wire::default()
        };
        Connection {
            socket: WebSocket::from_raw_socket(wire, Role::Client, None),
            id: 0,
        }
    }

    #[test]
    fn navigates_and_queries_warpgate_in_the_temporary_tab() -> Result<()> {
        let origin = "https://gate.example:8888";
        let mut client = connection(vec![
            json!({"type":"success","id":1,"result":{"sessionId":"session"}}),
            json!({"type":"success","id":2,"result":{"contexts":[{"context":"first"}]}}),
            json!({"type":"event","method":"browsingContext.load","params":{}}),
            json!({"type":"success","id":3,"result":{"navigation":"started"}}),
            json!({"type":"success","id":4,"result":{"type":"success","result":{
                "type":"string","value":json!({"status":200,"data":{"username":"alice"}}).to_string()}}}),
            json!({"type":"success","id":5,"result":{"type":"success","result":{
                "type":"string","value":json!({"status":201}).to_string()}}}),
        ]);
        let context = client.open(origin)?;
        let reply = client.fetch(&context, origin, "info", None)?;
        assert_eq!(reply.data["username"], "alice");
        let key = json!({"label":"alice's \"key\"","openssh_public_key":"public"});
        let path = "profile/credentials/public-keys";
        assert_eq!(
            client
                .fetch(&context, origin, path, Some(key.clone()))?
                .status,
            201
        );

        let wire = Wire {
            input: Cursor::new(std::mem::take(&mut client.socket.get_mut().output)),
            ..Wire::default()
        };
        let mut peer = WebSocket::from_raw_socket(wire, Role::Server, None);
        let mut read =
            || -> Value { serde_json::from_str(peer.read().unwrap().to_text().unwrap()).unwrap() };
        let session = read();
        assert_eq!(session["method"], "session.new");
        assert_eq!(
            session["params"]["capabilities"]["alwaysMatch"]["acceptInsecureCerts"],
            false
        );
        assert_eq!(read()["method"], "browsingContext.getTree");
        let nav = read();
        assert_eq!(nav["method"], "browsingContext.navigate");
        assert_eq!(nav["params"]["context"], "first");
        assert_eq!(nav["params"]["url"], format!("{origin}/@warpgate"));
        for args in [json!([origin, "info", null]), json!([origin, path, key])] {
            let cmd = read();
            assert_eq!(cmd["method"], "script.callFunction");
            assert_eq!(cmd["params"]["target"]["context"], "first");
            assert_eq!(cmd["params"]["awaitPromise"], true);
            assert_eq!(cmd["params"]["arguments"][0]["value"], args.to_string());
            assert_eq!(cmd["params"]["functionDeclaration"], FETCH);
        }
        Ok(())
    }

    #[test]
    fn closed_tab_requests_a_new_session_and_keeps_diagnostics_private() {
        let mut client = connection(vec![
            json!({"id":1, "type":"error","error":"no such frame","message":"sensitive URL"}),
        ]);
        let error = client
            .fetch("tab", "https://gate.example", "info", None)
            .err()
            .unwrap();
        assert_eq!(error.downcast_ref(), Some(&AccessError::SignedOut));
        assert!(!error.to_string().contains("sensitive"));
    }
}
