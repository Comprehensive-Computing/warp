use super::*;
use crate::{
    gateway::Account,
    ssh::{self, Identity},
};
use anyhow::{Context, ensure};

fn port(value: &str) -> Result<u16> {
    let port = value
        .parse::<u16>()
        .context("Enter a port from 1 to 65535")?;
    ensure!(port != 0, "Enter a port from 1 to 65535");
    Ok(port)
}

fn tunnel(
    remote: bool,
    listen: u16,
    host: &str,
    destination: u16,
) -> Result<(String, &'static str)> {
    let host = crate::gateway::host(host)?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Ok((
        format!("127.0.0.1:{listen}:{host}:{destination}"),
        if remote { "-R" } else { "-L" },
    ))
}

impl Ui {
    pub fn forward(
        &mut self,
        account: &Account,
        target: &Target,
        key: &Identity,
    ) -> Result<String> {
        let Some(direction) = self.menu(
            "Port forwarding",
            &target.name,
            &[
                (
                    "Local".into(),
                    "Listen here and connect from the target".into(),
                ),
                (
                    "Remote".into(),
                    "Listen on the target and connect from here".into(),
                ),
            ],
            0,
        )?
        else {
            return Ok(String::new());
        };
        let remote = direction == 1;
        let (from, to) = if remote {
            (target.name.as_str(), "This computer")
        } else {
            ("This computer", target.name.as_str())
        };
        let Some(listen) = self.prompt(
            "Port forwarding",
            "Listening port",
            &format!("{from} · 127.0.0.1"),
            "",
        )?
        else {
            return Ok(String::new());
        };
        let listen = port(&listen)?;
        let Some(host) = self.prompt(
            "Port forwarding",
            "Destination host",
            &format!("Address as seen from {to}"),
            "127.0.0.1",
        )?
        else {
            return Ok(String::new());
        };
        let Some(dest) = self.prompt(
            "Port forwarding",
            "Destination port",
            &host,
            &listen.to_string(),
        )?
        else {
            return Ok(String::new());
        };
        let (spec, flag) = tunnel(remote, listen, &host, port(&dest)?)?;
        let summary = format!("{from}  127.0.0.1:{listen}  →  {to}  {host}:{dest}");
        if self
            .menu(
                "Port forwarding",
                &summary,
                &[("Start tunnel".into(), "Ctrl+C stops forwarding".into())],
                0,
            )?
            .is_none()
        {
            return Ok(String::new());
        }
        let mut command = ssh::transport(
            account,
            target,
            key,
            &["-N", "-T", "-o", "ExitOnForwardFailure=yes", flag, &spec],
        )?;
        self.with_terminal(Some(&summary), || {
            println!("Keep this session open to forward traffic. Press Ctrl+C to stop.");
            let status = command.status()?;
            if !status.success() && status.code().is_some() && status.code() != Some(130) {
                println!("SSH exited with {status}. Press Enter to return.");
                std::io::stdin().read_line(&mut String::new())?;
            }
            Ok("Port forwarding stopped.".into())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_tunnels_validate_both_endpoints() {
        assert_eq!(
            tunnel(false, 8080, "localhost", 80).unwrap(),
            ("127.0.0.1:8080:localhost:80".into(), "-L")
        );
        assert_eq!(
            tunnel(true, 9090, "::1", 90).unwrap(),
            ("127.0.0.1:9090:[::1]:90".into(), "-R")
        );
        assert!(tunnel(false, 1, "host:80", 2).is_err());
        for s in ["0", "65536", "-1", "22:80"] {
            assert!(port(s).is_err())
        }
    }
}
