//! SSH startup display. OpenSSH still owns stdin, the PTY and stderr.
use std::{
    io::{self, Read, Write},
    process::{Command, ExitStatus, Stdio},
    sync::mpsc::{self, RecvTimeoutError},
    time::Duration,
};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct LoginText {
    pub header: bool,
    pub route: bool,
    pub system_banner: bool,
    pub motd: bool,
    pub last_login: bool,
}

impl LoginText {
    pub fn remote_command(self) -> Option<&'static str> {
        // A normal shell request is needed for the server's real login notices.
        if self.system_banner || self.motd || self.last_login {
            None
        } else if self.header || self.route {
            Some(r#"exec "$SHELL" -l"#)
        } else {
            Some(r#"printf '\033[2J\033[H'; exec "$SHELL" -l"#)
        }
    }

    fn standalone_header(self) -> bool {
        self.header && !self.route
    }

    fn needs_filter(self) -> bool {
        let all_visible = self.route && self.system_banner && self.motd && self.last_login;
        self.header || (self.remote_command().is_none() && !all_visible)
    }

    pub fn run(self, cmd: &mut Command, username: &str) -> io::Result<ExitStatus> {
        if self.standalone_header() {
            println!("{username}");
        }
        if !self.needs_filter() {
            return cmd.status();
        }
        let mut child = cmd.stdout(Stdio::piped()).spawn()?;
        let output = child.stdout.take().expect("piped SSH output");
        if let Err(error) = relay(output, io::stdout().lock(), self, username) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        child.wait()
    }
}

// Inspect only the initial PTY output for custom login displays. Use a
// bounded channel so a prompt without a newline is never stuck in read_line.
fn relay(
    mut source: impl Read + Send + 'static,
    mut out: impl Write,
    text: LoginText,
    username: &str,
) -> io::Result<()> {
    let (tx, rx) = mpsc::sync_channel(4);
    let reader = std::thread::spawn(move || -> io::Result<()> {
        let mut buffer = [0; 16384];
        loop {
            match source.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    if tx.send(buffer[..n].to_vec()).is_err() {
                        return Ok(());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    });
    let mut startup = Startup::new(text, username);
    loop {
        let chunk = if startup.pending.is_empty() && (!startup.server_text || startup.done) {
            rx.recv().ok()
        } else {
            match rx.recv_timeout(Duration::from_millis(80)) {
                Ok(data) => Some(data),
                Err(RecvTimeoutError::Timeout) => {
                    startup.partial(&mut out)?;
                    out.flush()?;
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => None,
            }
        };
        let Some(chunk) = chunk else { break };
        startup.feed(&chunk, &mut out)?;
        out.flush()?;
    }
    startup.partial(&mut out)?;
    out.flush()?;
    reader.join().expect("SSH output reader")
}

struct Startup<'a> {
    text: LoginText,
    username: &'a str,
    pending: Vec<u8>,
    in_motd: bool,
    server_text: bool,
    done: bool,
    remaining: usize,
}

// Ignore terminal styling and line erasure when matching the start of a
// greeting. Write the original bytes, including styling, for visible lines.
fn unstyled_start(mut line: &str) -> &str {
    line = line.trim();
    while let Some(rest) = line.strip_prefix("\x1b[") {
        let Some(end) = rest.find(|c: char| ('@'..='~').contains(&c)) else {
            break;
        };
        line = rest[end + 1..].trim_start();
    }
    line
}

impl<'a> Startup<'a> {
    fn new(text: LoginText, username: &'a str) -> Self {
        Self {
            text,
            username,
            pending: Vec::new(),
            in_motd: false,
            server_text: false,
            done: false,
            remaining: 65536,
        }
    }

    fn feed(&mut self, mut bytes: &[u8], out: &mut impl Write) -> io::Result<()> {
        while !self.done && !bytes.is_empty() {
            let end = bytes
                .iter()
                .position(|b| *b == b'\n')
                .map_or(bytes.len(), |i| i + 1);
            let (part, rest) = bytes.split_at(end);
            bytes = rest;
            self.pending.extend_from_slice(part);
            self.remaining = self.remaining.saturating_sub(part.len());
            if self.remaining == 0 {
                self.done = true;
                out.write_all(&self.pending)?;
                self.pending.clear();
            } else if part.ends_with(b"\n") {
                self.line(out, false)?;
            }
        }
        out.write_all(bytes)
    }

    fn partial(&mut self, out: &mut impl Write) -> io::Result<()> {
        if self.pending.is_empty() {
            // After a gap in the server greeting, never filter later output.
            self.done = true;
            return Ok(());
        }
        self.line(out, true)
    }

    fn line(&mut self, out: &mut impl Write, partial: bool) -> io::Result<()> {
        let raw = std::mem::take(&mut self.pending);
        let original = String::from_utf8_lossy(&raw);
        let line = unstyled_start(&original);
        // The route is animated with carriage returns and may contain color
        // escapes and a hyperlink. Never match a bare mention of Warpgate.
        let show = if !self.server_text
            && line.contains("You")
            && line.contains("Warpgate")
            && (line.contains('─') || line.contains('●'))
        {
            if self.text.header && self.text.route {
                // Replace only the first endpoint of each redraw. Preserve
                // the server's colors, links, jump hosts and target name.
                for frame in original.split_inclusive('\r') {
                    if let Some((prefix, rest)) = frame.split_once("You")
                        && rest.contains("Warpgate")
                    {
                        write!(out, "{prefix}{}{rest}", self.username)?;
                    } else {
                        out.write_all(frame.as_bytes())?;
                    }
                }
                return Ok(());
            }
            self.text.route
        } else if (partial && !line.is_empty())
            || original.contains("\x1b[?2004h")
            || original.contains("\x1b[?1049h")
        {
            // Hand over at the first shell prompt, including unrecognized prompts.
            self.done = true;
            true
        } else if line.starts_with("Last login:") {
            self.done = true;
            self.text.last_login
        } else if line.starts_with("Linux ") || line.starts_with("Welcome to Ubuntu ") {
            self.server_text = true;
            self.text.system_banner
        } else if line.starts_with("The programs included with the Debian")
            || line.starts_with("Debian GNU/Linux comes with")
            || line.starts_with("* Documentation:")
        {
            self.server_text = true;
            self.in_motd = true;
            self.text.motd
        } else if self.in_motd {
            if line.contains("permitted by applicable law.") {
                self.in_motd = false;
            }
            self.text.motd
        } else {
            self.text.route || !original.trim().is_empty()
        };
        if show {
            out.write_all(&raw)?
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE: &str = "\r\x1b[32m●\x1b[0m You ─── ● Warpgate ─── ● vm\r\n";
    const LAST: &str = "Last login: Tue Dec 22 from 192.0.2.1\r\n";
    const PROMPT: &str = "alex@vm:~$ ";

    #[test]
    fn all_visibility_combinations_preserve_the_shell() -> io::Result<()> {
        for bits in 0..32 {
            let text = LoginText {
                header: bits & 1 != 0,
                route: bits & 2 != 0,
                system_banner: bits & 4 != 0,
                motd: bits & 8 != 0,
                last_login: bits & 16 != 0,
            };
            assert_eq!(text.standalone_header(), text.header && !text.route);
            let server_greeting = text.system_banner || text.motd || text.last_login;
            assert_eq!(text.remote_command().is_none(), server_greeting);
            for (banner, motd) in [
                (
                    "Linux vm 6.12 x86_64\r\n",
                    "The programs included with the Debian GNU/Linux system\r\nDebian GNU/Linux comes with ABSOLUTELY NO WARRANTY,\r\npermitted by applicable law.\r\n",
                ),
                (
                    "Welcome to Ubuntu 24.04 LTS\r\n",
                    " * Documentation: example\r\nSystem load: 0.2\r\n",
                ),
            ] {
                let mut input = String::from(ROUTE);
                if server_greeting {
                    input.push_str(&format!("{banner}{motd}{LAST}"));
                }
                input.push_str(PROMPT);
                let mut output = vec![];
                if text.needs_filter() {
                    let mut startup = Startup::new(text, "alex");
                    for chunk in input.as_bytes().chunks(3) {
                        startup.feed(chunk, &mut output)?;
                    }
                    startup.partial(&mut output)?;
                    startup.feed(b"Last login: user output\r\n", &mut output)?;
                    assert!(output.ends_with(b"Last login: user output\r\n"));
                } else if text == LoginText::default() {
                    assert!(text.remote_command().unwrap().contains(r"\033[2J"));
                    continue;
                } else {
                    output.extend_from_slice(input.as_bytes());
                }
                let shown = String::from_utf8(output).unwrap();
                let named_route = ROUTE.replace("You", "alex");
                for (part, enabled) in [
                    (ROUTE, text.route && !text.header),
                    (named_route.as_str(), text.route && text.header),
                    (banner, text.system_banner),
                    (motd, text.motd),
                    (LAST, text.last_login),
                    (PROMPT, true),
                ] {
                    assert_eq!(
                        shown.contains(part),
                        enabled,
                        "{text:?} {part:?} in {shown:?}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn named_route_keeps_redraws_links_and_target_names() -> io::Result<()> {
        let text = LoginText {
            header: true,
            route: true,
            ..LoginText::default()
        };
        let mut startup = Startup::new(text, "alex@example.org");
        let mut output = vec![];
        let frame =
            "● You ── ● \x1b]8;;https://gate.example\x07Warpgate\x1b]8;;\x07 ── ● YouTube VM";
        let input = format!("{frame}\r{frame}\r\n");
        for byte in input.as_bytes().chunks(1) {
            startup.feed(byte, &mut output)?;
        }
        assert_eq!(
            output,
            input.replace("● You ", "● alex@example.org ").as_bytes()
        );
        Ok(())
    }

    #[test]
    fn styled_greetings_and_shell_prompts_keep_their_escape_sequences() -> io::Result<()> {
        let mut startup = Startup::new(
            LoginText {
                system_banner: true,
                ..Default::default()
            },
            "alex",
        );
        let mut output = vec![];
        let banner = b"\x1b[2K\r\x1b[1mLinux test\x1b[0m\r\n";
        startup.feed(banner, &mut output)?;
        startup.feed(b"\x1b[32m * Documentation: example\r\n", &mut output)?;
        let prompt = b"\x1b[?2004hprompt\nLast login: command output\n";
        startup.feed(prompt, &mut output)?;
        assert_eq!(output, [banner.as_slice(), prompt].concat());
        Ok(())
    }

    #[test]
    fn no_last_login_or_unrecognized_prompt_does_not_swallow_input() -> io::Result<()> {
        let mut startup = Startup::new(LoginText::default(), "alex");
        let mut output = vec![];
        startup.feed(
            b"Welcome to Ubuntu 24.04\n * Documentation: example\nPassword: ",
            &mut output,
        )?;
        startup.partial(&mut output)?;
        startup.feed(b"Linux custom command\n\xff", &mut output)?;
        assert_eq!(output, b"Password: Linux custom command\n\xff");
        let mut output = vec![];
        relay(
            &b"Warpgate approval required\nEnter code: "[..],
            &mut output,
            LoginText::default(),
            "alex",
        )?;
        assert_eq!(output, b"Warpgate approval required\nEnter code: ");
        Ok(())
    }
}
