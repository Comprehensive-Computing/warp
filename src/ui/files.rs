use super::*;
mod properties;
use crate::Preferences;
use crate::{
    gateway::Account,
    ssh::{self, Identity},
};
use anyhow::{Context, ensure};
use properties::{Column, local_attrs};
use russh_sftp::{
    client::{Config, SftpSession},
    protocol::{FileAttributes, OpenFlags},
};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    runtime::Runtime,
};

// Keep the lookup on the existing SFTP connection. Restricted accounts
// and non-Unix devices may have no readable hostname file.
async fn remote_hostname(sftp: &SftpSession, path: &str) -> Option<String> {
    let attrs = sftp.symlink_metadata(path).await.ok()?;
    if !attrs.file_type().is_file() || attrs.size.is_some_and(|size| size > 256) {
        return None;
    }
    let mut file = sftp.open(path).await.ok()?.take(257);
    let mut value = String::new();
    file.read_to_string(&mut value).await.ok()?;
    if value.len() > 256 {
        return None;
    }
    crate::gateway::host(value.trim()).ok()
}

struct Entry {
    name: String,
    directory: bool,
    attrs: FileAttributes,
}

#[derive(Default)]
struct Pane {
    entries: Vec<Entry>,
    state: TableState,
}

fn valid(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && !name.contains(['/', '\\', ':'])
        && !name.contains(char::is_control)
}

// Remote files can have names that Windows interprets as devices. Keep them
// visible so the user can supply another name in the download prompt.
#[cfg(any(windows, test))]
fn windows_filename(name: &str) -> bool {
    if !valid(name) || name.ends_with([' ', '.']) || name.contains(['<', '>', '"', '|', '?', '*']) {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "NUL" | "AUX" | "PRN" | "CONIN$" | "CONOUT$"
    ) {
        return false;
    }
    !matches!(
        stem.strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT")),
        Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
    )
}

fn remote_path(dir: &str, name: &str) -> String {
    format!("{}/{}", dir.trim_end_matches('/'), name)
}

impl Pane {
    fn new(mut entries: Vec<Entry>) -> Self {
        entries.sort_by_cached_key(|e| (!e.directory, e.name.to_lowercase()));
        let state = TableState::default().with_selected((!entries.is_empty()).then_some(0));
        Self { entries, state }
    }
    fn local(path: &Path) -> Result<Self> {
        let mut entries = vec![];
        for item in std::fs::read_dir(path)? {
            let item = item?;
            let Ok(name) = item.file_name().into_string() else {
                continue;
            };
            let kind = item.file_type()?;
            if valid(&name) && (kind.is_dir() || kind.is_file()) {
                entries.push(Entry {
                    name,
                    directory: kind.is_dir(),
                    attrs: local_attrs(&item.metadata()?),
                });
            }
        }
        Ok(Self::new(entries))
    }
    async fn remote(sftp: &SftpSession, path: &str) -> Result<Self> {
        let entries = sftp
            .read_dir(path)
            .await?
            .filter_map(|item| {
                let name = item.file_name();
                let kind = item.file_type();
                (valid(&name) && (kind.is_dir() || kind.is_file())).then(|| Entry {
                    name,
                    directory: kind.is_dir(),
                    attrs: item.metadata(),
                })
            })
            .collect();
        Ok(Self::new(entries))
    }
    fn render(
        &mut self,
        f: &mut Frame,
        area: Rect,
        label: &str,
        path: &str,
        active: bool,
        settings: Settings,
    ) {
        if area.is_empty() {
            return;
        }
        let palette = settings.theme.palette();
        let [heading, dir, rows] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        f.render_widget(
            Paragraph::new(label)
                .bold()
                .fg(if active { palette.bg } else { palette.muted })
                .bg(if active { palette.accent } else { palette.bar }),
            heading,
        );
        f.render_widget(path.fg(palette.muted), dir);
        if self.entries.is_empty() {
            f.render_widget("  Empty directory".fg(palette.muted), rows);
            return;
        }
        let columns = Column::layout(&self.entries, rows.width, settings.sftp);
        let files = self
            .entries
            .iter()
            .map(|entry| Row::new(columns.iter().map(|(col, _)| col.cell(entry, palette))));
        let table = Table::new(files, columns.iter().map(|(_, width)| *width))
            .header(Row::new(columns.iter().map(|(col, _)| col.heading())).fg(palette.muted))
            .column_spacing(2)
            .highlight_symbol(" › ")
            .row_highlight_style(Style::new().bg(if active {
                palette.active
            } else {
                palette.bar
            }));
        f.render_stateful_widget(table, rows, &mut self.state);
    }
}

async fn transfer(sftp: &SftpSession, local: &Path, remote: &str, download: bool) -> Result<u64> {
    if download {
        let mut input = sftp.open(remote).await?;
        let tmp = tempfile::NamedTempFile::new_in(local.parent().context("Invalid destination")?)?;
        let mut output = File::from_std(tmp.reopen()?);
        let bytes = tokio::io::copy(&mut input, &mut output).await?;
        output.flush().await?;
        drop(output);
        tmp.persist_noclobber(local)?;
        Ok(bytes)
    } else {
        let mut input = File::open(local).await?;
        let mut output = sftp
            .open_with_flags_and_attributes(
                remote,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
                FileAttributes {
                    permissions: Some(0o600),
                    ..Default::default()
                },
            )
            .await?;
        let bytes = tokio::io::copy(&mut input, &mut output).await?;
        output.close().await?;
        Ok(bytes)
    }
}

struct Browser {
    local: PathBuf,
    remote: String,
    panes: [Pane; 2],
    active: usize,
}

impl Browser {
    fn delete(
        &mut self,
        ui: &mut Ui,
        rt: &Runtime,
        sftp: &SftpSession,
        target: &Target,
    ) -> Result<String> {
        ensure!(
            self.active == 1,
            "Select a file in the remote pane to delete it."
        );
        let pane = &mut self.panes[1];
        let Some(i) = pane.state.selected() else {
            return Ok(String::new());
        };
        let entry = &pane.entries[i];
        ensure!(!entry.directory, "Only remote files can be deleted.");
        let path = remote_path(&self.remote, &entry.name);
        let choice = ui.menu(
            "Delete remote file?",
            &format!(
                "Target  {}\nFile    {path}\nThis cannot be undone.",
                target.name
            ),
            &[
                ("Cancel".into(), "Keep this file".into()),
                ("Delete permanently".into(), String::new()),
            ],
            0,
        )?;
        if choice != Some(1) {
            return Ok(String::new());
        }
        rt.block_on(remove_remote(sftp, &path))?;
        let removed = pane.entries.remove(i);
        pane.state
            .select(pane.entries.len().checked_sub(1).map(|last| i.min(last)));
        Ok(format!("Deleted {} from {}.", removed.name, target.name))
    }

    fn navigate(&mut self, rt: &Runtime, sftp: &SftpSession, name: &str) -> Result<()> {
        if self.active == 0 {
            let mut next = self.local.clone();
            match name {
                ".." => {
                    next.pop();
                }
                "." => (),
                _ => next.push(name),
            }
            self.panes[0] = Pane::local(&next)?;
            self.local = next;
        } else {
            let next = rt.block_on(sftp.canonicalize(remote_path(&self.remote, name)))?;
            ensure!(!next.contains(char::is_control), "Invalid remote path");
            self.panes[1] = rt.block_on(Pane::remote(sftp, &next))?;
            self.remote = next;
        }
        Ok(())
    }
    fn copy(
        &mut self,
        ui: &mut Ui,
        rt: &Runtime,
        sftp: &SftpSession,
        name: &str,
    ) -> Result<String> {
        let download = self.active == 1;
        let title = if download {
            "Download to this computer"
        } else {
            "Upload to target"
        };
        let dest = if download {
            self.local.display().to_string()
        } else {
            self.remote.clone()
        };
        let Some(value) = ui.prompt(
            title,
            "Destination filename",
            &format!("{dest}  ·  Existing files are never replaced."),
            name,
        )?
        else {
            return Ok(String::new());
        };
        ensure!(valid(&value), "Choose a single filename");
        #[cfg(windows)]
        ensure!(
            !download || windows_filename(&value),
            "Choose a valid Windows filename"
        );
        let local = self.local.join(if download { &value } else { name });
        let remote = remote_path(&self.remote, if download { name } else { &value });
        ui.message(title, name)?;
        let bytes = rt.block_on(transfer(sftp, &local, &remote, download))?;
        let old = self.active;
        self.active = 1 - old;
        let refreshed = self.navigate(rt, sftp, ".");
        self.active = old;
        refreshed?;
        Ok(format!("Copied {bytes} bytes to {value}"))
    }
    fn browse(
        &mut self,
        ui: &mut Ui,
        rt: &Runtime,
        sftp: &SftpSession,
        target: &Target,
        remote_host: &str,
        prefs: &mut Preferences<'_>,
    ) -> Result<String> {
        let local_host = gethostname::gethostname();
        let local_host = crate::gateway::host(&local_host.to_string_lossy())
            .unwrap_or_else(|_| "This computer".into());
        let local_label = format!(" LOCAL: {local_host}");
        let remote_label = format!(" REMOTE: {remote_host}");
        let mut notice = String::new();
        loop {
            let mut page = 1;
            ui.terminal.draw(|f| {
                let palette = prefs.settings.theme.palette();
                let body = screen(
                    f,
                    palette,
                    "SFTP",
                    &target.name,
                    if self.active == 1 {
                        " Tab Switch  Enter Open/copy  Del Delete  ^R Reload  Backspace Up  Esc Back"
                    } else {
                        " Tab Switch  Enter Open/copy  ^R Reload  Backspace Up  Esc Back"
                    },
                );
                let [area, status] =
                    Layout::vertical([Constraint::Fill(1), Constraint::Length(1)]).areas(body);
                let panes = if area.width < 62 {
                    let mut a = [Rect::default(); 2];
                    a[self.active] = area;
                    a
                } else {
                    Layout::horizontal([Constraint::Ratio(1, 2); 2])
                        .spacing(1)
                        .areas(area)
                };
                page = area.height.saturating_sub(3).max(1) as usize;
                let mut local_settings = *prefs.settings;
                if cfg!(windows) {
                    local_settings.sftp.permissions = false;
                    local_settings.sftp.owner = false;
                    local_settings.sftp.group = false;
                }
                self.panes[0].render(
                    f,
                    panes[0],
                    &local_label,
                    &self.local.to_string_lossy(),
                    self.active == 0,
                    local_settings,
                );
                self.panes[1].render(
                    f,
                    panes[1],
                    &remote_label,
                    &self.remote,
                    self.active == 1,
                    *prefs.settings,
                );
                if notice.is_empty() {
                    let help = if cfg!(windows) && self.active == 0 {
                        " i Details   F4 Settings"
                    } else {
                        " i Details   p Permissions   F4 Settings"
                    };
                    f.render_widget(help.fg(palette.muted), status);
                } else {
                    f.render_widget(notice.as_str().fg(palette.notice), status);
                }
            })?;
            let pane = &mut self.panes[self.active];
            let result = match read()? {
                Input::Key(KeyCode::Esc) => return Ok(String::new()),
                Input::Key(KeyCode::F(4)) => prefs.edit(ui, true),
                Input::Key(KeyCode::Char(key @ ('i' | 'p'))) => {
                    self.properties(ui, rt, sftp, target, key == 'p')
                }
                Input::Key(KeyCode::Tab | KeyCode::BackTab) => {
                    self.active = 1 - self.active;
                    notice.clear();
                    continue;
                }
                Input::Key(KeyCode::Backspace) => {
                    self.navigate(rt, sftp, "..").map(|_| String::new())
                }
                Input::Control('r') | Input::Key(KeyCode::F(5)) => {
                    self.navigate(rt, sftp, ".").map(|_| String::new())
                }
                Input::Key(KeyCode::Delete) => self.delete(ui, rt, sftp, target),
                Input::Key(KeyCode::Enter) => {
                    let Some(i) = pane.state.selected() else {
                        continue;
                    };
                    let name = pane.entries[i].name.clone();
                    if pane.entries[i].directory {
                        self.navigate(rt, sftp, &name).map(|_| String::new())
                    } else {
                        self.copy(ui, rt, sftp, &name)
                    }
                }
                input => {
                    if matches!(input, Input::Key(_)) {
                        notice.clear();
                    }
                    pane.state.select(moved(
                        &input,
                        pane.state.selected(),
                        pane.entries.len(),
                        page,
                    ));
                    continue;
                }
            };
            notice = match result {
                Ok(n) => n,
                Err(e) if e.is::<Quit>() => return Err(e),
                Err(e) => format!("{e}").replace(char::is_control, " "),
            };
        }
    }
}

async fn remove_remote(sftp: &SftpSession, path: &str) -> Result<()> {
    ensure!(
        sftp.symlink_metadata(path).await?.file_type().is_file(),
        "The entry is no longer a regular file. Refresh with Ctrl+R."
    );
    sftp.remove_file(path).await?;
    Ok(())
}

async fn open(mut cmd: Command) -> Result<(tokio::process::Child, SftpSession)> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stream = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
    let sftp = SftpSession::new_with_config(
        stream,
        Config {
            request_timeout_secs: 180,
            ..Default::default()
        },
    )
    .await
    .context("Unable to start SFTP on this target")?;
    sftp.set_timeout(30);
    Ok((child, sftp))
}

impl Ui {
    pub fn files(
        &mut self,
        account: &Account,
        target: &Target,
        key: &Identity,
        prefs: &mut Preferences<'_>,
    ) -> Result<String> {
        let mut cmd = ssh::transport(account, target, key, &["-T", "-s"])?;
        cmd.arg("sftp");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let (mut child, sftp) =
            self.with_terminal(Some("Connecting to SFTP"), || rt.block_on(open(cmd.into())))?;
        let result = (|| {
            let local = std::env::current_dir()?;
            let remote = rt.block_on(sftp.canonicalize("."))?;
            ensure!(!remote.contains(char::is_control), "Invalid remote path");
            let (listing, hostname) = rt.block_on(async {
                tokio::join!(
                    Pane::remote(&sftp, &remote),
                    tokio::time::timeout(
                        Duration::from_secs(1),
                        remote_hostname(&sftp, "/etc/hostname")
                    )
                )
            });
            let hostname = hostname.ok().flatten();
            let panes = [Pane::local(&local)?, listing?];
            Browser {
                local,
                remote,
                panes,
                active: 1,
            }
            .browse(
                self,
                &rt,
                &sftp,
                target,
                hostname.as_deref().unwrap_or(&target.name),
                prefs,
            )
        })();
        rt.block_on(async {
            let _ = sftp.close().await;
            let _ = child.kill().await;
        });
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_sizes_align_at_the_pane_edge_even_with_long_names() -> Result<()> {
        let mut pane = Pane::new(vec![
            Entry {
                name: "folder".into(),
                directory: true,
                attrs: FileAttributes {
                    size: Some(4096),
                    permissions: Some(0o40755),
                    ..Default::default()
                },
            },
            Entry {
                name: "a".into(),
                directory: false,
                attrs: FileAttributes {
                    size: Some(0),
                    permissions: Some(0o100600),
                    ..Default::default()
                },
            },
            Entry {
                name: "very-long-name-that-would-push-the-size-off-screen".into(),
                directory: false,
                attrs: FileAttributes {
                    size: Some(45769114),
                    permissions: Some(0o100644),
                    ..Default::default()
                },
            },
        ]);
        for width in [32, 70] {
            let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(width, 8))?;
            terminal.draw(|f| {
                pane.render(f, f.area(), " REMOTE: vm", "/", true, Settings::default())
            })?;
            let rows = terminal
                .backend()
                .buffer()
                .content
                .chunks(width as usize)
                .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
                .collect::<Vec<_>>();
            assert!(rows[2].contains("NAME") && rows[2].ends_with("SIZE"));
            assert!(rows[3].contains("folder/") && !rows[3].contains("4096"));
            assert_eq!(rows[2].contains("PERMISSIONS"), width == 70);
            assert_eq!(rows[3].contains("drwxr-xr-x"), width == 70);
            assert_eq!(rows[4].contains("-rw-------"), width == 70);
            assert!(rows[4].ends_with("  0 B"));
            assert!(rows[5].ends_with("  45769114 B"));
        }
        Ok(())
    }

    #[test]
    fn windows_downloads_require_a_regular_filename() {
        for name in [
            "con",
            "NUL.log",
            "aux .txt",
            "LPT9",
            "COM¹.txt",
            "file.",
            "a b ",
            "a:b",
            "a?",
            "C:\\key",
        ] {
            assert!(!windows_filename(name), "{name}");
        }
        for name in ["auxiliary", "COM10", ".profile", "Report 1.txt"] {
            assert!(windows_filename(name), "{name}");
        }
    }

    #[test]
    fn restrict_destination_to_a_single_filename() {
        for name in ["", "..", "../x", "/root", "a\\b", "C:x", "a\nb"] {
            assert!(!valid(name));
        }
        assert!(valid("a test.txt"));
        assert_eq!(remote_path("/", "file"), "/file");
    }

    #[test]
    fn local_openssh_sftp_round_trip() -> Result<()> {
        let Some(server) = [
            "/usr/lib/ssh/sftp-server",
            "/usr/lib/openssh/sftp-server",
            "/usr/libexec/sftp-server",
        ]
        .into_iter()
        .find(|p| Path::new(p).exists()) else {
            return Ok(());
        };
        let root = tempfile::tempdir()?;
        let local = tempfile::tempdir()?;
        let mut cmd = Command::new(server);
        cmd.current_dir(root.path());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let (mut child, sftp) = open(cmd).await?;
            let path = local.path().join("original");
            let copy = local.path().join("copy");
            let data = vec![42u8; 150000];
            std::fs::write(&path, &data)?;
            let remote = "test name.txt";
            transfer(&sftp, &path, remote, false).await?;
            let pane = Pane::remote(&sftp, ".").await?;
            assert_eq!(pane.entries[0].name, remote);
            assert_eq!(pane.entries[0].attrs.size, Some(150000));
            assert!(transfer(&sftp, &path, remote, false).await.is_err());
            transfer(&sftp, &copy, remote, true).await?;
            assert_eq!(std::fs::read(&copy)?, data);
            assert_eq!(remote_hostname(&sftp, "hostname").await, None);
            let host = root.path().join("hostname");
            std::fs::write(&host, "docker-vm\n")?;
            assert_eq!(
                remote_hostname(&sftp, "hostname").await.as_deref(),
                Some("docker-vm")
            );
            std::fs::write(&host, "bad\x1b[2Jname")?;
            assert_eq!(remote_hostname(&sftp, "hostname").await, None);
            std::fs::remove_file(host)?;
            assert!(transfer(&sftp, &copy, remote, true).await.is_err());
            assert!(remove_remote(&sftp, ".").await.is_err());
            remove_remote(&sftp, remote).await?;
            assert!(Pane::remote(&sftp, ".").await?.entries.is_empty());
            assert_eq!(std::fs::read(&copy)?, data);
            sftp.close().await?;
            let _ = child.kill().await;
            Ok(())
        })
    }
}
