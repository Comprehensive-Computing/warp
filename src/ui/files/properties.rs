use super::*;
use crate::config::SftpColumns;
use jiff::Timestamp;

pub(super) fn local_attrs(meta: &std::fs::Metadata) -> FileAttributes {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    FileAttributes {
        size: Some(meta.len()),
        mtime: meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|d| d.as_secs().try_into().ok()),
        #[cfg(unix)]
        permissions: Some(meta.mode()),
        #[cfg(unix)]
        uid: Some(meta.uid()),
        #[cfg(unix)]
        gid: Some(meta.gid()),
        ..FileAttributes::default()
    }
}

fn id(value: Option<u32>) -> String {
    value.map_or_else(|| "—".into(), |id| id.to_string())
}

fn time(value: Option<u32>) -> String {
    value
        .and_then(|s| Timestamp::from_second(s.into()).ok())
        .map_or_else(
            || "—".into(),
            |stamp| stamp.strftime("%Y-%m-%d %H:%M").to_string(),
        )
}

fn permissions(mode: u32, directory: bool) -> String {
    let mut text = String::from(if directory { "d" } else { "-" });
    for (shift, special, symbol) in [(6, 0o4000, 's'), (3, 0o2000, 's'), (0, 0o1000, 't')] {
        let group = mode >> shift;
        text.push(if group & 4 != 0 { 'r' } else { '-' });
        text.push(if group & 2 != 0 { 'w' } else { '-' });
        text.push(match (group & 1 != 0, mode & special != 0) {
            (true, true) => symbol,
            (false, true) => symbol.to_ascii_uppercase(),
            (true, false) => 'x',
            _ => '-',
        });
    }
    text
}

#[derive(Clone, Copy)]
pub(super) enum Column {
    Name,
    Permissions,
    Owner,
    Group,
    Modified,
    Size,
}

impl Column {
    pub(super) fn layout(
        entries: &[Entry],
        width: u16,
        options: SftpColumns,
    ) -> Vec<(Self, Constraint)> {
        let largest = entries
            .iter()
            .filter(|e| !e.directory)
            .filter_map(|e| e.attrs.size)
            .max()
            .unwrap_or(0);
        let size_width = (largest.to_string().len() as u16 + 2).max(4);
        // Leave room for the selection marker and at least ten filename cells.
        let mut available = width.saturating_sub(13);
        let mut reserve = |enabled: bool, cells: u16| {
            if enabled && cells + 2 <= available {
                available -= cells + 2;
                true
            } else {
                false
            }
        };
        let mut columns = vec![(Self::Name, Constraint::Fill(1))];
        let size = reserve(options.size, size_width);
        if reserve(options.permissions, 11) {
            columns.push((Self::Permissions, Constraint::Length(11)));
        }
        for (column, enabled, max_id) in [
            (
                Self::Owner,
                options.owner,
                entries.iter().filter_map(|e| e.attrs.uid).max(),
            ),
            (
                Self::Group,
                options.group,
                entries.iter().filter_map(|e| e.attrs.gid).max(),
            ),
        ] {
            let cells = (id(max_id).len() as u16).max(5);
            if reserve(enabled, cells) {
                columns.push((column, Constraint::Length(cells)));
            }
        }
        if reserve(options.modified, 16) {
            columns.push((Self::Modified, Constraint::Length(16)));
        }
        if size {
            columns.push((Self::Size, Constraint::Length(size_width)));
        }
        columns
    }

    pub(super) fn heading(self) -> Line<'static> {
        match self {
            Self::Name => "NAME".into(),
            Self::Permissions => "PERMISSIONS".into(),
            Self::Owner => "OWNER".into(),
            Self::Group => "GROUP".into(),
            Self::Modified => "MODIFIED (UTC)".into(),
            Self::Size => Line::from("SIZE").right_aligned(),
        }
    }

    pub(super) fn cell(self, entry: &Entry, palette: Palette) -> Line<'_> {
        let attrs = &entry.attrs;
        match self {
            Self::Name if entry.directory => {
                Line::from(format!("{}/", entry.name)).fg(palette.accent)
            }
            Self::Name => Line::from(entry.name.as_str()),
            Self::Permissions => Line::from(
                attrs
                    .permissions
                    .map_or_else(|| "—".into(), |m| permissions(m, entry.directory)),
            )
            .fg(palette.muted),
            Self::Owner => Line::from(id(attrs.uid)).fg(palette.muted),
            Self::Group => Line::from(id(attrs.gid)).fg(palette.muted),
            Self::Modified => Line::from(time(attrs.mtime)).fg(palette.muted),
            Self::Size if entry.directory => Line::default(),
            Self::Size => Line::from(attrs.size.map_or_else(|| "—".into(), |n| format!("{n} B")))
                .right_aligned()
                .fg(palette.muted),
        }
    }
}

enum Location<'a> {
    Local(PathBuf),
    Remote(&'a SftpSession, String),
}

impl Location<'_> {
    async fn attributes(&self, directory: bool) -> Result<FileAttributes> {
        let attrs = match self {
            Self::Local(path) => {
                let meta = std::fs::symlink_metadata(path)?;
                ensure!(
                    if directory {
                        meta.is_dir()
                    } else {
                        meta.is_file()
                    },
                    "Entry type changed. Refresh the directory."
                );
                local_attrs(&meta)
            }
            Self::Remote(sftp, path) => {
                let attrs = sftp.symlink_metadata(path.as_str()).await?;
                ensure!(
                    if directory {
                        attrs.is_dir()
                    } else {
                        attrs.is_regular()
                    },
                    "Entry type changed. Refresh the directory."
                );
                attrs
            }
        };
        Ok(attrs)
    }

    async fn chmod(&self, directory: bool, previous: u32, mode: u32) -> Result<FileAttributes> {
        ensure!(mode <= 0o7777, "Invalid permission bits");
        let attrs = self.attributes(directory).await?;
        ensure!(
            attrs.permissions == Some(previous),
            "Permissions changed. Review the current mode and try again."
        );
        match self {
            #[cfg(unix)]
            Self::Local(path) => {
                use nix::{
                    fcntl::AT_FDCWD,
                    sys::stat::{FchmodatFlags, Mode, fchmodat},
                };
                fchmodat(
                    AT_FDCWD,
                    path.as_path(),
                    Mode::from_bits_truncate(mode as _),
                    FchmodatFlags::NoFollowSymlink,
                )?;
            }
            #[cfg(not(unix))]
            Self::Local(_) => bail!("Local Unix permissions are unavailable on this platform."),
            Self::Remote(sftp, path) => {
                // SETSTAT must omit size, ownership and timestamps.
                sftp.set_metadata(
                    path.as_str(),
                    FileAttributes {
                        permissions: Some(mode),
                        ..Default::default()
                    },
                )
                .await?;
            }
        }
        self.attributes(directory).await
    }
}

impl Browser {
    pub(super) fn properties(
        &mut self,
        ui: &mut Ui,
        rt: &Runtime,
        sftp: &SftpSession,
        target: &Target,
        edit: bool,
    ) -> Result<String> {
        let pane = &mut self.panes[self.active];
        let Some(index) = pane.state.selected() else {
            return Ok(String::new());
        };
        let entry = &mut pane.entries[index];
        let (host, location) = if self.active == 0 {
            (
                "Local computer".to_string(),
                Location::Local(self.local.join(&entry.name)),
            )
        } else {
            (
                format!("Remote · {}", target.name),
                Location::Remote(sftp, remote_path(&self.remote, &entry.name)),
            )
        };
        let path = match &location {
            Location::Local(p) => p.to_string_lossy().replace(char::is_control, "�"),
            Location::Remote(_, p) => p.clone(),
        };
        entry.attrs = rt.block_on(location.attributes(entry.directory))?;
        if !edit && !details(ui, entry, &host, &path)? {
            return Ok(String::new());
        }
        let previous = entry
            .attrs
            .permissions
            .context("Unix permissions unavailable for this entry.")?;
        let Some(mode) = edit_mode(ui, entry, previous & 0o7777, &host, &path)? else {
            return Ok(String::new());
        };
        entry.attrs = rt.block_on(location.chmod(entry.directory, previous, mode))?;
        let actual = entry
            .attrs
            .permissions
            .context("Could not verify the new permissions.")?
            & 0o7777;
        ensure!(
            actual == mode,
            "Requested {mode:04o}, but the current mode is {actual:04o}."
        );
        Ok(format!(
            "{}  {}  {mode:04o}",
            entry.name,
            permissions(actual, entry.directory)
        ))
    }
}

fn details(ui: &mut Ui, entry: &Entry, host: &str, path: &str) -> Result<bool> {
    let attrs = &entry.attrs;
    let mode = attrs.permissions.map_or_else(
        || "Unavailable".into(),
        |m| format!("{}  ({:04o})", permissions(m, entry.directory), m & 0o7777),
    );
    let fields = [
        ("Path", path.to_owned()),
        (
            "Type",
            if entry.directory { "Directory" } else { "File" }.into(),
        ),
        ("Permissions", mode),
        ("Owner (UID)", id(attrs.uid)),
        ("Group (GID)", id(attrs.gid)),
        ("Modified UTC", time(attrs.mtime)),
        (
            "Size",
            attrs.size.map_or_else(|| "—".into(), |n| format!("{n} B")),
        ),
    ];
    let mut offset = 0u16;
    loop {
        ui.terminal.draw(|f| {
            let palette = ui.palette;
            let body = screen(
                f,
                palette,
                "File details",
                host,
                if attrs.permissions.is_some() {
                    "  ↑↓ Scroll   p Permissions   Esc Back"
                } else {
                    "  ↑↓ Scroll   Esc Back"
                },
            );
            let lines = fields
                .iter()
                .map(|(key, value)| {
                    Line::from(vec![
                        format!("{key:<15}").fg(palette.muted),
                        value.as_str().into(),
                    ])
                })
                .collect::<Vec<_>>();
            let text = Paragraph::new(lines).wrap(Wrap { trim: false });
            let height = text.line_count(body.width) as u16;
            offset = offset.min(height.saturating_sub(body.height));
            f.render_widget(text.scroll((offset, 0)), body);
        })?;
        match read()? {
            Input::Key(KeyCode::Esc | KeyCode::Enter | KeyCode::Char('i')) => return Ok(false),
            Input::Key(KeyCode::Char('p')) if attrs.permissions.is_some() => return Ok(true),
            Input::Key(KeyCode::Down) => offset = offset.saturating_add(1),
            Input::Key(KeyCode::Up) => offset = offset.saturating_sub(1),
            _ => (),
        }
    }
}

fn parse_mode(digits: &str, old: u32) -> Option<u32> {
    if !(3..=4).contains(&digits.len()) || !digits.bytes().all(|c| matches!(c, b'0'..=b'7')) {
        return None;
    }
    let special = if digits.len() == 3 { old & 0o7000 } else { 0 };
    Some(special | u32::from_str_radix(digits, 8).ok()?)
}

fn edit_mode(ui: &mut Ui, entry: &Entry, old: u32, host: &str, path: &str) -> Result<Option<u32>> {
    let mut mode = old;
    let mut digits = String::new();
    let mut cursor = 0usize;
    loop {
        let parsed = if digits.is_empty() {
            Some(mode)
        } else {
            parse_mode(&digits, old)
        };
        ui.terminal.draw(|f| {
            let palette = ui.palette;
            let body = screen(
                f,
                palette,
                "Change permissions",
                host,
                "  Arrows Move   Space Toggle   Enter Review   Esc Cancel",
            );
            let [heading, grid, help] = Layout::vertical([
                Constraint::Length(1),
                Constraint::Length(7),
                Constraint::Fill(1),
            ])
            .areas(body);
            f.render_widget(entry.name.as_str().fg(palette.accent).bold(), heading);
            let mut lines = vec![
                Line::from(format!(
                    "Current   {}  {old:04o}",
                    permissions(old, entry.directory)
                )),
                Line::from(match parsed {
                    Some(new) => {
                        format!("New       {}  {new:04o}", permissions(new, entry.directory))
                    }
                    None => format!("New       {digits}  ·  Enter 3 or 4 octal digits"),
                })
                .fg(palette.accent),
                Line::default(),
                Line::from("          Read   Write  Exec").fg(palette.muted),
            ];
            for (row, who) in ["Owner", "Group", "Others"].iter().enumerate() {
                let mut line = Line::from(format!("{who:<10}"));
                for col in 0..3 {
                    let i = row * 3 + col;
                    let on = parsed.unwrap_or(mode) & (0o400 >> i) != 0;
                    let check = if on { "[x]" } else { "[ ]" };
                    line.push_span(if cursor == i {
                        check.bg(palette.accent).fg(palette.bg).bold()
                    } else {
                        check.fg(if on { palette.accent } else { palette.muted })
                    });
                    line.push_span("    ");
                }
                lines.push(line);
            }
            f.render_widget(Paragraph::new(lines), grid);
            f.render_widget(
                Paragraph::new(
                    "Type 3 octal digits to keep special bits, or 4 to set them.\nr Reset",
                )
                .fg(palette.muted)
                .wrap(Wrap { trim: false }),
                help,
            );
        })?;
        match read()? {
            Input::Key(KeyCode::Esc) => return Ok(None),
            Input::Key(KeyCode::Char('r')) | Input::Control('u') => {
                mode = old;
                digits.clear();
            }
            Input::Key(KeyCode::Char(d @ '0'..='9')) if digits.len() < 5 => digits.push(d),
            Input::Key(KeyCode::Backspace) => {
                digits.pop();
            }
            Input::Paste(s) if parse_mode(s.trim(), old).is_some() => digits = s.trim().to_owned(),
            Input::Key(KeyCode::Up) => cursor = cursor.saturating_sub(3),
            Input::Key(KeyCode::Down) if cursor < 6 => cursor += 3,
            Input::Key(KeyCode::Left) if !cursor.is_multiple_of(3) => cursor -= 1,
            Input::Key(KeyCode::Right) if cursor % 3 < 2 => cursor += 1,
            Input::Key(KeyCode::Char(' ')) => {
                mode = parsed.unwrap_or(mode) ^ (0o400 >> cursor);
                digits.clear();
            }
            Input::Key(KeyCode::Enter) => {
                let Some(new) = parsed else { continue };
                if new == old {
                    return Ok(None);
                }
                let text = format!(
                    "{host}\n{}  {old:04o}  →  {}  {new:04o}\n{path}",
                    permissions(old, entry.directory),
                    permissions(new, entry.directory)
                );
                let choice = ui.menu(
                    "Apply permissions?",
                    &text,
                    &[
                        ("Cancel".into(), "Leave permissions unchanged".into()),
                        ("Apply".into(), "Only this entry".into()),
                    ],
                    0,
                )?;
                return Ok((choice == Some(1)).then_some(new));
            }
            _ => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbolic_and_octal_permissions_include_special_bits() {
        assert_eq!(permissions(0o644, false), "-rw-r--r--");
        assert_eq!(permissions(0o4755, false), "-rwsr-xr-x");
        assert_eq!(permissions(0o2770, true), "drwxrws---");
        assert_eq!(permissions(0o1777, true), "drwxrwxrwt");
        assert_eq!(permissions(0o7000, false), "---S--S--T");
        assert_eq!(parse_mode("755", 0o2770), Some(0o2755));
        assert_eq!(parse_mode("0755", 0o2770), Some(0o755));
        for invalid in ["", "77", "987", "77777", "1a1", "-01"] {
            assert!(parse_mode(invalid, 0).is_none());
        }
        assert_eq!(time(Some(0)), "1970-01-01 00:00");
    }

    #[test]
    fn toggles_control_optional_columns() {
        let all = SftpColumns {
            permissions: true,
            size: true,
            owner: true,
            group: true,
            modified: true,
        };
        let headings = |width, options| {
            Column::layout(&[], width, options)
                .into_iter()
                .map(|(c, _)| c.heading().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            headings(90, all),
            [
                "NAME",
                "PERMISSIONS",
                "OWNER",
                "GROUP",
                "MODIFIED (UTC)",
                "SIZE"
            ]
        );
        assert_eq!(headings(30, all), ["NAME", "OWNER", "SIZE"]);
        assert_eq!(
            headings(
                90,
                SftpColumns {
                    permissions: false,
                    size: false,
                    ..SftpColumns::default()
                }
            ),
            ["NAME"]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_mode_changes_reject_symlinks_and_stale_modes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test");
        let link = dir.path().join("alias");
        std::fs::write(&path, b"file contents")?;
        std::os::unix::fs::symlink(&path, &link)?;
        let file = Location::Local(path.clone());
        let old = file.attributes(false).await?.permissions.unwrap();
        let new = old & 0o777 ^ 0o100;
        let after = file.chmod(false, old, new).await?;
        assert_eq!(after.permissions.unwrap() & 0o777, new);
        assert!(file.chmod(false, old, 0o600).await.is_err());
        assert!(
            Location::Local(link)
                .chmod(false, after.permissions.unwrap(), 0o600)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path)?, b"file contents");
        Ok(())
    }

    #[tokio::test]
    async fn sftp_chmod_changes_only_selected_entry_mode() -> Result<()> {
        let Some(server) = [
            "/usr/lib/ssh/sftp-server",
            "/usr/lib/openssh/sftp-server",
            "/usr/libexec/sftp-server",
        ]
        .into_iter()
        .find(|p| Path::new(p).exists()) else {
            return Ok(());
        };
        let dir = tempfile::tempdir()?;
        std::fs::create_dir(dir.path().join("folder"))?;
        std::fs::write(dir.path().join("folder/test"), b"still here")?;
        let mut cmd = Command::new(server);
        cmd.current_dir(dir.path());
        let (mut child, sftp) = open(cmd).await?;
        let file = Location::Remote(&sftp, "folder/test".into());
        let before = file.attributes(false).await?;
        let after = file
            .chmod(false, before.permissions.unwrap(), 0o640)
            .await?;
        assert_eq!(after.permissions.unwrap() & 0o777, 0o640);
        assert_eq!(
            (after.uid, after.gid, after.mtime),
            (before.uid, before.gid, before.mtime)
        );
        let folder = Location::Remote(&sftp, "folder".into());
        let old = folder.attributes(true).await?.permissions.unwrap();
        assert_eq!(
            folder.chmod(true, old, 0o700).await?.permissions.unwrap() & 0o777,
            0o700
        );
        assert_eq!(file.attributes(false).await?.permissions, after.permissions);
        assert_eq!(
            std::fs::read(dir.path().join("folder/test"))?,
            b"still here"
        );
        sftp.close().await?;
        let _ = child.kill().await;
        Ok(())
    }
}
