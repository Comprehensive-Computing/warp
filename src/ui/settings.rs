use super::*;

struct Toggle {
    name: &'static str,
    hint: &'static str,
    get: fn(&mut Settings) -> &mut bool,
}

const SSH: &[Toggle] = &[
    Toggle {
        name: "Show username",
        hint: "Your username replaces “You” in the diagram or appears alone if the diagram is off.",
        get: |s| &mut s.ssh.header,
    },
    Toggle {
        name: "Show connection diagram",
        hint: "Show the path from your computer through Warpgate to the target.",
        get: |s| &mut s.ssh.route,
    },
    Toggle {
        name: "System banner",
        hint: "The Linux kernel version or Ubuntu welcome line.",
        get: |s| &mut s.ssh.system_banner,
    },
    Toggle {
        name: "Message of the day",
        hint: "Debian notices or Ubuntu help, status and update messages.",
        get: |s| &mut s.ssh.motd,
    },
    Toggle {
        name: "Last login",
        hint: "Previous login time and address, if the server sends them.",
        get: |s| &mut s.ssh.last_login,
    },
];

const PICKER: &[Toggle] = &[
    Toggle {
        name: "Account in top bar",
        hint: "Show the signed-in account and SSH endpoint when there is room.",
        get: |s| &mut s.show_account,
    },
    Toggle {
        name: "Disconnect notice",
        hint: "Show the target name for three seconds when a session ends.",
        get: |s| &mut s.show_disconnect,
    },
];

const SFTP: &[Toggle] = &[
    Toggle {
        name: "Permissions",
        hint: "Show Unix read, write and execute permissions.",
        get: |s| &mut s.sftp.permissions,
    },
    Toggle {
        name: "Size",
        hint: "Show the size of each file in bytes.",
        get: |s| &mut s.sftp.size,
    },
    Toggle {
        name: "Owner",
        hint: "Show the file owner's user ID.",
        get: |s| &mut s.sftp.owner,
    },
    Toggle {
        name: "Group",
        hint: "Show the file's group ID.",
        get: |s| &mut s.sftp.group,
    },
    Toggle {
        name: "Modified",
        hint: "Show the date and time of the last change in UTC.",
        get: |s| &mut s.sftp.modified,
    },
];

const PAGES: [(&str, &[Toggle]); 4] = [
    ("SSH", SSH),
    ("Picker", PICKER),
    ("SFTP", SFTP),
    ("Themes", &[]),
];
const FILES_PAGE: usize = 2;
const THEMES_PAGE: usize = 3;

#[derive(Default)]
struct Panel {
    page: usize,
    selected: usize,
    tabs: [Rect; PAGES.len()],
    back: Rect,
    rows: Rect,
    offset: usize,
}

impl Panel {
    fn count(&self) -> usize {
        if self.page == THEMES_PAGE {
            Theme::ALL.len()
        } else {
            PAGES[self.page].1.len()
        }
    }

    fn page(&mut self, index: usize, theme: Theme) {
        self.page = index % PAGES.len();
        self.selected = if self.page == THEMES_PAGE {
            Theme::ALL.iter().position(|&t| t == theme).unwrap_or(0)
        } else {
            0
        };
    }

    fn choose(&self, settings: &mut Settings) {
        if self.page == THEMES_PAGE {
            settings.theme = Theme::ALL[self.selected];
        } else {
            let value = (PAGES[self.page].1[self.selected].get)(settings);
            *value = !*value;
        }
    }

    fn handle(&mut self, input: Input, settings: &mut Settings) -> bool {
        match input {
            Input::Key(KeyCode::Esc | KeyCode::F(4)) => return true,
            Input::Key(KeyCode::Tab | KeyCode::Right) => self.page(self.page + 1, settings.theme),
            Input::Key(KeyCode::BackTab | KeyCode::Left) => {
                self.page(self.page + PAGES.len() - 1, settings.theme)
            }
            Input::Click(pos) if self.back.contains(pos) => return true,
            Input::Click(pos) if self.rows.contains(pos) => {
                self.selected = self.offset + usize::from(pos.y - self.rows.y);
                self.choose(settings);
            }
            Input::Click(pos) => {
                if let Some(i) = self.tabs.iter().position(|tab| tab.contains(pos)) {
                    self.page(i, settings.theme);
                }
            }
            Input::Key(KeyCode::Char(' ') | KeyCode::Enter) => {
                self.choose(settings);
            }
            _ => {
                self.selected = moved(
                    &input,
                    Some(self.selected),
                    self.count(),
                    self.rows.height.into(),
                )
                .unwrap_or(0);
            }
        }
        false
    }

    fn render(&mut self, frame: &mut Frame, settings: &mut Settings, temporary: bool) {
        let themes = self.page == THEMES_PAGE;
        let palette = if themes {
            Theme::ALL[self.selected]
        } else {
            settings.theme
        }
        .palette();
        let body = screen(
            frame,
            palette,
            "Settings",
            if temporary {
                "This session"
            } else {
                "This server"
            },
            if themes {
                "  ←→ Page   ↑↓ Preview   Enter Select   Esc Back"
            } else {
                "  ←→ Page   ↑↓ Move   Space Toggle   Esc Apply & back"
            },
        );
        let options = PAGES[self.page].1;
        let count = self.count() as u16;
        let extra = body.height.saturating_sub(count + 1);
        let [bar, _, rows, _, hint, note] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(u16::from(extra >= 4)),
            Constraint::Length(count),
            Constraint::Length(u16::from(extra >= 3)),
            Constraint::Length(extra.min(2)),
            Constraint::Min(0),
        ])
        .areas(body);
        let padding = if bar.width >= 45 {
            4
        } else if bar.width >= 27 {
            2
        } else {
            0
        };
        let mut x = bar.x;
        for (i, (label, _)) in PAGES.into_iter().enumerate() {
            let width = (label.len() as u16 + padding).min(bar.right().saturating_sub(x));
            self.tabs[i] = Rect::new(x, bar.y, width, bar.height);
            x += width;
            let label = Paragraph::new(label).centered();
            let tab = if self.page == i {
                label.bg(palette.accent).fg(palette.bg)
            } else {
                label.bg(palette.bar).fg(palette.muted)
            };
            frame.render_widget(tab.bold(), self.tabs[i]);
        }
        let width = bar.right().saturating_sub(x).min(10);
        self.back = Rect::new(bar.right() - width, bar.y, width, bar.height);
        if width >= 3 {
            frame.render_widget(
                if width < 10 { "Esc" } else { " Esc Back " }
                    .fg(palette.accent)
                    .bg(palette.active)
                    .bold(),
                self.back,
            );
        }
        self.rows = rows;
        self.offset = (self.selected + 1).saturating_sub(rows.height.into());
        if themes {
            for (i, theme) in Theme::ALL
                .iter()
                .enumerate()
                .skip(self.offset)
                .take(rows.height.into())
            {
                let colors = theme.palette();
                let mut line = Line::from(vec![
                    if i == self.selected {
                        " › ".fg(palette.accent)
                    } else {
                        "   ".into()
                    },
                    if *theme == settings.theme {
                        "✓ ".fg(palette.accent)
                    } else {
                        "  ".into()
                    },
                    format!("{:<11}", theme.name()).bold(),
                ]);
                for color in [
                    colors.bg,
                    colors.bar,
                    colors.active,
                    colors.accent,
                    colors.text,
                ] {
                    line.push_span("   ".bg(color));
                }
                let area = Rect::new(rows.x, rows.y + (i - self.offset) as u16, rows.width, 1);
                frame.render_widget(
                    Paragraph::new(line).bg(if i == self.selected {
                        palette.active
                    } else {
                        palette.bg
                    }),
                    area,
                );
            }
            frame.render_widget(
                Paragraph::new(
                    "Press Enter or click a theme to select it. The checkmark shows your choice.",
                )
                .wrap(Wrap { trim: true }),
                hint,
            );
            frame.render_widget(
                Line::from(vec![
                    "Group colors   ".fg(palette.muted),
                    "Network   ".fg(palette.group(0)),
                    "Production   ".fg(palette.group(1)),
                    "Tools".fg(palette.group(2)),
                ]),
                note,
            );
            return;
        }
        for (i, option) in options
            .iter()
            .enumerate()
            .skip(self.offset)
            .take(rows.height.into())
        {
            let selected = i == self.selected;
            let status = if *(option.get)(settings) {
                " ON  ".fg(palette.accent)
            } else {
                " OFF ".fg(palette.muted)
            };
            let line = Line::from(vec![
                if selected {
                    " › ".fg(palette.accent)
                } else {
                    "   ".into()
                },
                status.bold(),
                "  ".into(),
                option.name.bold(),
            ]);
            let area = Rect::new(rows.x, rows.y + (i - self.offset) as u16, rows.width, 1);
            frame.render_widget(
                Paragraph::new(line).bg(if selected { palette.active } else { palette.bg }),
                area,
            );
        }
        frame.render_widget(
            Paragraph::new(options[self.selected].hint).wrap(Wrap { trim: true }),
            hint,
        );
        if self.page == 0 {
            frame.render_widget(
                Paragraph::new("These display settings apply to SSH connections and reconnects.")
                    .fg(palette.muted)
                    .wrap(Wrap { trim: true }),
                note,
            );
        } else if self.page == FILES_PAGE {
            frame.render_widget(
                Paragraph::new(
                    "Narrow panes hide columns as needed. Press i in SFTP for full details.",
                )
                .fg(palette.muted)
                .wrap(Wrap { trim: true }),
                note,
            );
        }
    }
}

impl Ui {
    pub fn settings(
        &mut self,
        settings: &mut Settings,
        temporary: bool,
        from_files: bool,
    ) -> Result<()> {
        let _mouse = MouseCapture::start()?;
        let mut panel = Panel::default();
        if from_files {
            panel.page(FILES_PAGE, settings.theme);
        }
        loop {
            self.terminal
                .draw(|f| panel.render(f, settings, temporary))?;
            if panel.handle(read()?, settings) {
                self.set_theme(settings.theme);
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn theme_preview_is_temporary_until_chosen() -> Result<()> {
        let mut terminal = Terminal::new(TestBackend::new(80, 18))?;
        let mut settings = Settings::default();
        let mut panel = Panel::default();
        panel.handle(Input::Key(KeyCode::Left), &mut settings);
        assert_eq!(panel.page, THEMES_PAGE);
        for (index, theme) in Theme::ALL.into_iter().enumerate() {
            if index > 0 {
                panel.handle(Input::Key(KeyCode::Down), &mut settings);
            }
            terminal.draw(|f| panel.render(f, &mut settings, false))?;
            let buffer = terminal.backend().buffer();
            assert_eq!(buffer[(0, 1)].bg, theme.palette().bg);
            assert_eq!(buffer[(0, 0)].bg, theme.palette().accent);
            assert_eq!(settings.theme, Theme::Midnight);
        }
        panel.handle(Input::Key(KeyCode::Enter), &mut settings);
        assert_eq!(settings.theme, Theme::Paper);
        panel.handle(Input::Key(KeyCode::Up), &mut settings);
        assert!(panel.handle(Input::Key(KeyCode::Esc), &mut settings));
        assert_eq!(settings.theme, Theme::Paper);
        panel.handle(
            Input::Click(Position::new(panel.rows.x, panel.rows.y + 1)),
            &mut settings,
        );
        assert_eq!(settings.theme, Theme::Nordic);
        Ok(())
    }

    #[test]
    fn button_keyboard_and_clicks_edit_the_next_login() -> Result<()> {
        let mut terminal = Terminal::new(TestBackend::new(86, 18))?;
        let mut picker = Picker::default();
        picker.replace(vec![Target {
            name: "vm".into(),
            group: String::new(),
            description: String::new(),
        }]);
        terminal.draw(|f| picker.render(f, "account", "key", ""))?;
        let button = picker.settings_button;
        assert_eq!(
            picker.handle(Input::Click(Position::new(button.x, button.y))),
            Some(Action::Settings)
        );
        assert_eq!(
            picker.handle(Input::Key(KeyCode::F(4))),
            Some(Action::Settings)
        );
        let mut panel = Panel::default();
        let settings = &mut picker.settings;
        terminal.draw(|f| panel.render(f, settings, false))?;
        panel.handle(Input::Key(KeyCode::Char(' ')), settings);
        panel.handle(
            Input::Click(Position::new(panel.rows.x, panel.rows.y + 4)),
            settings,
        );
        assert!(settings.ssh.header && settings.ssh.last_login && !settings.ssh.motd);
        panel.handle(Input::Key(KeyCode::Tab), settings);
        terminal.draw(|f| panel.render(f, settings, false))?;
        panel.handle(Input::Key(KeyCode::Down), settings);
        panel.handle(Input::Key(KeyCode::Enter), settings);
        assert!(!settings.show_disconnect);
        panel.handle(Input::Key(KeyCode::Right), settings);
        terminal.draw(|f| panel.render(f, settings, false))?;
        panel.handle(Input::Key(KeyCode::Enter), settings);
        assert!(!settings.sftp.permissions);
        panel.handle(Input::Key(KeyCode::Tab), settings);
        assert_eq!(panel.page, THEMES_PAGE);
        panel.handle(Input::Key(KeyCode::BackTab), settings);
        assert_eq!(panel.page, FILES_PAGE);
        assert!(panel.handle(Input::Key(KeyCode::Esc), settings));
        assert!(settings.ssh.header && settings.ssh.last_login);
        Ok(())
    }
}
