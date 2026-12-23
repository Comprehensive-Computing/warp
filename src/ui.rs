use std::{
    collections::{HashMap, HashSet},
    io::stdout,
    time::{Duration, Instant},
};

use crate::{
    KeyStatus,
    config::Settings,
    gateway::Target,
    theme::{Palette, Theme},
};
mod files;
mod forward;
mod settings;
use anyhow::{Result, bail};
use crossterm::{
    cursor::{MoveTo, Show},
    event::{
        self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
        Event, KeyCode, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind,
    },
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    DefaultTerminal,
    prelude::*,
    widgets::{Block, List, ListItem, ListState, Paragraph, Row, Table, TableState, Wrap},
};

const NOTICE_DURATION: Duration = Duration::from_secs(3);

#[derive(Debug, thiserror::Error)]
#[error("Quit")]
pub struct Quit;

pub struct Ui {
    terminal: DefaultTerminal,
    palette: Palette,
}

struct MouseCapture;

impl MouseCapture {
    fn start() -> Result<Self> {
        execute!(stdout(), EnableMouseCapture)?;
        Ok(Self)
    }
}

impl Drop for MouseCapture {
    fn drop(&mut self) {
        let _ = execute!(stdout(), DisableMouseCapture);
    }
}

impl crate::browser::LoginUi for Ui {
    fn message(&mut self, title: &str, hint: &str) -> Result<()> {
        Ui::message(self, title, hint)
    }

    fn wait_for_login(&self, timeout: Duration) -> Result<()> {
        if event::poll(timeout)? && matches!(read()?, Input::Key(KeyCode::Esc)) {
            bail!(Quit);
        }
        Ok(())
    }
}

// Older Windows consoles can render the picker without bracketed paste.
fn enable_paste() -> Result<()> {
    match execute!(stdout(), EnableBracketedPaste) {
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => Ok(()),
        result => Ok(result?),
    }
}

impl Ui {
    pub fn set_theme(&mut self, theme: Theme) {
        self.palette = theme.palette();
    }

    pub fn key_label(&self, name: &str, status: KeyStatus) -> Line<'static> {
        let palette = self.palette;
        let badge = match status {
            KeyStatus::Match => "✓ Match     ".fg(palette.accent),
            KeyStatus::NoMatch => "  No match  ".fg(palette.muted),
            KeyStatus::Unknown => "  Unknown   ".fg(palette.muted),
        };
        Line::from(vec![badge, name.to_owned().into()])
    }

    pub fn start() -> Result<Self> {
        let ui = Self {
            terminal: ratatui::try_init()?,
            palette: Theme::default().palette(),
        };
        enable_paste()?;
        Ok(ui)
    }

    pub fn with_terminal<T>(
        &mut self,
        label: Option<&str>,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        // Give interactive commands normal input while keeping their output
        // on the alternate screen, away from the calling shell's scrollback.
        disable_raw_mode()?;
        self.terminal.clear()?;
        execute!(stdout(), DisableBracketedPaste, MoveTo(0, 0), Show)?;
        if let Some(label) = label {
            println!("  warp  /  {label}\n");
        }
        let result = run();
        enable_raw_mode()?;
        // A remote full-screen program may have switched buffers. Start a
        // fresh alternate screen before clearing and redrawing the picker.
        execute!(stdout(), LeaveAlternateScreen, EnterAlternateScreen)?;
        enable_paste()?;
        self.terminal.clear()?;
        result
    }

    pub fn message(&mut self, title: &str, hint: &str) -> Result<()> {
        self.terminal.draw(|frame| {
            let palette = self.palette;
            let body = screen(frame, palette, "Session", "", "  Esc  Quit");
            let mut lines = vec![Line::from(title).bold().fg(palette.accent), Line::default()];
            lines.extend(hint.lines().map(Line::from));
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body);
        })?;
        Ok(())
    }

    pub fn prompt(
        &mut self,
        title: &str,
        label: &str,
        hint: &str,
        default: &str,
    ) -> Result<Option<String>> {
        let mut field = Field::from(default);
        loop {
            self.terminal.draw(|frame| {
                let palette = self.palette;
                let body = screen(frame, palette, title, "", "  Enter  Continue    Esc  Back");
                let [heading, input, _, help] = Layout::vertical([
                    Constraint::Length(2),
                    Constraint::Length(1),
                    Constraint::Length(1),
                    Constraint::Min(0),
                ])
                .areas(body);
                frame.render_widget(Line::from(label).bold(), heading);
                field.render(frame, palette, input, "  ›  ");
                frame.render_widget(
                    Paragraph::new(hint)
                        .fg(palette.muted)
                        .wrap(Wrap { trim: false }),
                    help,
                );
            })?;
            match read()? {
                Input::Key(KeyCode::Esc) => return Ok(None),
                Input::Key(KeyCode::Enter) if !field.text.trim().is_empty() => {
                    return Ok(Some(field.text.trim().to_owned()));
                }
                input => field.edit(input),
            }
        }
    }

    pub fn menu(
        &mut self,
        title: &str,
        details: &str,
        options: &[(Line<'_>, String)],
        initial: usize,
    ) -> Result<Option<usize>> {
        let mut state = ListState::default().with_selected(Some(initial));
        loop {
            let mut page = 1;
            self.terminal.draw(|frame| {
                let palette = self.palette;
                let body = screen(
                    frame,
                    palette,
                    title,
                    "",
                    "  ↑↓  Move    Enter  Select    Esc  Back",
                );
                let detail = Paragraph::new(details).wrap(Wrap { trim: false });
                let h = details
                    .lines()
                    .map(|s| {
                        Line::from(s)
                            .width()
                            .max(1)
                            .div_ceil(body.width.max(1) as usize)
                    })
                    .sum::<usize>() as u16;
                let [top, _, choices] = Layout::vertical([
                    Constraint::Length(h),
                    Constraint::Length(1),
                    Constraint::Min(1),
                ])
                .areas(body);
                page = choices.height as usize;
                frame.render_widget(detail, top);
                let items = options.iter().map(|(name, hint)| {
                    let mut line = name.clone().bold();
                    if choices.width >= 55 {
                        line.push_span("    ");
                        line.push_span(hint.as_str().fg(palette.muted).not_bold());
                    }
                    ListItem::new(line)
                });
                let list = List::new(items)
                    .highlight_symbol(" ›  ")
                    .highlight_style(Style::new().bg(palette.active).fg(palette.accent).bold());
                frame.render_stateful_widget(list, choices, &mut state);
            })?;
            match read()? {
                Input::Key(KeyCode::Esc) => return Ok(None),
                Input::Key(KeyCode::Enter) => return Ok(state.selected()),
                input => state.select(moved(&input, state.selected(), options.len(), page)),
            }
        }
    }

    pub fn picker(
        &mut self,
        picker: &mut Picker,
        account: &str,
        key: &str,
        mut notice: &str,
    ) -> Result<Action> {
        let _mouse = MouseCapture::start()?;
        let expires = Instant::now() + NOTICE_DURATION;
        loop {
            self.terminal
                .draw(|frame| picker.render(frame, account, key, notice))?;
            if !notice.is_empty() {
                let remaining = expires.saturating_duration_since(Instant::now());
                if remaining.is_zero() || !event::poll(remaining)? {
                    notice = "";
                    continue;
                }
            }
            if let Some(action) = picker.handle(read()?) {
                return Ok(action);
            }
        }
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = execute!(stdout(), DisableBracketedPaste, Show);
        let _ = ratatui::try_restore();
    }
}

fn screen<'a>(
    frame: &mut Frame,
    palette: Palette,
    title: impl Into<Span<'a>>,
    address: &str,
    help: &str,
) -> Rect {
    let area = frame.area();
    frame.render_widget(Block::new().bg(palette.bg).fg(palette.text), area);
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(area);
    let title = title.into().bold();
    let brand = "  ◈  WARP  ".bg(palette.accent).fg(palette.bg).bold();
    let width = header.width as usize;
    let mut top = Line::default();
    if brand.width() + 2 + title.width() <= width {
        top.push_span(brand);
    }
    top.push_span("  ");
    top.push_span(title);
    let gap = width.saturating_sub(top.width() + Line::from(address).width() + 2);
    if gap >= 2 && !address.is_empty() {
        top.push_span(" ".repeat(gap));
        top.push_span(address.fg(palette.muted));
    }
    frame.render_widget(Paragraph::new(top).bg(palette.bar), header);
    frame.render_widget(
        Paragraph::new(help).bg(palette.bar).fg(palette.accent),
        footer,
    );
    body.inner(Margin::new(2, if body.height >= 12 { 1 } else { 0 }))
}

#[derive(Debug)]
enum Input {
    Key(KeyCode),
    Click(Position),
    Paste(String),
    Control(char),
    Other,
}

fn read() -> Result<Input> {
    Ok(match event::read()? {
        Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
            KeyCode::Char(c) if key.modifiers.contains(KeyModifiers::CONTROL) => match c {
                'c' | 'd' => bail!(Quit),
                'p' => Input::Key(KeyCode::Up),
                'n' => Input::Key(KeyCode::Down),
                _ => Input::Control(c),
            },
            code => Input::Key(code),
        },
        Event::Paste(s) => Input::Paste(s),
        Event::Mouse(m) if m.kind == MouseEventKind::Down(MouseButton::Left) => {
            Input::Click(Position::new(m.column, m.row))
        }
        _ => Input::Other,
    })
}

fn moved(input: &Input, selected: Option<usize>, count: usize, page: usize) -> Option<usize> {
    let i = selected.unwrap_or(0);
    let end = count.checked_sub(1)?;
    Some(
        match input {
            Input::Key(KeyCode::Up) => i.saturating_sub(1),
            Input::Key(KeyCode::Down) => i + 1,
            Input::Key(KeyCode::PageUp) => i.saturating_sub(page),
            Input::Key(KeyCode::PageDown) => i + page,
            _ => i,
        }
        .min(end),
    )
}

#[derive(Default)]
struct Field {
    text: String,
    cursor: usize,
}

impl From<&str> for Field {
    fn from(value: &str) -> Self {
        Self {
            text: value.to_owned(),
            cursor: value.len(),
        }
    }
}

impl Field {
    fn edit(&mut self, input: Input) {
        let left = self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |p| p.0);
        match input {
            Input::Control('a') | Input::Key(KeyCode::Home) => self.cursor = 0,
            Input::Control('e') | Input::Key(KeyCode::End) => self.cursor = self.text.len(),
            Input::Control('u') => *self = Self::default(),
            Input::Key(KeyCode::Left) => self.cursor = left,
            Input::Key(KeyCode::Right) => {
                if let Some(c) = self.text[self.cursor..].chars().next() {
                    self.cursor += c.len_utf8();
                }
            }
            Input::Key(KeyCode::Backspace) => {
                self.text.drain(left..self.cursor);
                self.cursor = left;
            }
            Input::Key(KeyCode::Delete) if self.cursor < self.text.len() => {
                self.text.remove(self.cursor);
            }
            Input::Key(KeyCode::Char(c)) if !c.is_control() => {
                self.text.insert(self.cursor, c);
                self.cursor += c.len_utf8();
            }
            Input::Paste(mut value) => {
                value.retain(|c| !c.is_control());
                self.text.insert_str(self.cursor, &value);
                self.cursor += value.len();
            }
            _ => (),
        }
    }

    fn render(&self, frame: &mut Frame, palette: Palette, area: Rect, prompt: &str) {
        if area.is_empty() {
            return;
        }
        let width = Line::from(prompt).width() + Line::from(&self.text[..self.cursor]).width();
        let scroll = width.saturating_sub(area.width as usize - 1);
        let line = Line::from(vec![
            prompt.fg(palette.accent).bold(),
            self.text.as_str().into(),
        ]);
        frame.render_widget(
            Paragraph::new(line)
                .bg(palette.bar)
                .scroll((0, scroll as u16)),
            area,
        );
        frame.set_cursor_position((area.x + (width - scroll) as u16, area.y));
    }
}

#[derive(Debug, PartialEq)]
pub enum Action {
    Files(usize),
    Forward(usize),
    Connect(usize),
    Settings,
    Keys,
    Refresh,
    Quit,
}

#[derive(Default)]
pub struct Picker {
    pub targets: Vec<Target>,
    pub settings: Settings,
    pub recent: Vec<String>,
    recent_only: bool,
    files_on_enter: bool,
    // Folded group → selected device name, stable across target refreshes.
    folded: HashMap<String, String>,
    settings_button: Rect,
    group_indices: HashMap<String, usize>,
    query: Field,
    visible: Vec<usize>,
    state: TableState,
    page: usize,
}

impl Picker {
    fn primary_action(&self) -> Option<Action> {
        let i = self.selected()?;
        Some(if self.files_on_enter {
            Action::Files(i)
        } else {
            Action::Connect(i)
        })
    }

    pub fn open_device(&mut self, device: Option<&str>, files: bool) -> Option<Action> {
        self.files_on_enter = files;
        let query = device.filter(|value| !value.trim().is_empty())?;
        self.query = Field::from(query);
        self.filter();
        // A full name takes precedence over other devices containing the same text.
        let mut exact = self
            .visible
            .iter()
            .enumerate()
            .filter(|&(_, &i)| self.targets[i].name.eq_ignore_ascii_case(query));
        if let Some((row, _)) = exact.next() {
            if exact.next().is_some() {
                return None;
            }
            self.state.select(Some(row));
        } else if self.visible.len() != 1 {
            return None;
        }
        self.primary_action()
    }

    pub fn select_last_target(&mut self) -> Option<usize> {
        let name = self.recent.first()?;
        let index = self.targets.iter().position(|t| &t.name == name)?;
        self.state
            .select(self.visible.iter().position(|&i| i == index));
        Some(index)
    }

    pub fn update_recent(&mut self, recent: Vec<String>, index: usize) {
        self.recent = recent;
        if self.recent_only {
            self.filter();
            self.state
                .select(self.visible.iter().position(|&i| i == index));
        }
    }

    fn collapsed(&self, i: usize) -> bool {
        !self.recent_only
            && self.query.text.is_empty()
            && self.folded.contains_key(&self.targets[i].group)
    }

    fn selected(&self) -> Option<usize> {
        self.visible.get(self.state.selected()?).copied()
    }

    fn fold(&mut self, close: bool) {
        let Some(i) = self.selected() else { return };
        if self.collapsed(i) == close {
            return;
        }
        let group = self.targets[i].group.clone();
        let restore = if close {
            self.folded
                .insert(group.clone(), self.targets[i].name.clone());
            None
        } else {
            self.folded.remove(&group)
        };
        self.filter();
        let mut members = self
            .visible
            .iter()
            .enumerate()
            .filter(|&(_, &j)| self.targets[j].group == group);
        let first = members.next().map(|(row, _)| row);
        let restored = restore.and_then(|name| {
            members
                .find(|&(_, &j)| self.targets[j].name == name)
                .map(|(row, _)| row)
        });
        self.state.select(restored.or(first));
    }

    pub fn replace(&mut self, targets: Vec<Target>) {
        for target in &targets {
            if !target.group.is_empty() && !self.group_indices.contains_key(&target.group) {
                let index = self.group_indices.len();
                self.group_indices.insert(target.group.clone(), index);
            }
        }
        self.targets = targets;
        self.filter();
    }

    fn filter(&mut self) {
        let query = self.query.text.to_lowercase();
        let terms = query.split_whitespace().collect::<Vec<_>>();
        let matcher = fuzzy_matcher::skim::SkimMatcherV2::default().ignore_case();
        let mut seen = HashSet::new();
        let mut ranked = vec![];
        for (i, target) in self.targets.iter().enumerate() {
            if self.collapsed(i) && !seen.insert(&target.group) {
                continue;
            }
            let order = if self.recent_only {
                let Some(rank) = self.recent.iter().position(|name| name == &target.name) else {
                    continue;
                };
                rank
            } else {
                i
            };
            if let Some(score) = target.score(&matcher, &terms) {
                ranked.push((std::cmp::Reverse(score), order, i));
            }
        }
        ranked.sort_unstable();
        self.visible = ranked.into_iter().map(|(_, _, i)| i).collect();
        self.state.select((!self.visible.is_empty()).then_some(0));
    }

    fn handle(&mut self, input: Input) -> Option<Action> {
        match input {
            Input::Key(KeyCode::Tab | KeyCode::F(1)) => {
                self.recent_only = !self.recent_only;
                self.filter();
            }
            Input::Key(key @ (KeyCode::Left | KeyCode::Right))
                if self.query.text.is_empty() && !self.recent_only =>
            {
                self.fold(key == KeyCode::Left)
            }
            Input::Key(KeyCode::Enter | KeyCode::F(6) | KeyCode::F(7))
                if self.collapsed(self.selected()?) =>
            {
                self.fold(false)
            }
            Input::Key(KeyCode::F(6)) => return Some(Action::Files(self.selected()?)),
            Input::Key(KeyCode::F(7)) => return Some(Action::Forward(self.selected()?)),
            Input::Key(KeyCode::F(4)) => return Some(Action::Settings),
            Input::Click(pos) if self.settings_button.contains(pos) => {
                return Some(Action::Settings);
            }
            Input::Control('k') | Input::Key(KeyCode::F(2)) => return Some(Action::Keys),
            Input::Control('r') | Input::Key(KeyCode::F(5)) => return Some(Action::Refresh),
            Input::Key(KeyCode::Enter) => return self.primary_action(),
            Input::Key(KeyCode::Esc) if self.query.text.is_empty() && self.recent_only => {
                self.recent_only = false;
                self.filter();
            }
            Input::Key(KeyCode::Esc) if self.query.text.is_empty() => return Some(Action::Quit),
            Input::Key(KeyCode::Esc) => {
                self.query = Field::default();
                self.filter();
            }
            other => {
                let index = moved(&other, self.state.selected(), self.visible.len(), self.page);
                self.state.select(index);
                let old = self.query.text.clone();
                self.query.edit(other);
                if self.query.text != old {
                    self.filter();
                }
            }
        }
        None
    }

    fn render(&mut self, frame: &mut Frame, account: &str, key: &str, notice: &str) {
        let palette = self.settings.theme.palette();
        let title = if notice.is_empty() {
            Span::raw(if self.recent_only {
                "Recent connections"
            } else {
                "SSH targets"
            })
        } else {
            notice.fg(palette.notice)
        };
        let body = screen(
            frame,
            palette,
            title,
            if self.settings.show_account {
                account
            } else {
                ""
            },
            if self.files_on_enter {
                "  ↑↓ Move  Enter SFTP  ^K Keys  ^R Reload  Esc Clear / quit"
            } else {
                "  ↑↓ Move  Enter Connect  ^K Keys  ^R Reload  Esc Clear / quit"
            },
        );
        let [filter, actions, list, summary, identity] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(2),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(body);
        let button = if filter.width >= 36 {
            " F4 Settings "
        } else {
            " F4 "
        };
        let [field, _, action] = Layout::horizontal([
            Constraint::Fill(1),
            Constraint::Length(1),
            Constraint::Length(button.len() as u16),
        ])
        .areas(filter);
        self.settings_button = action;
        self.query.render(frame, palette, field, "  Filter  ›  ");
        frame.render_widget(button.fg(palette.accent).bg(palette.active).bold(), action);
        let mut shortcuts = Line::from("  ");
        for (key, label) in [
            ("Tab", if self.recent_only { "All" } else { "Recent" }),
            ("F6", "SFTP"),
            ("F7", "Forward"),
        ] {
            shortcuts.push_span(key.fg(palette.accent).bold());
            shortcuts.push_span(format!(" {label}   ").fg(palette.muted));
        }
        if !self.recent_only && self.query.text.is_empty() {
            shortcuts.push_span("← Fold   → Expand".fg(palette.muted));
        }
        frame.render_widget(shortcuts, actions);
        self.page = list.height.saturating_sub(1).max(1) as usize;
        let target_color = |target: &Target| {
            self.group_indices
                .get(&target.group)
                .map(|&index| palette.group(index))
                .unwrap_or(palette.text)
        };
        if self.visible.is_empty() {
            let text = if self.recent_only && self.query.text.is_empty() {
                "  No recent connections. Press Tab for all targets."
            } else if self.targets.is_empty() {
                "  No SSH targets available for this account."
            } else {
                "  No matches. Press Esc to clear the filter."
            };
            frame.render_widget(Paragraph::new(text).fg(palette.muted), list);
        } else {
            let folding = !self.recent_only && self.query.text.is_empty();
            let rows = self.visible.iter().map(|&i| {
                let target = &self.targets[i];
                let color = target_color(target);
                if folding && self.folded.contains_key(&target.group) {
                    let count = self
                        .targets
                        .iter()
                        .filter(|t| t.group == target.group)
                        .count();
                    let name = if target.group.is_empty() {
                        "Ungrouped"
                    } else {
                        &target.group
                    };
                    return Row::new(vec![format!("▶ {name} ({count})").fg(color).bold()]);
                }
                Row::new(vec![
                    target.name.as_str().bold().fg(color),
                    target.group.as_str().fg(color),
                    target.description.as_str().fg(palette.muted),
                ])
            });
            use Constraint::{Fill, Percentage};
            let widths = match list.width {
                0..=44 => vec![Fill(1)],
                45..=66 => vec![Percentage(60), Fill(1)],
                _ => vec![Percentage(34), Percentage(23), Fill(1)],
            };
            let table = Table::new(rows, widths)
                .header(Row::new(["TARGET", "GROUP", "DESCRIPTION"]).fg(palette.muted))
                .column_spacing(2)
                .highlight_symbol(" ›  ".fg(palette.accent))
                .row_highlight_style(Style::new().bg(palette.active));
            frame.render_stateful_widget(table, list, &mut self.state);
        }
        if self.selected().is_some_and(|i| self.collapsed(i)) {
            frame.render_widget("  → Expand group".fg(palette.accent), summary);
        } else if let Some(index) = self.state.selected() {
            let target = &self.targets[self.visible[index]];
            let color = target_color(target);
            let mut details = Line::from(vec![
                format!("  {}/{}  ", index + 1, self.visible.len())
                    .fg(palette.accent)
                    .bold(),
                target.name.as_str().fg(color),
            ]);
            if !target.group.is_empty() {
                details.push_span("  ·  ");
                details.push_span(target.group.as_str().fg(color));
            }
            if !target.description.is_empty() {
                details.push_span("  ·  ");
                details.push_span(target.description.as_str());
            }
            frame.render_widget(details, summary);
        }
        frame.render_widget(
            Line::from(vec!["  Identity  ".fg(palette.muted), key.into()]),
            identity,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn devices() -> Vec<Target> {
        ["edge-01", "edge-02", "edge-03"]
            .into_iter()
            .map(|name| Target {
                name: name.into(),
                group: "Network".into(),
                description: "West".into(),
            })
            .collect()
    }

    #[test]
    fn direct_commands_resolve_full_names_and_unique_fuzzy_matches() {
        let mut picker = Picker::default();
        let mut targets = devices();
        targets.push(Target {
            name: "edge".into(),
            group: "Other".into(),
            description: String::new(),
        });
        picker.replace(targets);
        assert_eq!(
            picker.open_device(Some("EDGE"), false),
            Some(Action::Connect(3))
        );
        assert_eq!(
            picker.open_device(Some("eg02"), true),
            Some(Action::Files(1))
        );
        assert_eq!(picker.open_device(Some("no matches"), false), None);
        assert_eq!(picker.selected(), None);
    }

    #[test]
    fn ambiguous_sftp_search_keeps_enter_in_file_mode() {
        let mut picker = Picker::default();
        picker.replace(devices());
        assert_eq!(picker.open_device(Some("edge"), true), None);
        assert_eq!(picker.query.text, "edge");
        assert_eq!(picker.visible.len(), 3);
        picker.handle(Input::Key(KeyCode::Down));
        assert_eq!(
            picker.handle(Input::Key(KeyCode::Enter)),
            Some(Action::Files(1))
        );
        picker.handle(Input::Key(KeyCode::Esc));
        assert_eq!(picker.open_device(None, false), None);
        assert_eq!(
            picker.handle(Input::Key(KeyCode::Enter)),
            Some(Action::Connect(0))
        );
    }

    #[test]
    fn search_and_shortcuts_keep_selection() {
        let mut picker = Picker::default();
        picker.replace(devices());
        picker.handle(Input::Paste("NET west".into()));
        picker.handle(Input::Key(KeyCode::Down));
        assert_eq!(picker.handle(Input::Control('k')), Some(Action::Keys));
        assert_eq!(
            picker.handle(Input::Key(KeyCode::Enter)),
            Some(Action::Connect(1))
        );
        assert_eq!(picker.handle(Input::Key(KeyCode::F(3))), None);
        assert_eq!(
            picker.handle(Input::Key(KeyCode::F(5))),
            Some(Action::Refresh)
        );
        assert_eq!(picker.query.text, "NET west");
    }

    #[test]
    fn unfolding_restores_each_groups_selected_device() {
        let mut picker = Picker::default();
        let mut targets = devices();
        targets.extend(devices().into_iter().map(|mut t| {
            t.group = "Tools".into();
            t
        }));
        picker.replace(targets);
        for key in [
            KeyCode::Down,
            KeyCode::Left,
            KeyCode::Down,
            KeyCode::Down,
            KeyCode::Down,
            KeyCode::Left,
            KeyCode::Up,
            KeyCode::Right,
        ] {
            picker.handle(Input::Key(key));
        }
        assert_eq!(picker.selected(), Some(1));
        picker.handle(Input::Key(KeyCode::Down));
        picker.handle(Input::Key(KeyCode::Down));
        picker.handle(Input::Key(KeyCode::Enter));
        assert_eq!(picker.selected(), Some(5));
    }

    #[test]
    fn unfolding_follows_a_reordered_device_or_falls_back_to_the_first() {
        let mut picker = Picker::default();
        let mut targets = devices();
        picker.replace(targets.clone());
        picker.handle(Input::Key(KeyCode::Down));
        picker.handle(Input::Key(KeyCode::Left));
        targets.swap(1, 2);
        picker.replace(targets.clone());
        picker.handle(Input::Key(KeyCode::Right));
        assert_eq!(picker.selected(), Some(2));
        picker.handle(Input::Key(KeyCode::Left));
        targets.pop();
        picker.replace(targets);
        picker.handle(Input::Key(KeyCode::Right));
        assert_eq!(picker.selected(), Some(0));
    }

    #[test]
    fn right_arrow_keeps_the_selected_device_in_an_open_group() {
        let mut picker = Picker::default();
        picker.replace(devices());
        picker.handle(Input::Key(KeyCode::Down));
        assert_eq!(picker.selected(), Some(1));
        picker.handle(Input::Key(KeyCode::Right));
        assert_eq!(picker.selected(), Some(1));
    }

    #[test]
    fn filters_map_to_original_indices_and_clear_on_escape() {
        let mut picker = Picker::default();
        picker.replace(devices());
        picker.handle(Input::Paste("03".into()));
        assert_eq!(
            picker.handle(Input::Key(KeyCode::Enter)),
            Some(Action::Connect(2))
        );
        assert_eq!(picker.handle(Input::Key(KeyCode::Esc)), None);
        assert!(picker.query.text.is_empty());
        assert_eq!(picker.handle(Input::Key(KeyCode::Esc)), Some(Action::Quit));
    }

    #[test]
    fn no_selection_in_empty_lists() {
        let mut picker = Picker::default();
        picker.replace(devices());
        picker.handle(Input::Paste("missing".into()));
        picker.handle(Input::Key(KeyCode::PageDown));
        assert_eq!(picker.handle(Input::Key(KeyCode::Enter)), None);
        assert_eq!(picker.handle(Input::Key(KeyCode::F(3))), None);
        picker.handle(Input::Control('u'));
        assert_eq!(
            picker.handle(Input::Key(KeyCode::Enter)),
            Some(Action::Connect(0))
        );
        picker.replace(Vec::new());
        assert_eq!(picker.handle(Input::Key(KeyCode::Enter)), None);
    }

    #[test]
    fn fold_search_and_recent_actions_keep_original_target_indices() -> Result<()> {
        let mut picker = Picker::default();
        let mut targets = devices();
        targets[2].group = "Other".into();
        picker.replace(targets);
        picker.handle(Input::Key(KeyCode::Left));
        assert_eq!(picker.visible, [0, 2]);
        assert!(picker.collapsed(0));
        picker.handle(Input::Paste("edg02".into()));
        assert_eq!(picker.visible, [1]);
        assert_eq!(
            picker.handle(Input::Key(KeyCode::F(6))),
            Some(Action::Files(1))
        );
        assert_eq!(
            picker.handle(Input::Key(KeyCode::F(7))),
            Some(Action::Forward(1))
        );
        picker.handle(Input::Key(KeyCode::Esc));
        assert!(picker.collapsed(0));
        picker.handle(Input::Key(KeyCode::Right));
        assert_eq!(picker.visible, [0, 1, 2]);
        picker.recent = vec!["missing".into(), "edge-03".into(), "edge-01".into()];
        assert_eq!(picker.select_last_target(), None);
        picker.handle(Input::Key(KeyCode::F(1)));
        assert_eq!(picker.visible, [2, 0]);
        picker.handle(Input::Key(KeyCode::Tab));
        assert_eq!(picker.visible, [0, 1, 2]);
        picker.handle(Input::Key(KeyCode::Tab));
        assert_eq!(picker.visible, [2, 0]);
        for width in [42, 110] {
            let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(width, 22))?;
            terminal.draw(|f| picker.render(f, "alice", "id_test", ""))?;
            let text = terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|cell| cell.symbol())
                .collect::<String>();
            assert!(
                !text.contains("DEVICE DETAILS")
                    && !text.contains("F3")
                    && text.contains("West")
                    && text.contains("edge-03")
                    && text.contains("id_test")
            );
        }
        Ok(())
    }

    #[test]
    fn edits_utf8_and_ignores_pasted_control_keys() {
        let mut text = Field::from("e路z");
        text.edit(Input::Key(KeyCode::Left));
        text.edit(Input::Key(KeyCode::Backspace));
        text.edit(Input::Paste("\nΔ\r\x1b".into()));
        assert_eq!(text.text, "eΔz");
        text.edit(Input::Key(KeyCode::Home));
        text.edit(Input::Key(KeyCode::Delete));
        assert_eq!(text.text, "Δz");
    }

    #[test]
    fn group_colors_follow_labels_through_selection_search_and_refresh() -> Result<()> {
        let mut picker = Picker::default();
        let mut targets = devices();
        targets[2].group = "Tools".into();
        picker.replace(targets.clone());
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(100, 20))?;
        let mut colors = |picker: &mut Picker, label: &str| -> Result<Vec<Color>> {
            terminal.draw(|f| picker.render(f, "alice", "work", ""))?;
            Ok(terminal
                .backend()
                .buffer()
                .content
                .windows(label.chars().count())
                .filter(|cells| cells.iter().map(|cell| cell.symbol()).collect::<String>() == label)
                .map(|cells| cells[0].fg)
                .collect())
        };

        let network = colors(&mut picker, "Network")?;
        let tools = colors(&mut picker, "Tools")?;
        // The selected group also appears in the summary.
        assert_eq!(network, vec![network[0]; 3]);
        assert_eq!(tools.len(), 1);
        assert_ne!(network[0], tools[0]);
        assert_eq!(colors(&mut picker, "edge-01")?, vec![network[0]; 2]);
        assert_eq!(colors(&mut picker, "edge-02")?, vec![network[0]]);
        assert_eq!(colors(&mut picker, "edge-03")?, tools);
        picker.handle(Input::Key(KeyCode::PageDown));
        assert_eq!(colors(&mut picker, "Tools")?, vec![tools[0]; 2]);
        assert_eq!(colors(&mut picker, "edge-03")?, vec![tools[0]; 2]);
        picker.handle(Input::Paste("03".into()));
        assert_eq!(colors(&mut picker, "Tools")?, vec![tools[0]; 2]);
        targets.reverse();
        picker.replace(targets);
        assert_eq!(colors(&mut picker, "Tools")?, vec![tools[0]; 2]);
        Ok(())
    }

    #[test]
    fn notice_temporarily_replaces_the_picker_title_without_moving_rows() -> Result<()> {
        let mut picker = Picker::default();
        picker.replace(devices());
        let notice = "Disconnected from Warpgate VM.";
        for width in [40, 100] {
            let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(width, 20))?;
            terminal.draw(|f| picker.render(f, "alice @ host:2222", "work", notice))?;
            let (header, body) = terminal.backend().buffer().content.split_at(width.into());
            let text = header.iter().map(|cell| cell.symbol()).collect::<String>();
            assert!(text.contains(notice));
            if width == 100 {
                assert!(text.contains("alice @ host:2222"));
            }
            let body = body.to_vec();
            terminal.draw(|f| picker.render(f, "alice @ host:2222", "work", ""))?;
            let (header, restored) = terminal.backend().buffer().content.split_at(width.into());
            let text = header.iter().map(|cell| cell.symbol()).collect::<String>();
            assert!(text.contains("SSH targets") && !text.contains(notice));
            assert_eq!(body, restored);
        }
        Ok(())
    }

    #[test]
    fn renders_at_different_terminal_sizes() -> Result<()> {
        for (width, height) in [(100, 24), (68, 16), (43, 12), (14, 6)] {
            let mut picker = Picker::default();
            picker.replace(devices());
            let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(width, height))?;
            terminal.draw(|f| picker.render(f, "alice @ host:2222", "work", ""))?;
            if width >= 43 {
                let text = terminal
                    .backend()
                    .buffer()
                    .content
                    .iter()
                    .map(|c| c.symbol())
                    .collect::<String>();
                assert!(text.contains("WARP") && text.contains("edge-01"));
            }
        }
        Ok(())
    }
}
