//! Application values use the same schema and management actions as the CLI.

use std::fmt::Write as _;

use super::{AppPage, Entry, Purpose, Question};
use crate::{
    console::keys::{Action, KeyEvent},
    management::{Request, SettingChange, SettingView, text},
};

pub(super) fn change(change: SettingChange) -> Request {
    Request::ChangeAppSettings {
        changes: vec![change],
        check_only: false,
    }
}

impl AppPage {
    pub(super) fn settings_key(&mut self, key: KeyEvent) -> Action {
        let Question::Settings(items) = &self.question else {
            return Action::None;
        };
        self.message = None;
        let selected = items.get(self.setting.index());
        match key {
            KeyEvent::NavigateUp => self.setting.up(items.len()),
            KeyEvent::NavigateDown => self.setting.down(items.len()),
            KeyEvent::Back | KeyEvent::Cancel => self.ask(Question::None),
            KeyEvent::Reload => return self.start(Request::AppSettings),
            KeyEvent::OpenSelected => self.entry = selected.map(edit),
            KeyEvent::Char('d') => {
                if let Some(setting) = selected {
                    let key = setting.key.clone();
                    let (prompt, request) = if setting.secret {
                        (
                            format!("Clear the secret {key}?"),
                            Request::SetAppSecret {
                                name: key,
                                value: None,
                            },
                        )
                    } else {
                        (
                            format!("Reset {key} to its default?"),
                            change(SettingChange::Reset { key }),
                        )
                    };
                    self.ask(Question::Reset(prompt, Box::new(request)));
                }
            }
            KeyEvent::Char('a') => self.ask(Question::Reset(
                "Reset all application settings and limits to defaults? Secrets stay unchanged."
                    .to_owned(),
                Box::new(change(SettingChange::ResetAll)),
            )),
            _ => {}
        }
        Action::None
    }
}

fn edit(setting: &SettingView) -> Entry {
    let key = setting.key.clone();
    let prompt = if setting.accepts.is_empty() {
        key.clone()
    } else {
        format!("{key} ({})", setting.accepts)
    };
    if setting.secret {
        Entry {
            purpose: Purpose::Secret(key),
            prompt,
            text: String::new(),
        }
    } else {
        Entry {
            purpose: Purpose::Setting(key),
            prompt,
            text: setting.value.clone(),
        }
    }
}

pub(super) fn render(body: &mut String, items: &[SettingView], selected: usize) -> String {
    let number = selected.saturating_add(1);
    let _ = writeln!(body, "Settings and limits ({number} of {})\n", items.len());
    if let Some(item) = items.get(selected) {
        body.push_str(&text::printable(&text::settings(std::slice::from_ref(
            item,
        ))));
    }
    body.push('\n');
    for (index, setting) in items.iter().enumerate() {
        let marker = if selected == index { ">" } else { " " };
        let problem = if setting.problem.is_some() {
            " (check value)"
        } else {
            ""
        };
        let _ = writeln!(
            body,
            "{marker} {} = {}{problem}",
            setting.key,
            text::printable(&setting.value)
        );
    }
    "[↑↓/jk] Select  [Enter] Edit  [D] Reset or clear  [A] Reset all\n[R] Refresh  [Esc] Back"
        .to_owned()
}
