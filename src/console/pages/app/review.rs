//! Optional parts of an application review. The service still checks every
//! grant and the identity of the preview when the operator approves it.

use crate::{
    console::{keys::KeyEvent, state::Selection},
    management::{AppPlan, ChangeKind, Request, app_text, text},
};

struct Choice {
    name: String,
    allow: bool,
}

pub(super) struct Review {
    pub plan: Box<AppPlan>,
    pub submitted: bool,
    choices: Vec<Choice>,
    selected: Selection,
}

impl Review {
    pub fn new(plan: Box<AppPlan>, submitted: bool) -> Self {
        let capabilities = plan
            .capabilities
            .iter()
            .filter(|item| !item.required)
            .map(|item| Choice {
                name: format!("capability:{}", item.capability),
                allow: !item.declined,
            });
        // An unavailable plugin cannot be granted. The plan explains why.
        let plugins = plan
            .plugins
            .iter()
            .filter(|item| !item.required && item.problem.is_none())
            .map(|item| Choice {
                name: format!("plugin:{}", item.id),
                allow: !item.declined,
            });
        let choices = capabilities.chain(plugins).collect();
        Self {
            plan,
            submitted,
            choices,
            selected: Selection::default(),
        }
    }

    pub fn choose(&mut self, key: KeyEvent) {
        match key {
            KeyEvent::Char('t') => self.selected.down(self.choices.len()),
            KeyEvent::Char(' ') => {
                if let Some(choice) = self.choices.get_mut(self.selected.index()) {
                    choice.allow = !choice.allow;
                }
            }
            _ => {}
        }
    }

    pub fn approve(self) -> Request {
        let without = self
            .choices
            .into_iter()
            .filter(|choice| !choice.allow)
            .map(|choice| choice.name)
            .collect();
        Request::ApproveApp {
            plan: self.plan.plan,
            without,
        }
    }

    pub fn render(&self, body: &mut String) -> String {
        body.push_str(&text::printable(&app_text::plan(&self.plan)));
        if !self.plan.problems.is_empty() {
            return "[N] Back  [↑↓/jk] Scroll".to_owned();
        }
        let controls = if self
            .plan
            .package
            .as_ref()
            .is_some_and(|package| package.kind == ChangeKind::Downgrade)
        {
            "[Y] Accept the risk and downgrade  [N] Not now  [↑↓/jk] Scroll"
        } else {
            "[Y] Allow this and start it  [N] Not now  [↑↓/jk] Scroll"
        };
        let Some(choice) = self.choices.get(self.selected.index()) else {
            return controls.to_owned();
        };
        let decision = if choice.allow { "allow" } else { "decline" };
        let number = self.selected.index().saturating_add(1);
        let total = self.choices.len();
        format!(
            "Optional {number}/{total}  {} = {decision}  [Space] Toggle  [T] Next\n{controls}",
            choice.name
        )
    }
}
