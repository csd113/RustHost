//! Folders of this computer, which no answer of the page names.
//!
//! Messages of the system can name them. Values of settings are different: the
//! operator sees and edits exactly what is saved.

use std::path::Path;

use serde_json::Value;

/// Folders, and what to call them instead.
pub struct Folders(Vec<(String, &'static str)>);

impl Folders {
    pub fn new(data_dir: &Path, home: Option<&Path>) -> Self {
        // The first one can be inside the second.
        let named = [(Some(data_dir), "rusthost-data"), (home, "~")];
        Self(
            named
                .into_iter()
                .filter_map(|(folder, name)| {
                    let folder = folder?.display().to_string();
                    let folder = folder.trim_end_matches(std::path::is_separator);
                    (!folder.is_empty()).then(|| (folder.to_owned(), name))
                })
                .collect(),
        )
    }

    /// Replace the folders in every text of `value`.
    pub fn hide(&self, value: &mut Value) {
        match value {
            Value::String(text) => {
                for (folder, name) in &self.0 {
                    if text.contains(folder.as_str()) {
                        *text = replace(text, folder, name);
                    }
                }
            }
            Value::Array(values) => {
                for value in values {
                    self.hide(value);
                }
            }
            Value::Object(values) => {
                for (_, value) in values.iter_mut() {
                    self.hide(value);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// The same for a list of settings, whose only messages are the problems.
    pub fn hide_in_settings(&self, settings: &mut Value) {
        for setting in settings.as_array_mut().into_iter().flatten() {
            if let Some(problem) = setting.get_mut("problem") {
                self.hide(problem);
            }
        }
    }
}

/// Whether a character next to a path belongs to the name of a file.
fn is_in_name(next: char) -> bool {
    next.is_alphanumeric() || "._-~+@%".contains(next)
}

/// Whether the name of the folder ends before `after`. A dot can end a sentence.
fn is_end(after: &str) -> bool {
    let after = after.strip_prefix('.').map_or(after, |rest| {
        if rest.starts_with(|next: char| !next.is_whitespace()) {
            after
        } else {
            rest
        }
    });
    !after.starts_with(is_in_name)
}

/// Replace `folder` itself, but not in a longer name such as `/home/pi2`.
fn replace(text: &str, folder: &str, name: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once(folder) {
        shown.push_str(before);
        let is_folder = !shown.ends_with(is_in_name) && is_end(after);
        shown.push_str(if is_folder { name } else { folder });
        rest = after;
    }
    shown.push_str(rest);
    shown
}

#[cfg(test)]
#[path = "../../tests/unit/admin/folders.rs"]
mod tests;
