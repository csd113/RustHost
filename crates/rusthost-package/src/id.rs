//! Package and operation identifiers.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// What an identifier must look like, for messages.
const RULE: &str = "use 3 to 64 characters: lowercase a-z, 0-9 and single hyphens, starting with a letter and not ending with a hyphen";

const RESERVED: [&str; 5] = ["rusthost", "con", "prn", "aux", "nul"];

/// Text that is not a valid identifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("'{text}' is not a valid {kind}: {reason}")]
pub struct InvalidId {
    text: String,
    kind: &'static str,
    reason: String,
}

/// Lowercase words joined by single hyphens.
fn is_slug(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_lowercase())
        && !text.ends_with('-')
        && !text.contains("--")
        && text
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// `con`, `nul`, `com1` and the other names Windows keeps for devices.
pub(crate) fn is_windows_device(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let numbered = name
        .strip_prefix("com")
        .or_else(|| name.strip_prefix("lpt"))
        .is_some_and(|rest| rest.len() == 1 && rest.chars().all(|c| c.is_ascii_digit()));
    numbered || matches!(name.as_str(), "con" | "prn" | "aux" | "nul")
}

/// The identity of an application or plugin.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackageId(String);

impl PackageId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for PackageId {
    type Err = InvalidId;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = |reason: &str| InvalidId {
            text: text.chars().take(80).collect(),
            kind: "ID",
            reason: reason.to_owned(),
        };
        if !(3..=64).contains(&text.len()) || !is_slug(text) {
            return Err(invalid(RULE));
        }
        if RESERVED.contains(&text) || is_windows_device(text) {
            return Err(invalid("this name is reserved"));
        }
        Ok(Self(text.to_owned()))
    }
}

/// `<plugin ID>.<name>`, for example `rusthost-image.convert`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OperationId {
    plugin: PackageId,
    text: String,
}

impl OperationId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The only plugin that can provide this operation.
    #[must_use]
    pub const fn plugin(&self) -> &PackageId {
        &self.plugin
    }
}

impl FromStr for OperationId {
    type Err = InvalidId;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = |reason: String| InvalidId {
            text: text.chars().take(160).collect(),
            kind: "operation ID",
            reason,
        };
        let (plugin, name) = text
            .split_once('.')
            .ok_or_else(|| invalid("use the plugin's ID, a dot and a name".to_owned()))?;
        if name.is_empty() || name.len() > 64 || !is_slug(name) {
            return Err(invalid(
                "after the dot, use lowercase a-z, 0-9 and single hyphens".to_owned(),
            ));
        }
        Ok(Self {
            plugin: plugin
                .parse()
                .map_err(|error: InvalidId| invalid(error.to_string()))?,
            text: text.to_owned(),
        })
    }
}

impl fmt::Display for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl TryFrom<String> for OperationId {
    type Error = InvalidId;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<OperationId> for String {
    fn from(id: OperationId) -> Self {
        id.text
    }
}

impl fmt::Display for PackageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for PackageId {
    type Error = InvalidId;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<PackageId> for String {
    fn from(id: PackageId) -> Self {
        id.0
    }
}
