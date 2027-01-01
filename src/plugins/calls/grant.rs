//! The recipient of a call is part of what the operator approved. Application
//! and plugin calls use the same identity and operation checks.

use rusthost_package::{
    VersionReq,
    id::OperationId,
    manifest::{CallerKind, OperationKind, PluginDependency, PluginManifest},
    signature::PublisherKey,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use super::dispatch::check_caller;
use crate::plugins::{
    engine::Engine,
    failure::{Result, code, refuse},
    installation::sources::{SourceId, Sources},
    plugin::Plugin,
};

/// Authority to call one named plugin, granted at review time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginGrant {
    pub version: VersionReq,
    pub operations: BTreeSet<OperationId>,
    recipient: Recipient,
}

/// The absence of a field in a damaged receipt must not convert a signed
/// grant to unsigned, or a catalogue grant to an unscoped file grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Recipient {
    Unsigned,
    Official {
        source: SourceId,
    },
    File {
        publisher: PublisherKey,
    },
    Catalogue {
        publisher: PublisherKey,
        source: SourceId,
    },
}

impl PluginGrant {
    pub fn new(
        need: &PluginDependency,
        publisher: Option<PublisherKey>,
        source: Option<SourceId>,
    ) -> Self {
        Self {
            version: need.version.clone(),
            operations: need.operations.iter().cloned().collect(),
            recipient: match (publisher, source) {
                (None, Some(source)) => Recipient::Official { source },
                (None, None) => Recipient::Unsigned,
                (Some(publisher), None) => Recipient::File { publisher },
                (Some(publisher), Some(source)) => Recipient::Catalogue { publisher, source },
            },
        }
    }

    pub(crate) const fn publisher(&self) -> Option<&PublisherKey> {
        match &self.recipient {
            Recipient::Unsigned | Recipient::Official { source: _ } => None,
            Recipient::File { publisher }
            | Recipient::Catalogue {
                publisher,
                source: _,
            } => Some(publisher),
        }
    }

    pub(in crate::plugins) fn permits(
        &self,
        publisher: Option<&PublisherKey>,
        source: Option<&SourceId>,
        sources: &Sources,
    ) -> bool {
        match (&self.recipient, publisher) {
            (Recipient::Unsigned, None) => source.is_none(),
            (Recipient::Official { source: approved }, None) => {
                approved.is_official() && source == Some(approved)
            }
            (Recipient::File { publisher }, Some(new)) => {
                sources.is_successor(None, source, publisher, new)
            }
            (
                Recipient::Catalogue {
                    publisher,
                    source: approved,
                },
                Some(new),
            ) => {
                source == Some(approved)
                    && sources.is_successor(Some(approved), source, publisher, new)
            }
            _ => false,
        }
    }

    /// Cross-check a restored approval against the declaration and its default publisher.
    pub(in crate::plugins) fn covers(
        &self,
        need: &PluginDependency,
        default: Option<&PublisherKey>,
        source: Option<&SourceId>,
    ) -> bool {
        let matches = match need.publisher.as_ref().or(default) {
            Some(key) => self.publisher() == Some(key),
            None if source.is_some_and(SourceId::is_official) => {
                matches!(&self.recipient, Recipient::Official { source: approved } if Some(approved) == source)
            }
            None => true,
        };
        matches
            && self.version == need.version
            && self.operations.len() == need.operations.len()
            && need
                .operations
                .iter()
                .all(|id| self.operations.contains(id))
    }

    /// A staged package offers all its operations for approval. A running
    /// plugin is limited further to the ones actually granted.
    pub(in crate::plugins) fn check_target(
        &self,
        manifest: &PluginManifest,
        (publisher, source): (Option<&PublisherKey>, Option<&SourceId>),
        sources: &Sources,
        caller: CallerKind,
        approved: impl Fn(&OperationId) -> bool,
    ) -> Result<()> {
        let id = &manifest.id;
        if !self.version.matches(&manifest.version) {
            return Err(refuse(
                code::INCOMPATIBLE,
                format!("{id} needs to be in the version range {}", self.version),
            ));
        }
        if !self.permits(publisher, source, sources) {
            return Err(refuse(
                code::NOT_APPROVED,
                format!("{id} now comes from another publisher or source. Review the caller again"),
            ));
        }
        for wanted in &self.operations {
            let operation = manifest
                .operation(wanted.as_str())
                .filter(|operation| operation.kind != OperationKind::Service && approved(wanted))
                .ok_or_else(|| {
                    refuse(
                        code::UNKNOWN_OPERATION,
                        format!(
                            "{id} {} has no approved operation {wanted}",
                            manifest.version
                        ),
                    )
                })?;
            check_caller(operation, caller)?;
        }
        Ok(())
    }
}

impl Engine {
    /// Check the same immutable activation that will receive the arguments.
    pub(in crate::plugins) fn check_recipient(
        &self,
        grant: &PluginGrant,
        plugin: &Plugin,
        caller: CallerKind,
    ) -> Result<()> {
        grant.check_target(
            &plugin.package.manifest,
            (plugin.publisher.as_ref(), plugin.source.as_ref()),
            &*self.sources()?,
            caller,
            |wanted| plugin.approved.operations.contains(wanted),
        )
    }

    pub(in crate::plugins) fn check_dependency(
        &self,
        parent: &Plugin,
        need: &PluginDependency,
        recipient: &Plugin,
    ) -> Result<()> {
        let grant = parent
            .approved
            .calls
            .get(&need.id)
            .filter(|grant| grant.covers(need, parent.publisher.as_ref(), parent.source.as_ref()))
            .ok_or_else(|| {
                refuse(
                    code::NOT_APPROVED,
                    format!("{} was not approved to call {}", parent.id, need.id),
                )
            })?;
        self.check_recipient(grant, recipient, CallerKind::Plugin)
    }
}
