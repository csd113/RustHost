//! The recipient of a call is part of what the operator approved. Application
//! and plugin calls use the same identity and operation checks.

use rusthost_package::{
    VersionReq,
    id::OperationId,
    manifest::{CallerKind, OperationKind, PluginDependency},
    signature::PublisherKey,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use super::{
    calls::check_caller,
    engine::Engine,
    failure::{Result, code, refuse},
    plugin::Plugin,
    sources::{SourceId, Sources},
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
                (None, _) => Recipient::Unsigned,
                (Some(publisher), None) => Recipient::File { publisher },
                (Some(publisher), Some(source)) => Recipient::Catalogue { publisher, source },
            },
        }
    }

    pub(crate) const fn publisher(&self) -> Option<&PublisherKey> {
        match &self.recipient {
            Recipient::Unsigned => None,
            Recipient::File { publisher }
            | Recipient::Catalogue {
                publisher,
                source: _,
            } => Some(publisher),
        }
    }

    pub(super) fn permits(
        &self,
        publisher: Option<&PublisherKey>,
        source: Option<&SourceId>,
        sources: &Sources,
    ) -> bool {
        match (&self.recipient, publisher) {
            (Recipient::Unsigned, None) => source.is_none(),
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

    /// Cross-check the stored approval against the signed declaration.
    pub fn covers(&self, need: &PluginDependency, default: Option<&PublisherKey>) -> bool {
        let declared = need.publisher.as_ref().or(default);
        declared.is_none_or(|key| self.publisher() == Some(key))
            && self.version == need.version
            && self.operations.len() == need.operations.len()
            && need
                .operations
                .iter()
                .all(|id| self.operations.contains(id))
    }
}

impl Engine {
    /// Check the same immutable activation that will receive the arguments.
    pub(super) fn check_recipient(
        &self,
        grant: &PluginGrant,
        plugin: &Plugin,
        caller: CallerKind,
    ) -> Result<()> {
        let id = &plugin.id;
        let manifest = &plugin.package.manifest;
        if !grant.version.matches(&manifest.version) {
            return Err(refuse(
                code::INCOMPATIBLE,
                format!("{id} needs to be in the version range {}", grant.version),
            ));
        }
        if !grant.permits(
            plugin.publisher.as_ref(),
            plugin.source.as_ref(),
            &*self.sources()?,
        ) {
            return Err(refuse(
                code::NOT_APPROVED,
                format!("{id} now comes from another publisher or source. Review the caller again"),
            ));
        }
        for wanted in &grant.operations {
            let operation = manifest
                .operation(wanted.as_str())
                .filter(|operation| {
                    operation.kind != OperationKind::Service
                        && plugin.approved.operations.contains(wanted)
                })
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

    pub(super) fn check_dependency(
        &self,
        parent: &Plugin,
        need: &PluginDependency,
        recipient: &Plugin,
    ) -> Result<()> {
        let grant = parent
            .approved
            .calls
            .get(&need.id)
            .filter(|grant| grant.covers(need, parent.publisher.as_ref()))
            .ok_or_else(|| {
                refuse(
                    code::NOT_APPROVED,
                    format!("{} was not approved to call {}", parent.id, need.id),
                )
            })?;
        self.check_recipient(grant, recipient, CallerKind::Plugin)
    }
}
