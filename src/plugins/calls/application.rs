//! Calls that the application makes. The broker is the same as for everybody;
//! only what was approved and where files go differs.

use std::sync::Arc;

use rusthost_package::{
    id::{OperationId, PackageId},
    manifest::{CallerKind, Operation, OperationKind},
};
use rusthost_plugin::protocol::Caller;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use super::{
    dispatch::{Finished, Place, Work, check_caller, check_inputs},
    grant::PluginGrant,
};
use crate::plugins::{
    engine::Engine,
    failure::{Result, code, refuse},
    jobs::{
        files::Source,
        scheduler::{Permit, Slot},
    },
    plugin::Plugin,
    supervision::process::ProgressSink,
};

/// A call that the application may make.
pub struct AppCall {
    plugin: Arc<Plugin>,
    operation: Operation,
    args: Value,
}

impl AppCall {
    pub fn plugin(&self) -> &PackageId {
        &self.plugin.id
    }
}

impl Engine {
    /// Whether the plugin is there and is the one that the operator approved.
    pub fn check_grant(&self, id: &PackageId, grant: &PluginGrant) -> Result<Arc<Plugin>> {
        let plugin = self.usable(id)?;
        self.check_recipient(grant, &plugin, CallerKind::App)?;
        Ok(plugin)
    }

    /// Check a call before it waits for anything. `files` are the slots and
    /// media types of its inputs together with their app-scoped file IDs.
    pub fn check_app_call<'a>(
        &self,
        grants: &std::collections::BTreeMap<PackageId, PluginGrant>,
        operation: &str,
        args: Value,
        kind: OperationKind,
        files: impl Iterator<Item = (&'a str, &'a str, &'a str)> + Clone,
    ) -> Result<AppCall> {
        let id: OperationId = operation
            .parse()
            .map_err(|error| refuse(code::UNKNOWN_OPERATION, format!("{error}")))?;
        let grant = grants
            .get(id.plugin())
            .filter(|grant| grant.operations.contains(&id))
            .ok_or_else(|| {
                refuse(
                    code::NOT_APPROVED,
                    format!("the operator did not approve calls of {id}"),
                )
            })?;
        let plugin = self.check_grant(id.plugin(), grant)?;
        let operation = plugin.callable(id.as_str(), &args)?;
        check_caller(&operation, CallerKind::App)?;
        if operation.kind != kind {
            return Err(refuse(
                code::INVALID_ARGUMENTS,
                if kind == OperationKind::Job {
                    format!("{id} answers at once; use call")
                } else {
                    format!("{id} is a job; use start")
                },
            ));
        }
        if plugin.is_component() {
            let mut seen = std::collections::BTreeSet::new();
            if files.clone().any(|(_, _, id)| !seen.insert(id)) {
                return Err(refuse(
                    code::INVALID_ARGUMENTS,
                    "a component input file was granted twice",
                ));
            }
        }
        check_inputs(&operation, files.map(|(slot, media, _)| (slot, media)))?;
        Ok(AppCall {
            plugin,
            operation,
            args,
        })
    }

    /// Run an immediate operation for the application.
    pub async fn app_request(
        self: &Arc<Self>,
        app: &PackageId,
        call: AppCall,
        cancel: CancellationToken,
    ) -> Result<Value> {
        let permit = self.scheduler.immediate(&call.plugin.id, Slot::Request)?;
        let silent: ProgressSink = Arc::new(|_, _| {});
        self.run_for_app(app, call, Vec::new(), permit, silent, cancel)
            .await
            .map(|finished| finished.result)
    }

    /// Run a call that has its slot. The files it made are deleted with the
    /// answer, unless they are moved away before.
    pub async fn run_for_app(
        self: &Arc<Self>,
        app: &PackageId,
        call: AppCall,
        sources: Vec<Source>,
        permit: Permit,
        progress: ProgressSink,
        cancel: CancellationToken,
    ) -> Result<Finished> {
        let caller = Caller {
            kind: CallerKind::App.label().to_owned(),
            id: Some(app.to_string()),
        };
        let tree = self.new_tree(&call.plugin, call.operation.kind, caller);
        let place = Place {
            deadline: tree.deadline,
            tree,
            above: Vec::new(),
            depth: 0,
            nested: None,
            cancel,
        };
        let work = Work {
            plugin: call.plugin,
            operation: call.operation,
            args: call.args,
            sources,
            permit,
            progress,
        };
        self.execute(work, place).await
    }
}
