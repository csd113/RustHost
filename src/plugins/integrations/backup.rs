//! Coordination only. Archive policy, confirmation, staging and recovery of
//! the actual file exchange belong to the separately installed plugin.

use std::{path::Path, sync::Arc, time::Duration};

use rusthost_package::manifest::CallerKind;
use rusthost_plugin::protocol::BackupContext;
use tokio_util::sync::CancellationToken;

use crate::plugins::{
    CallAnswer, ProgressSink,
    calls::dispatch::check_caller,
    engine::{Engine, Environment},
    failure::{CONFLICT, Result, code, failed, refuse},
    installation::install::blocking,
    jobs::execution::CallRequest,
    manage::Manager,
};
use crate::{
    app::record::{Records, Restore},
    host::config::{Config, loader},
    platform::storage::{files, instance_lock, layout, managed},
};

pub const ID: &str = "rusthost-backup";
const CREATE: &str = "rusthost-backup.create";
const RESTORE: &str = "rusthost-backup.restore";
const RECOVER: &str = "rusthost-backup.recover";

pub fn context(env: &Environment) -> Result<BackupContext> {
    let paths = |error| failed("Cannot resolve the Backup paths")(error);
    let data_dir = env.data_dir.canonicalize().map_err(paths)?;
    let settings_path = managed::resolve(&env.settings_path).map_err(paths)?;
    if env.run_services {
        let disk = loader::load(&settings_path)
            .map_err(failed("Cannot verify active settings for Backup"))?;
        if disk.site.directory != env.config.site.directory
            || disk.tls.manual_cert != env.config.tls.manual_cert
        {
            return Err(refuse(
                CONFLICT,
                "Site or TLS paths have changed. Restart before using Backup",
            ));
        }
    }
    let site_root = managed::site(&data_dir, &env.config, &settings_path)
        .map_err(failed("The site is unsafe for Backup"))?;
    let context = BackupContext {
        engine_version: crate::version::package_version().to_owned(),
        data_dir,
        settings_path,
        site_root,
        stopped: !env.run_services,
    };
    let lock = context.worker_lock();
    files::check_private_file(&lock).map_err(paths)?;
    files::create_private(&lock).map_err(paths)?;
    Ok(context)
}

pub(in crate::plugins) fn check_worker(env: &Environment) -> Result<()> {
    if instance_lock::backup_running(&env.data_dir)
        .map_err(failed("Cannot verify the Backup worker lock"))?
    {
        Ok(())
    } else {
        Err(refuse(
            code::INCOMPATIBLE,
            "Backup did not acquire its worker lock. Install a coordinated Backup build",
        ))
    }
}

pub fn exchanging(data: &Path) -> Result<bool> {
    let state = layout::plugins(data).join(ID).join("state");
    let journal = state.join("journal.json");
    let check = || {
        files::check_dirs(&state, 3)?;
        files::check_private_file(&journal)?;
        journal.try_exists()
    };
    check().map_err(failed("Cannot inspect the Backup exchange journal"))
}

/// Keep both the recovery code and the staged/previous files available.
pub(in crate::plugins) fn check_change(
    data: &Path,
    id: &rusthost_package::id::PackageId,
) -> Result<()> {
    if id.as_str() == ID && exchanging(data)? {
        return Err(refuse(
            CONFLICT,
            "Recover the interrupted restore before changing Backup",
        ));
    }
    Ok(())
}

fn check_outcome(answer: &CallAnswer) -> Result<()> {
    match answer
        .result
        .get("outcome")
        .and_then(serde_json::Value::as_str)
    {
        Some("completed" | "rolled-back") => Ok(()),
        _ => Err(refuse(
            code::UNAVAILABLE,
            "Backup did not settle the restore journal",
        )),
    }
}

fn check_restore(env: &Environment, restore: &Restore, digest: Option<&str>) -> Result<()> {
    if digest.is_some_and(|digest| restore.plugin_digest != digest)
        || restore.settings_path
            != managed::resolve(&env.settings_path)
                .map_err(failed("Cannot resolve the settings path"))?
    {
        return Err(refuse(
            CONFLICT,
            "Recovery requires the same Backup package and --config path",
        ));
    }
    Ok(())
}

pub fn needs_stop(request: &CallRequest) -> bool {
    let operation = request.operation.as_str();
    let onion = request
        .args
        .get("include")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| items.iter().any(|item| item == "onion-identity"));
    matches!(operation, RESTORE | RECOVER) || (operation == CREATE && onion)
}

pub async fn call(
    manager: &Manager,
    request: CallRequest,
    progress: ProgressSink,
    cancel: CancellationToken,
) -> Result<CallAnswer> {
    let engine = &manager.engine;
    let env = &engine.environment;
    let operation = request.operation.as_str();
    if env.run_services && needs_stop(&request) {
        return Err(refuse(CONFLICT, "Stop RustHost first"));
    }
    let _plugins = manager.exclusive()?;
    let plugin = engine.usable(request.operation.plugin())?;
    let checked = plugin.callable(operation, &request.args)?;
    check_caller(&checked, CallerKind::Operator)?;
    if plugin.is_persistent() || !request.inputs.is_empty() || request.out.is_some() {
        return Err(refuse(
            code::INVALID_ARGUMENTS,
            "Backup needs an on-demand worker without file arguments",
        ));
    }
    let records = Records::new(&env.data_dir);
    if operation == CREATE {
        let target = request
            .args
            .get("target")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("site")
            .to_owned();
        return manager
            .app
            .snapshot(&target, Box::pin(engine.call(request, progress, cancel)))
            .await;
    }
    if !matches!(operation, RESTORE | RECOVER) {
        return engine.call(request, progress, cancel).await;
    }
    let _stopped = manager.app.stopped_for_restore()?;
    let restoring = operation == RESTORE;
    let entry = engine.installed(&plugin.id)?;
    let interrupted = exchanging(&env.data_dir)?;
    if restoring {
        if interrupted {
            return Err(refuse(CONFLICT, "Recover the interrupted restore first"));
        }
        records.begin_restore(
            entry.record.digest,
            managed::resolve(&env.settings_path)
                .map_err(failed("Cannot resolve the settings path"))?,
        )?;
    } else if let Some(restore) = records.restore()? {
        check_restore(env, &restore, Some(&entry.record.digest))?;
    }
    let intent = records.restore()?;
    let answer = engine.call(request, Arc::clone(&progress), cancel).await;
    if exchanging(&env.data_dir)? {
        return Err(refuse(
            code::UNAVAILABLE,
            "Restore incomplete. Keep RustHost stopped and run rusthost-backup.recover",
        ));
    }
    if let Some(restore) = intent {
        if restoring && answer.is_err() {
            records.finish_restore(&restore)?;
        } else if answer.is_ok() && (restoring || interrupted) {
            if interrupted && let Ok(answer) = &answer {
                check_outcome(answer)?;
            }
            records.published(restore)?;
            progress(
                "Exchange finished. Start RustHost and check app status for activation".to_owned(),
                None,
            );
        }
    }
    answer
}

/// Run before setup, plugin services, listeners or application activation,
/// under the same instance lock as the server. Never replay a restore.
pub async fn recover(data: &Path, settings: &Path, config: Config) -> Result<bool> {
    let records = Records::new(data);
    let Some(restore) = records.restore()? else {
        return Ok(false);
    };
    let env = Environment {
        data_dir: data.to_owned(),
        settings_path: settings.to_owned(),
        config: Arc::new(config),
        ingress: None,
        run_services: false,
    };
    check_restore(&env, &restore, None)?;
    if exchanging(data)? {
        let engine = blocking(move || Engine::open(env)).await?;
        let request = CallRequest {
            operation: RECOVER
                .parse()
                .map_err(failed("Invalid Backup operation"))?,
            args: serde_json::json!({}),
            inputs: Vec::new(),
            out: None,
        };
        let entry = engine.installed(request.operation.plugin())?;
        check_restore(&engine.environment, &restore, Some(&entry.record.digest))?;
        engine.start_enabled();
        let answer = engine
            .call(request, Arc::new(|_, _| {}), CancellationToken::new())
            .await;
        engine.shutdown(Duration::from_secs(10)).await;
        check_outcome(&answer?)?;
        if exchanging(data)? {
            return Err(refuse(
                code::UNAVAILABLE,
                "Backup did not settle the restore journal",
            ));
        }
        records.published(restore)?;
    }
    Ok(true)
}
