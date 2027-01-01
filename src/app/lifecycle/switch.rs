//! Replacing what runs: the steps from a checked application to a running one,
//! and back after a failure or a crash.
//!
//! Replacing `runtime/app/deployment.toml` is the commit point. Everything
//! before it can be undone, also at the next start. Nothing after it is: if the
//! cleanup fails, the journal stays, and whatever would change the record is
//! refused until the cleanup has worked. See [`Records::save`].
//!
//! [`Records::save`]: crate::app::record::Records::save

use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use rusthost_package::app::AppFolder;

use super::{
    activate::{Host, Ready},
    site_folder::{self, Places},
};
use crate::app::{
    App, Mode, Parts, Started,
    data::AppData,
    database::{self, Link, migrations, snapshot},
    limits::AppLimit,
    record::{Approved, DataStep, DatabaseStep, Deployment, Journal, OldCode, SiteStep, State},
    views::SetAside,
};
use crate::{
    host::config::package::Effective,
    platform::storage::{files, free_space, layout, private_dir::restrict_to_owner},
    plugins::{
        endpoint::random_name,
        failure::{CONFLICT, CallError, Result, code, failed, refuse},
        installation::install::{Phase, blocking},
        plugin::lock,
        remove_dir,
    },
};

/// How long open requests may finish before a changed application replaces the
/// running one. Provisional.
pub(super) const DRAIN: Duration = Duration::from_secs(5);

impl Host {
    fn runtime(&self) -> PathBuf {
        layout::app_runtime(self.data_dir())
    }

    fn rollback(&self) -> PathBuf {
        self.runtime().join("rollback")
    }

    /// Call `work` with the folders that code moves between.
    fn with_places<T>(&self, work: impl FnOnce(&Places<'_>) -> T) -> T {
        work(&Places {
            site: &self.site_root(),
            runtime: &self.runtime(),
        })
    }

    /// Replace whatever runs, and return the operator's files that were in the
    /// old code. After a failure, an application whose code was replaced runs
    /// as before; another one is unavailable.
    pub(super) async fn switch(
        self: &Arc<Self>,
        ready: Ready,
        phase: Phase,
    ) -> Result<Option<SetAside>> {
        let name = format!("{} {}", ready.approved.id, ready.approved.version);
        phase(
            format!("Draining requests and jobs before starting {name}"),
            None,
        );
        self.close_for_change().await?;
        phase(format!("Restarting {name}"), None);
        let host = Arc::clone(self);
        let is_replaced = ready.staged.is_some();
        let approved = ready.approved.clone();
        let report = Arc::clone(&phase);
        let started = blocking(move || {
            // Retain the stage through both activation and rollback so
            // cleanup finishes on this worker before we report the outcome.
            let staging = ready.staged.as_ref().map(|item| Arc::clone(&item.folder));
            let started = host.start(ready, &report);
            if let Some(folder) = staging.and_then(Arc::into_inner)
                && let Err(error) = folder.remove()
            {
                log::warn!("The application stage could not be deleted: {error}");
            }
            started.inspect_err(|error| {
                if !is_replaced {
                    host.fail(error, Some(approved));
                }
            })
        });
        let ((app, waiting), aside) = match started.await {
            Err(error) if is_replaced => {
                phase(format!("Restoring service after {name} failed"), None);
                return Err(self.resume_previous(error).await);
            }
            started => started?,
        };
        if self.is_stopping.load(Ordering::SeqCst) {
            // The next start of RustHost starts it again.
            app.stop(Duration::ZERO).await;
            return Ok(aside);
        }
        *lock(&self.problem) = None;
        self.gate.send_replace(Mode::Active(Arc::clone(&app)));
        if self.engine.environment.run_services {
            app.run(waiting);
        }
        phase(format!("{name} activated"), Some(1.0));
        log::info!("The application is active");
        Ok(aside)
    }

    /// After a failed replacement: serve what was there before.
    pub(super) async fn resume_previous(self: &Arc<Self>, mut error: CallError) -> CallError {
        log::error!("The change of the application failed: {}", error.message);
        let outcome = if !matches!(self.records.journal(), Ok(None)) {
            // An uncertain commit or failed rollback must not start either
            // deployment until recovery can establish which record is final.
            let outcome = "Recovery is incomplete. The application is offline. Check the log before restarting";
            *lock(&self.problem) = Some(format!("{}. {outcome}", error.message));
            outcome
        } else if self.records.is_static() {
            self.gate.send_replace(Mode::Static);
            "The site is unchanged"
        } else {
            // Not another replacement, so this does not go on forever.
            match Box::pin(self.start_approved()).await {
                Ok(()) => "The previous version is running again",
                Err(problem) => {
                    self.fail(&problem, None);
                    "The previous version couldn’t restart. Check the application status"
                }
            }
        };
        error.message = format!("{}. {outcome}", error.message.trim_end_matches('.'));
        error
    }

    pub(super) async fn close_for_change(&self) -> Result<()> {
        if self.close(DRAIN).await {
            return Ok(());
        }
        let error = refuse(
            code::UNAVAILABLE,
            "Application work did not stop cleanly. Nothing was changed. Restart RustHost before retrying",
        );
        self.fail(&error, None);
        Err(error)
    }

    /// Refuse visitors and stop the application, if one runs.
    pub(super) async fn close(&self, patience: Duration) -> bool {
        let before = self.gate.send_replace(Mode::Closed);
        if let Mode::Active(app) = before
            && !app.stop(patience).await
        {
            self.drain_failed.store(true, Ordering::SeqCst);
        }
        !self.drain_failed.load(Ordering::SeqCst)
    }

    /// Remember that it does not run. The next start tries again with what was
    /// `approved` now, or before.
    pub(super) fn fail(&self, error: &CallError, approved: Option<Approved>) {
        log::error!("The application is unavailable: {}", error.message);
        *lock(&self.problem) = Some(error.message.clone());
        self.gate.send_replace(Mode::Closed);
        let save = || {
            if let Some(journal) = self.records.journal()? {
                // Recovery needs the original record intact, including its
                // state. Failure to validate is never a new commit point.
                if !self.records.is_committed(&journal)? {
                    return Ok(());
                }
                if journal.site.is_none() {
                    self.finish(&journal)?;
                }
            }
            let app = match approved {
                Some(app) => Some(app),
                None => self.records.load()?.and_then(|deployment| deployment.app),
            };
            let Some(app) = app else {
                return Ok(());
            };
            self.records.save(&Deployment {
                state: State::Unavailable,
                app: Some(app),
            })
        };
        let saved: Result<()> = save();
        if let Err(error) = saved {
            log::error!("{}", error.message);
        }
    }

    /// From a checked application to a running one. Blocking.
    fn start(&self, ready: Ready, phase: &Phase) -> Result<(Started, Option<SetAside>)> {
        // An undo that failed left the only copy of the data in the rollback
        // folder, which the next steps would replace. A completed change whose
        // cleanup fails does not keep its application from running.
        self.settle()?;
        let mut approved = ready.approved.clone();
        approved.schema = u32::try_from(ready.folder.migrations.len()).unwrap_or(u32::MAX);
        let new = Deployment {
            state: State::Active,
            app: Some(approved),
        };
        let mut journal = None;
        let result = self.change(ready, &new, &mut journal, phase);
        let Some(journal) = journal else {
            let started = result?;
            // A damaged record is replaced as well.
            if !matches!(self.records.load(), Ok(Some(found)) if found == new) {
                self.records.save(&new)?;
            }
            return Ok((started, None));
        };
        let result = result.and_then(|started| {
            phase("Committing the deployment".to_owned(), None);
            if let Err(error) = self.commit(&journal) {
                if let Ok(database) = started.0.database() {
                    database.close();
                }
                return Err(error);
            }
            Ok(started)
        });
        match result {
            Ok(started) => Ok((started, self.finish_or_warn(&journal))),
            Err(error) => {
                phase("Rolling back the application and its data".to_owned(), None);
                Err(self.undo_after(error, &journal))
            }
        }
    }

    /// Make the change in `journal` final. After an error it is not, or nobody
    /// can tell: see [`Self::undo`].
    fn commit(&self, journal: &Journal) -> Result<()> {
        self.records.commit(journal).or_else(|error| {
            // It can be in place, although the system could not promise that it
            // lasts. Undoing the rest would contradict it.
            if matches!(self.records.is_committed(journal), Ok(true)) {
                Ok(())
            } else {
                Err(error)
            }
        })
    }

    /// Everything before the commit point. `journal` is set as soon as something
    /// has to be undone after a failure.
    fn change(
        &self,
        ready: Ready,
        new: &Deployment,
        journal: &mut Option<Journal>,
        phase: &Phase,
    ) -> Result<Started> {
        let Ready {
            mut folder,
            approved: _,
            owner,
            mut site,
            values,
            program,
            staged,
        } = ready;
        let approved = new
            .app
            .clone()
            .ok_or_else(|| refuse(code::INTERNAL, "there is nothing to start"))?;
        // Compilation and draining the old guest take time. Recheck the
        // recipients and any new signed deployment before touching its data.
        let required = self.check_approval(&folder, &approved)?;
        if staged.is_some()
            && let Some(key) = approved.publisher()
        {
            self.engine.sources()?.check_signer(&approved.id, key)?;
        }
        let data = self.data(&approved.id);
        data.recheck(owner.as_ref())?;
        let (mut link, database) = if program.is_some() {
            prepare_database(&data, &values, &folder, &approved)?
        } else {
            (None, None)
        };
        if database.is_some() || staged.is_some() {
            if staged.is_none() {
                // Not active in between, so that a crash cannot look like success.
                self.records.save(&Deployment {
                    state: State::Unavailable,
                    app: new.app.clone(),
                })?;
            }
            let entry = Journal {
                before: self.records.load()?,
                data: Some(DataStep {
                    id: approved.id.clone(),
                    owner: data.owner()?,
                    database,
                }),
                site: staged.as_ref().map(|staged| staged.step.clone()),
                new: Some(new.clone()),
            };
            if entry.before.is_none() && program.is_none() {
                // No handler opened the retained database above. Check it
                // again before committing to its adoption.
                self.new_migrations(&folder, &data)?;
            }
            self.begin(&entry)?;
            *journal = Some(entry);
        }
        let claimed = data.claim(owner.as_ref(), &approved.version, approved.publisher())?;
        if let Some(step) = journal
            .as_ref()
            .and_then(|entry| entry.data.as_ref())
            .and_then(|data| data.database.as_ref())
        {
            phase(
                "Preparing the database and applying migrations".to_owned(),
                None,
            );
            link = Some(self.migrate(&data, &values, &folder, &approved, step)?);
        }
        if let Some(staged) = &staged {
            self.with_places(|places| places.replace(&staged.code, &staged.step))
                .map_err(failed("The site folder could not be replaced"))?;
            folder = folder.moved_to(&self.site_root());
            site = self.snapshot_site(&folder)?;
        }
        data.recheck(Some(&claimed))?;
        let name = format!("{} {}", approved.id, approved.version);
        phase(format!("Checking startup health of {name}"), None);
        if let Some(program) = &program {
            check_startup(program, &values, &folder)?;
        }
        if staged.is_some()
            && self.engine.environment.run_services
            && let Some(plugin) = required.iter().find(|plugin| !plugin.available())
        {
            return Err(refuse(
                code::UNAVAILABLE,
                format!("required plugin {} is unavailable", plugin.id),
            ));
        }
        let parts = Parts {
            approved,
            required,
            folder,
            site,
            values,
            plugins: Arc::clone(&self.engine),
            handler: program.zip(link),
        };
        App::start(parts, &data.folder)
    }

    /// The journal already identifies the closed database. Check both it
    /// and the effective grant before running any application SQL.
    fn migrate(
        &self,
        data: &AppData,
        values: &Effective<AppLimit>,
        folder: &AppFolder,
        approved: &Approved,
        step: &DatabaseStep,
    ) -> Result<Link> {
        if let DatabaseStep::Migrate(expected) = step {
            snapshot::take(&data.folder, &self.rollback(), expected).map_err(failed(
                "The database could not be copied before its migration",
            ))?;
        }
        let mut open = open_database(data, values)?;
        let pending = migrations::pending(&open, &folder.migrations).map_err(unusable)?;
        approved.check_migrations(pending.len())?;
        if !pending.is_empty() {
            migrations::apply(&mut open, pending).map_err(unusable)?;
        }
        Ok(open)
    }

    /// Prepare the rollback folder and write the journal.
    fn begin(&self, journal: &Journal) -> Result<()> {
        if let Some(step) = &journal.site {
            step.original
                .verify(&self.site_root())
                .map_err(failed("The site folder changed after the preview"))?;
        }
        if self.records.journal()?.is_some() {
            return Err(refuse(
                CONFLICT,
                "files from the last change could not be moved from runtime/app/rollback \
                 to runtime/app/removed. Check the log for details",
            ));
        }
        let rollback = self.rollback();
        files::check_dir(&rollback)
            .and_then(|exists| {
                if exists {
                    // Never clear an unrecognized or partially restored backup.
                    let receipt = rollback.join(crate::app::record::RECEIPT);
                    if std::fs::read_dir(&rollback)?
                        .all(|entry| entry.is_ok_and(|e| e.path() == receipt))
                    {
                        files::remove(&receipt)?;
                    }
                    std::fs::remove_dir(&rollback)?;
                }
                files::create_dir_all(&rollback)
            })
            .and_then(|()| restrict_to_owner(&rollback))
            .map_err(failed("The rollback folder could not be prepared"))?;
        self.records.save_journal(journal)
    }

    /// Whether the database of `id` can be used with these migrations. Nothing
    /// is changed. Returns how many of them are new.
    ///
    /// # Errors
    /// Fails for a newer or different database, and if there is no room for the
    /// copy that a migration needs.
    pub(super) fn check_database(&self, folder: &AppFolder, data: &AppData) -> Result<usize> {
        if folder.module.is_none() {
            return Ok(0);
        }
        self.new_migrations(folder, data)
    }

    /// Like [`Self::check_database`], also for a version without a handler.
    pub(super) fn new_migrations(&self, folder: &AppFolder, data: &AppData) -> Result<usize> {
        let exists = database::file(&data.folder)
            .try_exists()
            .map_err(failed("The database could not be found"))?;
        if !exists {
            return Ok(folder.migrations.len());
        }
        let link = database::open_writer(&data.folder, AppLimit::MaxDatabase.default())?;
        let count = migrations::pending(&link, &folder.migrations)
            .map_err(unusable)?
            .len();
        drop(link);
        if count > 0 {
            self.check_space(&data.folder)?;
        }
        Ok(count)
    }

    /// Whether the copy of the database for the rollback has room. It can still
    /// fail if the disk is not known, or fills up meanwhile.
    fn check_space(&self, folder: &Path) -> Result<()> {
        let needed = std::fs::metadata(database::file(folder))
            .map_err(failed("The database could not be read"))?
            .len();
        self.check_room(needed, "a migration first copies the database, which needs")
    }

    /// Whether `needed` bytes fit on the disk of `runtime/`.
    pub(super) fn check_room(&self, needed: u64, what: &str) -> Result<()> {
        const MIB: u64 = 1024 * 1024;
        let runtime = self.runtime();
        // The folder may not exist yet.
        let folder = runtime.ancestors().find(|folder| folder.is_dir());
        match folder.and_then(free_space::available) {
            Some(free) if free < needed => Err(refuse(
                code::LIMIT_EXCEEDED,
                format!(
                    "{what} {} MiB, but the disk has only {} MiB free; nothing was changed",
                    needed.div_ceil(MIB),
                    free / MIB
                ),
            )),
            _ => Ok(()),
        }
    }

    fn preflight(&self, journal: &Journal, committed: bool) -> Result<()> {
        if self.records.journal()?.as_ref() != Some(journal) {
            return Err(refuse(
                code::UNAVAILABLE,
                "the application journal changed during recovery",
            ));
        }
        let rollback = self.rollback();
        let next = journal.new.as_ref().and_then(|new| new.app.as_ref());
        let fail = "files of the application journal could not be moved safely";
        let has_snapshot = journal
            .data
            .as_ref()
            .is_some_and(|data| matches!(data.database, Some(DatabaseStep::Migrate(_))));
        self.with_places(|places| places.check_rollback(journal.site.is_some(), has_snapshot))
            .map_err(failed(fail))?;
        let mut swap_started = false;
        if let Some(step) = &journal.site {
            swap_started = self
                .with_places(|places| places.preflight(step, &OldCode::of(next), committed))
                .map_err(failed(fail))?;
            if !committed && let Some(dropped) = &step.dropped {
                let location = self
                    .with_places(|places| places.drop_location(dropped))
                    .map_err(failed(fail))?;
                let package = rusthost_package::app::AppPackage::open(
                    &location,
                    &self.limits(),
                    &mut rusthost_package::container::Work::unwatched(),
                )
                .map_err(failed(fail))?;
                if next
                    .and_then(|app| app.package.as_ref())
                    .is_none_or(|expected| package.digest() != expected.digest)
                {
                    return Err(refuse(
                        CONFLICT,
                        "the dropped package no longer matches its journal",
                    ));
                }
            }
        }
        if let Some(step) = &journal.data {
            let data = self.data(&step.id);
            files::check_dir(&self.data_dir().join("app-data")).map_err(failed(fail))?;
            files::check_dir(&data.folder).map_err(failed(fail))?;
            let next = next.ok_or_else(|| refuse(code::UNAVAILABLE, "missing journal identity"))?;
            let prior = journal
                .before
                .as_ref()
                .and_then(|record| record.app.as_ref());
            data.check_restore(
                step.owner.as_deref(),
                prior.unwrap_or(next).publisher(),
                next,
            )?;
            snapshot::preflight(
                &data.folder,
                &rollback,
                step.database.as_ref(),
                swap_started,
                committed,
            )
            .map_err(failed(fail))?;
        }
        Ok(())
    }

    /// The change is recorded, so what could undo it can go. The operator's own
    /// files are moved first. After an error or a crash, this can be repeated:
    /// it goes on with the files that are left.
    fn finish(&self, journal: &Journal) -> Result<Option<SetAside>> {
        self.preflight(journal, true)?;
        let aside = if let Some(step) = &journal.site {
            self.with_places(|places| places.set_aside(step))
                .map_err(|error| {
                    refuse(
                        code::UNAVAILABLE,
                        format!(
                            "the change is complete, but your files could not be moved from \
                             runtime/app/rollback to runtime/app/removed: {error}. Further \
                             changes are blocked until RustHost can read and move these files"
                        ),
                    )
                })?
        } else {
            None
        };
        self.retire(journal)?;
        Ok(aside)
    }

    // Move the rollback folder into staging while the journal can still
    // identify it. Startup retries deletion after the journal is gone.
    fn retire(&self, journal: &Journal) -> Result<()> {
        let retired = self.records.retired(journal)?;
        site_folder::private_folder(&self.runtime().join("staging"))
            .and_then(|()| site_folder::rename(&self.rollback(), &retired))
            .map_err(failed("The rollback folder could not be retired"))?;
        self.records.clear_journal()?;
        if let Err(error) = remove_dir(&retired) {
            log::warn!("The retired rollback copy could not be deleted: {error}");
        }
        Ok(())
    }

    fn finish_or_warn(&self, journal: &Journal) -> Option<SetAside> {
        self.finish(journal).unwrap_or_else(|error| {
            log::error!("{}", error.message);
            None
        })
    }

    /// Undo the change that failed with `error`, and say where files of the
    /// operator are now.
    fn undo_after(&self, mut error: CallError, journal: &Journal) -> CallError {
        match self.undo(journal) {
            Err(problem) => refuse(
                code::UNAVAILABLE,
                format!("{}. Rollback failed: {}", error.message, problem.message),
            ),
            Ok(None) => error,
            Ok(Some(aside)) => {
                error.message = format!(
                    "{}; files that were added or changed by hand are now in {}",
                    error.message, aside.folder
                );
                error
            }
        }
    }

    /// Bring back the database and the code from before a change. What the
    /// operator put into the new code is kept, but not in the site.
    ///
    /// # Errors
    /// Fails for a change that was committed, and if the record does not tell.
    /// The journal then stays for the next attempt, and also if files of the
    /// operator cannot be kept.
    fn undo(&self, journal: &Journal) -> Result<Option<SetAside>> {
        if self.records.is_committed(journal)? {
            return Err(refuse(
                code::INTERNAL,
                "a completed change of the application cannot be undone",
            ));
        }
        self.preflight(journal, false)?;
        if let Some(step) = &journal.data {
            let data = self.data(&step.id);
            if let Some(database) = &step.database {
                snapshot::restore(&data.folder, &self.rollback(), database)
                    .map_err(failed("The previous database could not be restored"))?;
            }
            // Code that was not replaced still wants this folder.
            if journal.site.is_some() && data.folder.is_dir() {
                data.restore_owner(step.owner.as_deref())?;
            }
        }
        let aside = if let Some(step) = &journal.site {
            let new = OldCode::of(journal.new.as_ref().and_then(|new| new.app.as_ref()));
            self.with_places(|places| places.restore(step, &new))
                .map_err(failed("The previous site folder could not be restored"))?;
            self.with_places(|places| places.set_aside_new(step, &new))
                .map_err(|error| {
                    refuse(
                        code::UNAVAILABLE,
                        format!(
                            "RustHost undid an interrupted change, but your files could not be moved \
                             from runtime/app/rollback to runtime/app/removed: {error}. The site \
                             stays offline until RustHost can read and move these files"
                        ),
                    )
                })?
        } else {
            None
        };
        self.retire(journal)?;
        Ok(aside)
    }

    /// Complete or undo what a crash interrupted. Returns why the cleanup of a
    /// completed change failed again, which an application can live with.
    pub(super) fn settle(&self) -> Result<Option<CallError>> {
        if self.records.restore()?.is_some() {
            return Err(refuse(
                CONFLICT,
                "Restore pending. Start RustHost to check activation",
            ));
        }
        let Some(journal) = self.records.journal()? else {
            return Ok(None);
        };
        let rollback = self.rollback();
        if !files::check_dir(&rollback).map_err(failed("Cannot inspect rollback"))? {
            // Records::journal verified the receipt. Repeat normal preflight
            // and cleanup, including preservation of operator edits.
            site_folder::rename(&self.records.retired(&journal)?, &rollback)
                .map_err(failed("The interrupted cleanup could not be resumed"))?;
        }
        if self.records.is_committed(&journal)? {
            if let Err(error) = self.finish(&journal) {
                log::error!("{}", error.message);
                return Ok(Some(error));
            }
        } else {
            log::warn!("An interrupted change of the application is undone");
            let restored = self.undo(&journal);
            let target = journal
                .new
                .as_ref()
                .and_then(|record| record.app.as_ref())
                .map_or_else(
                    || "application removal".to_owned(),
                    |app| format!("{} {}", app.id, app.version),
                );
            let outcome = restored.as_ref().map_or_else(
                |problem| format!("Rollback failed: {}", problem.message),
                |_| "Recovered the previous deployment".to_owned(),
            );
            self.engine
                .history
                .add(&format!("Interrupted change to {target}. {outcome}"));
            restored?;
        }
        if self.records.is_static() {
            // Closed until now, because the journal said that something is left.
            *lock(&self.problem) = None;
            self.gate.send_replace(Mode::Static);
        }
        Ok(None)
    }

    /// Like [`Self::settle`], for whatever changes the record afterwards.
    ///
    /// # Errors
    /// Fails as long as anything of the last change is left.
    pub(super) fn recover(&self) -> Result<()> {
        self.settle()?.map_or(Ok(()), Err)
    }

    /// Take the code of `app` out of `site/` and put the placeholder there. The
    /// application is stopped. Blocking.
    pub(super) fn remove_code(&self, app: &Approved) -> Result<Option<SetAside>> {
        self.recover()?;
        let staging = self.staging_folder()?;
        let code = staging.path().join("site");
        site_folder::check_movable(&self.site_root(), staging.path())
            .map_err(|problem| refuse(code::UNAVAILABLE, problem))?;
        site_folder::create_placeholder(&code)
            .map_err(failed("The placeholder page could not be written"))?;
        let step = site_step(Some(app), &self.site_root())?;
        let journal = Journal {
            before: self.records.load()?,
            data: None,
            site: Some(step.clone()),
            new: None,
        };
        self.begin(&journal)?;
        let removed = self
            .with_places(|places| places.replace(&code, &step))
            .map_err(failed("The site folder could not be replaced"))
            .and_then(|()| self.commit(&journal));
        match removed {
            Ok(()) => self.finish(&journal),
            Err(error) => Err(self.undo_after(error, &journal)),
        }
    }
}

/// How the old code in `site/` will be treated when it is replaced.
pub(super) fn site_step(before: Option<&Approved>, site: &Path) -> Result<SiteStep> {
    let name = random_name(4).map_err(failed("The change could not be named"))?;
    let app = SiteStep::prefix(before);
    Ok(SiteStep {
        original: files::DirectoryId::read(site).map_err(failed("The site folder is unsafe"))?,
        old: OldCode::of(before),
        aside: format!("{app}-{name}"),
        dropped: None,
    })
}

/// Complete the sandboxed call on the transaction's blocking thread, before
/// opening files or recovering any queued jobs.
fn check_startup(
    program: &crate::app::Program,
    values: &Effective<AppLimit>,
    folder: &AppFolder,
) -> Result<()> {
    let check = program.check_startup(
        crate::app::budget(values),
        folder.manifest.readiness.as_deref(),
    );
    tokio::runtime::Handle::current()
        .block_on(check)
        .map_err(|failure| unusable(format!("application readiness failed: {failure}")))
}

fn unusable(problem: String) -> CallError {
    refuse(code::UNAVAILABLE, problem)
}

/// Keep the connection only if no snapshot is necessary.
fn prepare_database(
    data: &AppData,
    values: &Effective<AppLimit>,
    folder: &AppFolder,
    approved: &Approved,
) -> Result<(Option<Link>, Option<DatabaseStep>)> {
    if !database::file(&data.folder)
        .try_exists()
        .map_err(failed("The database could not be found"))?
    {
        approved.check_migrations(folder.migrations.len())?;
        return Ok((None, Some(DatabaseStep::Create)));
    }
    let open = open_database(data, values)?;
    let pending = migrations::pending(&open, &folder.migrations).map_err(unusable)?;
    approved.check_migrations(pending.len())?;
    if pending.is_empty() {
        return Ok((Some(open), None));
    }
    drop(open);
    let step =
        snapshot::migration(&data.folder).map_err(failed("The database could not be checked"))?;
    Ok((None, Some(step)))
}

fn open_database(data: &AppData, values: &Effective<AppLimit>) -> Result<Link> {
    database::open_writer(&data.folder, values.limit(AppLimit::MaxDatabase))
}
