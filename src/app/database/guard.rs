//! What SQL of an application may touch.
//!
//! `SQLite` asks while it prepares a statement, also for every table that a
//! view or trigger inside it uses. So the reserved tables stay out of reach
//! indirectly as well.

use std::sync::atomic::{AtomicBool, Ordering};

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

/// Every table, index, view and trigger of core starts with this.
pub const RESERVED: &str = "_rusthost_";

/// Pragmas that only describe the application's own tables, and the one that
/// moves foreign key checks to the end of the transaction.
const PRAGMAS: [&str; 7] = [
    "table_info",
    "table_xinfo",
    "index_list",
    "index_info",
    "index_xinfo",
    "foreign_key_list",
    "defer_foreign_keys",
];

/// Functions that reach outside the database.
const FUNCTIONS: [&str; 5] = [
    "load_extension",
    "fts3_tokenizer",
    "readfile",
    "writefile",
    "edit",
];

/// Whether the connection currently runs SQL of the application.
#[derive(Default)]
pub struct Guard {
    is_guest: AtomicBool,
    /// A table was created or altered. Neither its new name nor the tables it
    /// refers to are told, so the result has to be checked.
    altered: AtomicBool,
}

impl Guard {
    pub fn enter(&self) {
        self.altered.store(false, Ordering::SeqCst);
        self.is_guest.store(true, Ordering::SeqCst);
    }

    /// Returns whether a table was created or altered since [`Self::enter`].
    pub fn leave(&self) -> bool {
        self.is_guest.store(false, Ordering::SeqCst);
        self.altered.load(Ordering::SeqCst)
    }

    pub fn check(&self, context: &AuthContext<'_>) -> Authorization {
        if !self.is_guest.load(Ordering::SeqCst) {
            return Authorization::Allow;
        }
        if matches!(
            context.action,
            AuthAction::AlterTable {
                database_name: _,
                table_name: _
            } | AuthAction::CreateTable { table_name: _ }
        ) {
            self.altered.store(true, Ordering::SeqCst);
        }
        if is_allowed(&context.action) {
            Authorization::Allow
        } else {
            Authorization::Deny
        }
    }
}

pub fn is_reserved(name: &str) -> bool {
    name.get(..RESERVED.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(RESERVED))
}

fn is_allowed(action: &AuthAction<'_>) -> bool {
    let known =
        |names: &[&str], name: &str| names.iter().any(|known| known.eq_ignore_ascii_case(name));
    let free = |names: &[&str]| !names.iter().any(|name| is_reserved(name));
    match action {
        AuthAction::Select | AuthAction::Recursive => true,
        AuthAction::CreateIndex {
            index_name: name,
            table_name,
        }
        | AuthAction::DropIndex {
            index_name: name,
            table_name,
        }
        | AuthAction::CreateTrigger {
            trigger_name: name,
            table_name,
        }
        | AuthAction::DropTrigger {
            trigger_name: name,
            table_name,
        } => free(&[name, table_name]),
        AuthAction::CreateTable { table_name: name }
        | AuthAction::DropTable { table_name: name }
        | AuthAction::CreateView { view_name: name }
        | AuthAction::DropView { view_name: name }
        | AuthAction::Insert { table_name: name }
        | AuthAction::Delete { table_name: name }
        | AuthAction::Analyze { table_name: name }
        | AuthAction::Reindex { index_name: name }
        | AuthAction::Read {
            table_name: name,
            column_name: _,
        }
        | AuthAction::Update {
            table_name: name,
            column_name: _,
        }
        | AuthAction::AlterTable {
            database_name: _,
            table_name: name,
        } => free(&[name]),
        // Full-text search needs no extension and stays inside the file.
        AuthAction::CreateVtable {
            table_name,
            module_name,
        }
        | AuthAction::DropVtable {
            table_name,
            module_name,
        } => free(&[table_name]) && known(&["fts5"], module_name),
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } => known(&PRAGMAS, pragma_name) && pragma_value.is_none_or(|value| free(&[value])),
        AuthAction::Function { function_name } => !known(&FUNCTIONS, function_name),
        // Temporary tables hide those of core with the same name, are not in the
        // quota, and stay for the next visitor.
        // Attach and detach would reach other files. Transactions belong to
        // the host, which has to know when one ends.
        _ => false,
    }
}
