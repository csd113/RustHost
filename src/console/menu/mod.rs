pub mod diagnostics;
pub use crate::diagnostics::doctor;
pub mod help;
pub mod network;
mod pages;
mod render;
pub mod settings;
pub mod site;
mod state;
pub mod tor;

pub use doctor::{DoctorContext, DoctorLiveState, DoctorReport, run_fast_doctor};
pub use pages::Page;
pub use render::render;
pub use state::{DiagnosticsPageState, MenuOpenTarget, MenuState};
