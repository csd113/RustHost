//! Postboard uses only the application API supplied by `RustHost`.

use rusthost_fixture_bindings::bindings;

mod application;

use application::App;
bindings::export!(App with_types_in bindings);
