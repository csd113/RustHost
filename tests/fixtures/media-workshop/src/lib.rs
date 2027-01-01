//! Portable component for the media integration fixture.

use rusthost_fixture_bindings::bindings;

mod workshop;

use workshop::App;
bindings::export!(App with_types_in bindings);
