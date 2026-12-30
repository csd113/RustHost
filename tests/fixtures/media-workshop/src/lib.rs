//! Portable component for the media integration fixture.

mod bindings {
    wit_bindgen::generate!({
        world: "app-with-tasks",
        path: "../../../wit",
        pub_export_macro: true,
    });
}

mod workshop;

use workshop::App;
bindings::export!(App with_types_in bindings);
