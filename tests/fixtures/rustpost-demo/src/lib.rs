//! Postboard uses only the application API supplied by `RustHost`.

mod bindings {
    wit_bindgen::generate!({
        world: "app-with-tasks",
        path: "../../../wit",
        pub_export_macro: true,
    });
}

mod application;

use application::App;
bindings::export!(App with_types_in bindings);
