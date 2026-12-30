//! `RustHost` plugin playground.

mod bindings {
    wit_bindgen::generate!({
        world: "app-with-tasks",
        path: "../../wit",
        pub_export_macro: true,
    });
}

mod playground;

use playground::App;
bindings::export!(App with_types_in bindings);
