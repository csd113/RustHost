//! Generated component ABI shared by the four Wasm test guests.

pub mod bindings {
    wit_bindgen::generate!({
        world: "app-with-tasks",
        path: "../../../wit",
        pub_export_macro: true,
    });
}
