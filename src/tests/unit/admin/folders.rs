use std::path::Path;

use serde_json::json;

use super::Folders;

/// Detects a setting that reaches the operator with another value than the
/// saved one, a similar name that is cut, and a message that shows where the
/// data of this computer is.
#[test]
fn messages_lose_folders_and_settings_stay_as_they_are() {
    let folders = Folders::new(
        Path::new("/home/pi/rusthost-data"),
        Some(Path::new("/home/pi")),
    );
    for (text, shown) in [
        (
            "/home/pi/rusthost-data/site: denied",
            "rusthost-data/site: denied",
        ),
        ("cannot open \"/home/pi\".", "cannot open \"~\"."),
        ("in /home/pi. Next", "in ~. Next"),
        ("/home/pi/a and /home/pi/b", "~/a and ~/b"),
        ("/home/pi2/media", "/home/pi2/media"),
        ("/home/pi.old", "/home/pi.old"),
        ("/home/pi/rusthost-data-2", "~/rusthost-data-2"),
        ("/srv/home/pi", "/srv/home/pi"),
    ] {
        let mut value = json!({ "error": [text] });
        folders.hide(&mut value);
        assert_eq!(value, json!({ "error": [shown] }));
    }

    let folders = Folders::new(
        Path::new(r"C:\Users\pi\data"),
        Some(Path::new(r"C:\Users\pi")),
    );
    let mut value = json!([
        r"C:\Users\pi\data\site",
        r"C:\Users\pi\a",
        r"C:\Users\pi2\a"
    ]);
    folders.hide(&mut value);
    assert_eq!(
        value,
        json!([r"rusthost-data\site", r"~\a", r"C:\Users\pi2\a"])
    );

    let folders = Folders::new(Path::new("/home/pi/data"), Some(Path::new("/home/pi")));
    let setting = |problem: &str| {
        json!([{
            "key": "media", "value": "/home/pi/media", "default": "/home/pi2/media",
            "problem": problem,
        }])
    };
    let mut settings = setting("/home/pi/media is missing");
    folders.hide_in_settings(&mut settings);
    assert_eq!(settings, setting("~/media is missing"));
}
