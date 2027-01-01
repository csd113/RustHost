use super::Viewport;

/// Detects a page whose controls scroll out of a small window, a colored line
/// counted wider than it looks, and scrolling past the end.
#[test]
fn the_footer_stays_visible_at_every_offset() {
    let body = "one\n\x1b[31mabcdefgh\x1b[0m\ntwo\nthree";
    let mut view = Viewport::default();
    let rows = |frame: &str| frame.split("\r\n").map(str::to_owned).collect::<Vec<_>>();
    assert_eq!(
        rows(&view.compose(body, "foot", (4, 4))),
        ["one", "\x1b[31mabcd\x1b[0m", "\x1b[31mefgh\x1b[0m", "foot"]
    );
    for _ in 0..50 {
        view.down();
    }
    assert_eq!(
        rows(&view.compose(body, "foot", (4, 4))),
        ["two", "thre", "e", "foot"]
    );
    // The offset was corrected to the real end, so one step up is visible.
    view.up();
    assert_eq!(
        rows(&view.compose(body, "foot", (4, 4)))
            .first()
            .map(String::as_str),
        Some("\x1b[31mefgh\x1b[0m")
    );
    // Both the colored line above the selection and the footer wrap.
    assert_eq!(
        rows(&view.compose_selected(body, "foottext", (4, 3), Some(2))),
        ["two", "foot", "text"]
    );
}
