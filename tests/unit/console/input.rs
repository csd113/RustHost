use super::unix::first_key;
use crate::console::keys::KeyEvent;

/// Detects a key that means something else than before `RustHost` read the
/// terminal itself, bytes of one key that are taken for others, and a key that
/// is decided before all of it has arrived.
#[test]
fn terminal_bytes_become_keys() {
    let read = |mut typed: &[u8]| {
        let mut keys = Vec::new();
        while let Some((key, length)) = first_key(typed) {
            keys.push(key);
            typed = typed.get(length..).unwrap_or_default();
        }
        (keys, typed.to_vec())
    };
    let (up, down) = (KeyEvent::NavigateUp, KeyEvent::NavigateDown);
    let (back, other) = (KeyEvent::Back, KeyEvent::Other);
    for (typed, keys, rest) in [
        (
            &b"qY"[..],
            vec![KeyEvent::Char('q'), KeyEvent::Char('Y')],
            &b""[..],
        ),
        (
            b"\r\x7f\t",
            vec![KeyEvent::OpenSelected, KeyEvent::Erase, other],
            b"",
        ),
        (
            b"\x03\x11",
            vec![KeyEvent::ForceQuit, KeyEvent::Char('q')],
            b"",
        ),
        (b"\x1b", vec![back], b""),
        (b"\x1b\x1b", vec![back], b""),
        (b"\x1b[A\x1bOB\x1b[1;5A", vec![up, down, up], b""),
        (b"\x1b[3~\x1b[[A\x1b[C", vec![other; 3], b""),
        (b"\x1bn", vec![KeyEvent::Char('n')], b""),
        (
            "é€".as_bytes(),
            vec![KeyEvent::Char('é'), KeyEvent::Char('€')],
            b"",
        ),
        (b"\xffa", vec![other, KeyEvent::Char('a')], b""),
        (b"a\xe2\x82", vec![KeyEvent::Char('a')], b"\xe2\x82"),
        (b"\x1b[1;", vec![], b"\x1b[1;"),
        (b"\x1b[1;\x03", vec![other, KeyEvent::ForceQuit], b""),
        (b"\x1bO\x03", vec![other, KeyEvent::ForceQuit], b""),
    ] {
        assert_eq!(read(typed), (keys, rest.to_vec()), "{typed:?}");
    }
}
