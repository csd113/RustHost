use super::{ArgError, parse_args_from};
use std::{ffi::OsString, os::unix::ffi::OsStringExt as _};

#[test]
fn rejects_non_utf8_paths_before_startup() {
    let args = [OsString::from("--data-dir"), OsString::from_vec(vec![0xff])];
    assert!(matches!(
        parse_args_from(args.into_iter()),
        Err(ArgError::InvalidValue(_))
    ));
}
