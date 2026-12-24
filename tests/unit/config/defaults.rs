use super::{super::Config, DEFAULT_SETTINGS};

/// Detects a generated file that differs from the built-in defaults, or that
/// still offers settings `RustHost` no longer has.
#[test]
fn generated_settings_match_the_defaults() -> Result<(), toml::de::Error> {
    assert_eq!(
        toml::from_str::<Config>(DEFAULT_SETTINGS)?,
        Config::default()
    );
    Ok(())
}
