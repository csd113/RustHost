use super::{settings, site};
use crate::{
    host::{config::Config, runtime::status::RuntimeState},
    management::diagnostics::site::{collect, favicon_label},
    test_support::TestSite,
};

const SIZE: (u16, u16) = (100, 60);

/// Detects a redraw that reads the disk again. Drawing runs many times a
/// second, so only an explicit refresh may look at the site folder.
#[test]
fn redrawing_shows_the_collected_report_until_a_refresh() -> std::io::Result<()> {
    let dir = TestSite::new()?;
    dir.write("index.html", "hello")?;
    dir.write("favicon.ico", "icon")?;
    let config = Config::default();
    let status = RuntimeState::default().snapshot();
    let mut site_page = site::SitePage::default();
    site_page.set_report(collect(&config, &status, dir.data_dir()));
    let mut settings_page = settings::SettingsPage {
        favicon: Some(favicon_label(&config, dir.data_dir())),
        ..settings::SettingsPage::default()
    };
    let mut draw = |site_page: &mut site::SitePage| {
        (
            site::render(site_page, SIZE),
            settings::render(&mut settings_page, &config, &status, dir.data_dir(), SIZE),
        )
    };

    let before = draw(&mut site_page);
    std::fs::remove_dir_all(dir.path(""))?;
    assert_eq!(draw(&mut site_page), before);

    site_page.set_report(collect(&config, &status, dir.data_dir()));
    assert_ne!(draw(&mut site_page).0, before.0);
    assert_ne!(
        favicon_label(&config, dir.data_dir()),
        settings_page.favicon.unwrap_or_default()
    );
    Ok(())
}
