use super::{UNIX_EPOCH, http_date};
use std::time::Duration;

#[test]
fn omits_dates_outside_the_http_formatter_range() {
    assert_eq!(
        http_date(UNIX_EPOCH).as_deref(),
        Some("Thu, 01 Jan 1970 00:00:00 GMT")
    );
    if let Some(earlier) = UNIX_EPOCH.checked_sub(Duration::from_secs(1)) {
        assert_eq!(http_date(earlier), None);
    }
    if let Some(later) = UNIX_EPOCH.checked_add(Duration::from_hours(70_389_528)) {
        assert_eq!(http_date(later), None);
    }
}
