//! Local timestamps for display. Keep UTC if the OS cannot supply an offset.

use std::time::SystemTime;

use time::{Date, OffsetDateTime, UtcOffset, ext::SystemTimeExt};

fn to_local(utc: OffsetDateTime) -> OffsetDateTime {
    UtcOffset::local_offset_at(utc)
        .ok()
        .and_then(|offset| utc.checked_to_offset(offset))
        .unwrap_or(utc)
}

pub fn now() -> OffsetDateTime {
    to_local(OffsetDateTime::now_utc())
}

pub fn file_date(modified: SystemTime) -> Option<Date> {
    // File timestamps can predate the epoch or exceed the calendar's range.
    let elapsed = modified.signed_duration_since(SystemTime::UNIX_EPOCH);
    let utc = OffsetDateTime::UNIX_EPOCH.checked_add(elapsed)?;
    // Use the offset at modification time, including any daylight saving change.
    Some(to_local(utc).date())
}
