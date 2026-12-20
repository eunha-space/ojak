//! Reading `xsd:dateTime` literals, as Activity Streams writes them.
//!
//! RFC 3339 requires seconds and a UTC offset; `xsd:dateTime`, and Activity
//! Streams 2.0 after it, does not, and servers send `2024-01-01T10:00Z`. A
//! proof's or a signature's `expires` written that way is as good as one
//! with seconds. This reads them as Fedify does (`normalizeDateTimeLiteral`
//! in `@fedify/vocab-runtime`, Fedify #1339): seconds left out are zero,
//! including before a fraction (`10:00.5Z`), and a time without an offset is
//! in UTC.

use alloc::string::String;
use chrono::{DateTime, FixedOffset};

/// Read an `xsd:dateTime` literal: RFC 3339, or one without seconds or
/// without a UTC offset, which are read as zero seconds and UTC.
///
/// The date and the time may be separated by `T`, `t` or a space, as RFC
/// 3339 allows. `None` when it is not a date and time at all.
#[must_use]
pub fn parse_date_time(text: &str) -> Option<DateTime<FixedOffset>> {
    let text = text.trim();
    let split = text.find(['T', 't', ' '])?;
    let (date, time) = (&text[..split], &text[split + 1..]);
    let mut normal = String::with_capacity(text.len() + 4);
    normal.push_str(date);
    normal.push('T');
    let bytes = time.as_bytes();
    let hours_and_minutes = bytes.len() >= 5
        && bytes[..2].iter().all(u8::is_ascii_digit)
        && bytes[2] == b':'
        && bytes[3..5].iter().all(u8::is_ascii_digit);
    if hours_and_minutes && bytes.get(5) != Some(&b':') {
        normal.push_str(&time[..5]);
        normal.push_str(":00");
        normal.push_str(&time[5..]);
    } else {
        normal.push_str(time);
    }
    if !time.contains(['Z', 'z', '+', '-']) {
        normal.push('Z');
    }
    DateTime::parse_from_rfc3339(&normal).ok()
}

#[cfg(test)]
mod tests {
    use super::parse_date_time;

    fn seconds(text: &str) -> Option<i64> {
        parse_date_time(text).map(|time| time.timestamp())
    }

    // 2024-01-01T10:00:00Z.
    const TEN: i64 = 1_704_103_200;

    #[test]
    fn reads_rfc_3339() {
        assert_eq!(seconds("2024-01-01T10:00:00Z"), Some(TEN));
        assert_eq!(seconds("2024-01-01T19:00:00+09:00"), Some(TEN));
        assert_eq!(seconds("2024-01-01T10:00:00.250Z"), Some(TEN));
        assert_eq!(seconds("2024-01-01t10:00:00z"), Some(TEN));
        assert_eq!(seconds("2024-01-01 10:00:00Z"), Some(TEN));
        assert_eq!(seconds(" 2024-01-01T10:00:00Z "), Some(TEN));
    }

    #[test]
    fn reads_a_time_without_seconds() {
        assert_eq!(seconds("2024-01-01T10:00Z"), Some(TEN));
        assert_eq!(seconds("2024-01-01T19:00+09:00"), Some(TEN));
        assert_eq!(seconds("2024-01-01T05:00-05:00"), Some(TEN));
        let fraction = parse_date_time("2024-01-01T10:00.5Z").expect("a fraction");
        assert_eq!(fraction.timestamp(), TEN);
        assert_eq!(fraction.timestamp_subsec_millis(), 500);
    }

    #[test]
    fn reads_a_time_without_an_offset_as_utc() {
        assert_eq!(seconds("2024-01-01T10:00:00"), Some(TEN));
        assert_eq!(seconds("2024-01-01T10:00"), Some(TEN));
        assert_eq!(seconds("2024-01-01T10:00:00.5"), Some(TEN));
    }

    #[test]
    fn refuses_what_is_not_a_date_and_time() {
        for text in [
            "",
            "2024-01-01",
            "10:00Z",
            "yesterday",
            "2024-01-01T10Z",
            "2024-01-01T1:00Z",
            "2024-01-01T10:00:Z",
            "2024-13-01T10:00Z",
            "2024-01-01T25:00Z",
            "2024-01-01T10:00ZZ",
            "2024-01-01T한국:00Z",
        ] {
            assert_eq!(seconds(text), None, "{text:?}");
        }
    }
}
