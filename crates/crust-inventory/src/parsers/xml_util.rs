use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use quick_xml::XmlVersion;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesRef, BytesStart};

use crate::error::InventoryError;

/// Extract an attribute value by local name from an XML start/empty tag.
pub(crate) fn attr_value(
    tag: &BytesStart<'_>,
    attr_name: &str,
    format: &'static str,
    path: &Path,
) -> Result<Option<String>, InventoryError> {
    for attr in tag.attributes() {
        let attr = attr.map_err(|err| InventoryError::Parse {
            format,
            path: path.to_path_buf(),
            reason: format!("malformed XML attribute: {err}"),
        })?;
        if attr.key.local_name().as_ref() == attr_name {
            let decoded = attr
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|err| InventoryError::Parse {
                    format,
                    path: path.to_path_buf(),
                    reason: format!("invalid XML attribute value for '{attr_name}': {err}"),
                })?;
            return Ok(Some(decoded.into_owned()));
        }
    }
    Ok(None)
}

/// Extract a required attribute value by local name.
pub(crate) fn required_attr(
    tag: &BytesStart<'_>,
    attr_name: &str,
    element_name: &str,
    format: &'static str,
    path: &Path,
) -> Result<String, InventoryError> {
    attr_value(tag, attr_name, format, path)?.ok_or_else(|| InventoryError::Parse {
        format,
        path: path.to_path_buf(),
        reason: format!("<{element_name}> missing required '{attr_name}' attribute"),
    })
}

/// Trim a text value and return `None` when empty.
pub(crate) fn nonempty_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Parse an XML element's numeric text into `f64`.
pub(crate) fn parse_f64(
    text: &str,
    field: &str,
    format: &'static str,
    path: &Path,
) -> Result<f64, InventoryError> {
    let val = text
        .trim()
        .parse::<f64>()
        .map_err(|err| InventoryError::Parse {
            format,
            path: path.to_path_buf(),
            reason: format!("invalid float in <{field}> ('{text}'): {err}"),
        })?;
    if !val.is_finite() {
        return Err(InventoryError::Parse {
            format,
            path: path.to_path_buf(),
            reason: format!("non-finite float in <{field}> ('{text}')"),
        });
    }
    Ok(val)
}

/// Decode an XML general or character reference (`&amp;`, `&apos;`, `&#252;`, `&#xFC;`, etc.).
pub(crate) fn decode_general_ref(
    entity: &BytesRef<'_>,
    format: &'static str,
    path: &Path,
    out: &mut String,
) -> Result<(), InventoryError> {
    if let Some(ch) = entity
        .resolve_char_ref()
        .map_err(|err| InventoryError::Parse {
            format,
            path: path.to_path_buf(),
            reason: format!(
                "invalid XML character reference '&{};': {err}",
                entity.as_ref()
            ),
        })?
    {
        out.push(ch);
        return Ok(());
    }

    let name = entity.xml10_content();
    if let Some(resolved) = resolve_predefined_entity(&name) {
        out.push_str(resolved);
        return Ok(());
    }

    Err(InventoryError::Parse {
        format,
        path: path.to_path_buf(),
        reason: format!("unrecognized XML entity '&{name};'"),
    })
}

/// Parse an XML element's numeric text into `u32`.
pub(crate) fn parse_u32(
    text: &str,
    field: &str,
    format: &'static str,
    path: &Path,
) -> Result<u32, InventoryError> {
    text.trim()
        .parse::<u32>()
        .map_err(|err| InventoryError::Parse {
            format,
            path: path.to_path_buf(),
            reason: format!("invalid integer in <{field}> ('{text}'): {err}"),
        })
}

/// Parse an XML element's numeric text into `i32`.
pub(crate) fn parse_i32(
    text: &str,
    field: &str,
    format: &'static str,
    path: &Path,
) -> Result<i32, InventoryError> {
    text.trim()
        .parse::<i32>()
        .map_err(|err| InventoryError::Parse {
            format,
            path: path.to_path_buf(),
            reason: format!("invalid integer in <{field}> ('{text}'): {err}"),
        })
}

/// Return `true` when `(year, month, day, hour, min, sec)` is a SEED open-epoch sentinel.
pub(crate) fn is_seed_sentinel_ymd(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> bool {
    year >= 2500 || (year == 2038 && month == 1 && day == 19 && hour == 3 && min == 14 && sec == 7)
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn doy_to_month_day(year: i32, doy: u32) -> Option<(u32, u32)> {
    let max_doy = if is_leap_year(year) { 366 } else { 365 };
    if doy == 0 || doy > max_doy {
        return None;
    }
    let feb = if is_leap_year(year) { 29 } else { 28 };
    let month_days = [31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut rem = doy;
    for (idx, &days) in month_days.iter().enumerate() {
        if rem <= days {
            return Some((idx as u32 + 1, rem));
        }
        rem -= days;
    }
    None
}

fn parse_hms(raw: &str) -> Option<(u32, u32, u32, &str)> {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_suffix('Z').unwrap_or(trimmed);
    let trimmed = match trimmed.find(['+', '-']) {
        Some(pos) => &trimmed[..pos],
        None => trimmed,
    };
    let (hms_part, frac) = match trimmed.split_once('.') {
        Some((h, f)) => (h, f),
        None => (trimmed, ""),
    };
    let mut parts = hms_part.split(':');
    let hour = parts.next()?.parse::<u32>().ok()?;
    let min = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let sec = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    Some((hour, min, sec, frac))
}

/// Split an ISO-8601 time-of-day from its zone designator, returning the UTC offset in seconds.
fn split_tz(time: &str) -> Option<(&str, i64)> {
    if let Some(hms) = time.strip_suffix('Z') {
        return Some((hms, 0));
    }
    let Some(pos) = time.rfind(['+', '-']) else {
        return Some((time, 0));
    };
    let digits: String = time[pos + 1..].chars().filter(|c| *c != ':').collect();
    if digits.len() < 2 || digits.len() > 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hh = digits[..2].parse::<i64>().ok()?;
    let mm = digits
        .get(2..)
        .filter(|m| !m.is_empty())
        .map_or(Some(0), |m| m.parse::<i64>().ok())?;
    let sign = if time.as_bytes()[pos] == b'-' { -1 } else { 1 };
    Some((&time[..pos], sign * (hh * 3600 + mm * 60)))
}

type Instant<'a> = (i32, u32, u32, u32, u32, u32, &'a str, i64);

/// Parse `YYYY-MM-DD[(T| )hh:mm:ss[.f][Z|±hh[:mm]]]`; `None` when it is not a well-formed instant.
fn parse_iso_instant(raw: &str) -> Option<Instant<'_>> {
    let (date, time) = match raw.split_once(['T', ' ']) {
        Some((d, t)) => (d, Some(t)),
        None => (raw, None),
    };
    let mut segs = date.split('-');
    let year = segs.next()?.parse::<i32>().ok()?;
    let month = segs.next()?.parse::<u32>().ok()?;
    let day = segs.next()?.parse::<u32>().ok()?;
    let (hms, offset) = match time {
        Some(t) => split_tz(t.trim())?,
        None => ("", 0),
    };
    let (hour, min, sec, frac) = if hms.is_empty() {
        (0, 0, 0, "")
    } else {
        parse_hms(hms)?
    };
    let valid = segs.next().is_none()
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && min < 60
        && sec <= 60
        && frac.bytes().all(|b| b.is_ascii_digit());
    valid.then_some((year, month, day, hour, min, sec, frac, offset))
}

/// Howard Hinnant's days-from-civil algorithm (days since 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (i64::from(month) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Normalize SEED (`YYYY,DDD[,HH:MM:SS[.ffff]]`) or ISO-8601 timestamps to canonical UTC
/// `YYYY-MM-DDTHH:MM:SS[.f]Z` (offsets applied, trailing fraction zeros trimmed, leap second kept),
/// dropping open-epoch sentinels when `is_end_time` is `true`. Unparseable ISO input is kept as-is.
pub(crate) fn normalize_seed_timestamp(raw: &str, is_end_time: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (mut year, mut month, mut day, mut hour, mut min, mut sec, frac, offset) =
        if let Some((year_str, rest)) = trimmed.split_once(',') {
            let year = year_str.trim().parse::<i32>().ok()?;
            let (doy_str, time_str) = match rest.split_once(',') {
                Some((d, t)) => (d, Some(t)),
                None => (rest, None),
            };
            let doy = doy_str.trim().parse::<u32>().ok()?;
            let (month, day) = doy_to_month_day(year, doy)?;
            let (hour, min, sec, frac) = match time_str {
                Some(t) if !t.trim().is_empty() => parse_hms(t)?,
                _ => (0, 0, 0, ""),
            };
            (year, month, day, hour, min, sec, frac, 0)
        } else {
            match parse_iso_instant(trimmed) {
                Some(instant) => instant,
                None => return Some(trimmed.to_string()),
            }
        };

    if offset != 0 {
        let leap = sec == 60;
        let secs = days_from_civil(year, month, day) * 86_400
            + i64::from(hour * 3_600 + min * 60 + sec.min(59))
            - offset;
        (year, month, day) = civil_from_days(secs.div_euclid(86_400));
        let sod = secs.rem_euclid(86_400) as u32;
        (hour, min, sec) = (sod / 3_600, (sod % 3_600) / 60, sod % 60 + u32::from(leap));
    }
    if is_end_time && is_seed_sentinel_ymd(year, month, day, hour, min, sec) {
        return None;
    }
    let frac = frac.trim_end_matches('0');
    let dot = if frac.is_empty() { "" } else { "." };
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}{dot}{frac}Z"
    ))
}

pub(crate) fn normalize_optional_time(raw: Option<String>, is_end_time: bool) -> Option<String> {
    raw.and_then(|s| normalize_seed_timestamp(&s, is_end_time))
}

/// Derive a fallback FDSN `sourceID` (`FDSN:NN_SSSSS_LL_B_S_SS`) when omitted.
pub(crate) fn derive_channel_source_id(net: &str, sta: &str, loc: &str, cha: &str) -> String {
    let chars: Vec<char> = cha.chars().collect();
    if chars.len() == 3 {
        format!(
            "FDSN:{net}_{sta}_{loc}_{}_{}_{}",
            chars[0], chars[1], chars[2]
        )
    } else {
        format!("FDSN:{net}_{sta}_{loc}_{cha}")
    }
}

/// Copy XML attributes from `src` to `dst`, optionally stripping `xmlns` declarations.
pub(crate) fn copy_attributes_to_tag(
    src: &BytesStart<'_>,
    dst: &mut BytesStart<'_>,
    strip_xmlns: bool,
    format: &'static str,
    path: &Path,
) -> Result<(), InventoryError> {
    for attr in src.attributes() {
        let attr = attr.map_err(|err| InventoryError::Parse {
            format,
            path: path.to_path_buf(),
            reason: format!("malformed XML attribute: {err}"),
        })?;
        let key = attr.key.as_ref();
        if strip_xmlns && (key == "xmlns" || key.starts_with("xmlns:")) {
            continue;
        }
        dst.push_attribute(attr);
    }
    Ok(())
}

/// Howard Hinnant's civil-from-days algorithm relative to 1970-01-01.
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    (year as i32, month as u32, day as u32)
}

/// Format a `SystemTime` as an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_system_time_iso(time: SystemTime) -> Option<String> {
    let secs = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let (year, month, day) = civil_from_days(days);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_timestamp_normalization_and_sentinels() {
        assert_eq!(
            normalize_seed_timestamp("2020,060,12:30:45.2500", false).as_deref(),
            Some("2020-02-29T12:30:45.25Z")
        );
        assert_eq!(
            normalize_seed_timestamp("2021,060", false).as_deref(),
            Some("2021-03-01T00:00:00Z")
        );
        assert_eq!(
            normalize_seed_timestamp("2038,019,03:14:07.0000", true),
            None
        );
        assert_eq!(normalize_seed_timestamp("2038-01-19T03:14:07Z", true), None);
        assert_eq!(
            normalize_seed_timestamp("2500,365,23:59:59.0000", true),
            None
        );
        assert_eq!(
            normalize_seed_timestamp("2038,019,03:14:07.0000", false).as_deref(),
            Some("2038-01-19T03:14:07Z")
        );
        assert_eq!(
            derive_channel_source_id("IU", "ANMO", "00", "BHZ"),
            "FDSN:IU_ANMO_00_B_H_Z"
        );
        assert_eq!(
            derive_channel_source_id("IU", "ANMO", "", "LOG"),
            "FDSN:IU_ANMO__L_O_G"
        );
    }
}
