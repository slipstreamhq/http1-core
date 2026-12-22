//! RFC 9110 IMF-fixdate HTTP `Date` parser.

/// Parses an RFC 9110 IMF-fixdate HTTP `Date` header
/// (`"Sun, 06 Nov 1994 08:49:37 GMT"`) into Unix epoch seconds using Howard
/// Hinnant's exact civil-to-days formula.
#[must_use]
pub fn parse_http_date_unix_secs(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    // Format: "Day, DD Mon YYYY HH:MM:SS GMT"
    let (_, rest) = trimmed.split_once(',')?;
    let mut parts = rest.split_ascii_whitespace();
    let day_str = parts.next()?;
    let mon_str = parts.next()?;
    let year_str = parts.next()?;
    let time_str = parts.next()?;
    let tz_str = parts.next()?;
    if parts.next().is_some() || !tz_str.eq_ignore_ascii_case("GMT") {
        return None;
    }

    if !day_str.bytes().all(|b| b.is_ascii_digit())
        || !year_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let day: u32 = day_str.parse().ok()?;
    let month: u32 = match mon_str {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = year_str.parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=31).contains(&day) {
        return None;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day > max_day {
        return None;
    }

    let mut tparts = time_str.split(':');
    let h_str = tparts.next()?;
    let m_str = tparts.next()?;
    let s_str = tparts.next()?;
    if tparts.next().is_some()
        || h_str.is_empty()
        || m_str.is_empty()
        || s_str.is_empty()
        || !h_str.bytes().all(|b| b.is_ascii_digit())
        || !m_str.bytes().all(|b| b.is_ascii_digit())
        || !s_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let hour: u64 = h_str.parse().ok()?;
    let min: u64 = m_str.parse().ok()?;
    let sec: u64 = s_str.parse().ok()?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let sec = sec.min(59);

    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 {
        u64::from(month - 3)
    } else {
        u64::from(month + 9)
    };
    let doy = (153 * mp + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3_600 + min * 60 + sec)
}
