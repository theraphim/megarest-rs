//! HTTP `Range` parsing (including suffix `bytes=-N`) and UTC RFC 3339 formatting.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeOutcome {
    IgnoreServeFull,
    Partial { start: u64, end_inclusive: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeError {
    BadRequest(&'static str),
    NotSatisfiable { size: u64 },
}

/// Parses a single `bytes=...` HTTP `Range` header strictly per RFC 9110.
///
/// Multi-range specifications and unknown range units return [`RangeOutcome::IgnoreServeFull`].
pub fn parse_single_byte_range(header: &str, size: u64) -> Result<RangeOutcome, RangeError> {
    let Some((unit, spec)) = trim_ascii_ows(header).split_once('=') else {
        return Err(RangeError::BadRequest("malformed Range header"));
    };
    if !trim_ascii_ows(unit).eq_ignore_ascii_case("bytes") {
        return Ok(RangeOutcome::IgnoreServeFull);
    }
    let spec = trim_ascii_ows(spec);
    if spec.is_empty() {
        return Err(RangeError::BadRequest("empty byte range specification"));
    }
    if spec.contains(',') {
        return Ok(RangeOutcome::IgnoreServeFull);
    }
    let Some((start_raw, end_raw)) = spec.split_once('-') else {
        return Err(RangeError::BadRequest("byte range missing '-'"));
    };
    let start_s = trim_ascii_ows(start_raw);
    let end_s = trim_ascii_ows(end_raw);

    if start_s.is_empty() {
        if end_s.is_empty() {
            return Err(RangeError::BadRequest("empty suffix byte range"));
        }
        let suffix_len: u64 = end_s
            .parse()
            .map_err(|_| RangeError::BadRequest("invalid suffix length in Range"))?;
        if size == 0 || suffix_len == 0 {
            return Err(RangeError::NotSatisfiable { size });
        }
        let start = size.saturating_sub(suffix_len);
        return Ok(RangeOutcome::Partial {
            start,
            end_inclusive: size - 1,
        });
    }

    let start: u64 = start_s
        .parse()
        .map_err(|_| RangeError::BadRequest("invalid range start offset"))?;
    if end_s.is_empty() {
        if start >= size {
            return Err(RangeError::NotSatisfiable { size });
        }
        return Ok(RangeOutcome::Partial {
            start,
            end_inclusive: size - 1,
        });
    }

    let mut end: u64 = end_s
        .parse()
        .map_err(|_| RangeError::BadRequest("invalid range end offset"))?;
    if start > end {
        return Err(RangeError::BadRequest("range start exceeds range end"));
    }
    if start >= size {
        return Err(RangeError::NotSatisfiable { size });
    }
    if end >= size {
        end = size - 1;
    }
    Ok(RangeOutcome::Partial {
        start,
        end_inclusive: end,
    })
}

#[inline]
pub fn trim_ascii_ows(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'))
}

#[inline]
pub fn mtime_ns_to_secs(mtime_ns: i64) -> u64 {
    if mtime_ns <= 0 {
        0
    } else {
        (mtime_ns as u64) / 1_000_000_000
    }
}

/// Howard Hinnant UTC civil-from-days RFC 3339 timestamp formatting.
pub fn format_rfc3339_ns(mtime_ns: i64) -> String {
    let secs_total = mtime_ns_to_secs(mtime_ns) as i64;
    let nanos = if mtime_ns <= 0 {
        0u32
    } else {
        (mtime_ns as u64 % 1_000_000_000) as u32
    };
    let days = secs_total.div_euclid(86_400);
    let sod = secs_total.rem_euclid(86_400);
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    if nanos == 0 {
        format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
    } else {
        format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{nanos:09}Z")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_range_parsing_and_rfc3339() {
        assert_eq!(
            parse_single_byte_range("bytes=0-3", 16).unwrap(),
            RangeOutcome::Partial {
                start: 0,
                end_inclusive: 3
            }
        );
        assert_eq!(
            parse_single_byte_range("bytes=10-999", 16).unwrap(),
            RangeOutcome::Partial {
                start: 10,
                end_inclusive: 15
            }
        );
        assert_eq!(
            parse_single_byte_range("bytes=8-", 16).unwrap(),
            RangeOutcome::Partial {
                start: 8,
                end_inclusive: 15
            }
        );
        assert_eq!(
            parse_single_byte_range("bytes=-4", 16).unwrap(),
            RangeOutcome::Partial {
                start: 12,
                end_inclusive: 15
            }
        );
        assert_eq!(
            parse_single_byte_range("bytes=0-0", 0).unwrap_err(),
            RangeError::NotSatisfiable { size: 0 }
        );
        assert_eq!(
            parse_single_byte_range("bytes=16-", 16).unwrap_err(),
            RangeError::NotSatisfiable { size: 16 }
        );
        assert!(matches!(
            parse_single_byte_range("bytes=9-3", 16),
            Err(RangeError::BadRequest(_))
        ));
        assert_eq!(format_rfc3339_ns(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_rfc3339_ns(1_700_000_000_000_000_000),
            "2023-11-14T22:13:20Z"
        );
    }
}
