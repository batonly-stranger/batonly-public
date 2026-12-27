//! Money as integer picodollars (10^-12 USD), never floats
//! ([usage.md § Usage record](../../../docs/protocol/usage.md#usage-record):
//! "implementations add it as decimals, never as floats").

use batonly_core::types::Usd;

/// Picodollars per dollar.
pub const PICO_PER_USD: u128 = 1_000_000_000_000;

/// Parse a non-negative decimal number, as OpenRouter writes prices
/// (`"0.00000015"`) and `usage.cost` (a JSON number such as `0.0024` or
/// `1.5e-7`), into picodollars. Digits beyond 10^-12 are rounded **up**, so
/// a metered cost is never under-counted.
///
/// Returns `None` for negative, non-finite, malformed or absurdly large input.
#[must_use]
pub fn parse_pico_ceil(text: &str) -> Option<u128> {
    let s = text.trim();
    let (mantissa, exp) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], s[i + 1..].parse::<i32>().ok()?),
        None => (s, 0),
    };
    let mantissa = mantissa.strip_prefix('+').unwrap_or(mantissa);
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if (int.is_empty() && frac.is_empty())
        || !int.bytes().all(|c| c.is_ascii_digit())
        || !frac.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    // value = digits × 10^(exp − frac.len()); in pico: × 10^12.
    let digits = format!("{int}{frac}");
    let digits = digits.trim_start_matches('0');
    let shift = i64::from(exp) - i64::try_from(frac.len()).ok()? + 12;
    if digits.is_empty() {
        return Some(0);
    }
    if shift >= 0 {
        let shift = u32::try_from(shift).ok()?;
        if digits.len() + shift as usize > 30 {
            return None;
        }
        let n: u128 = digits.parse().ok()?;
        n.checked_mul(10u128.checked_pow(shift)?)
    } else {
        let cut = usize::try_from(-shift).ok()?;
        if cut >= digits.len() {
            // Strictly between 0 and 1 picodollar: round up.
            return Some(1);
        }
        let (keep, dropped) = digits.split_at(digits.len() - cut);
        if keep.len() > 30 {
            return None;
        }
        let n: u128 = keep.parse().ok()?;
        Some(n + u128::from(dropped.bytes().any(|c| c != b'0')))
    }
}

/// Format picodollars as the spec's decimal string: no trailing zeros, at
/// most 12 fractional digits (`"0.036653"`, `"0"`, `"2"`).
#[must_use]
pub fn format_pico(pico: u128) -> String {
    let int = pico / PICO_PER_USD;
    let frac = pico % PICO_PER_USD;
    if frac == 0 {
        return int.to_string();
    }
    let frac = format!("{frac:012}");
    format!("{int}.{}", frac.trim_end_matches('0'))
}

/// Picodollars as a [`Usd`]. Amounts of a billion dollars or more do not fit
/// the schema and saturate to `999999999.999999999999`.
///
/// # Panics
///
/// Never: [`format_pico`] always writes a schema-valid amount.
#[must_use]
pub fn usd(pico: u128) -> Usd {
    let max = 1_000_000_000 * PICO_PER_USD - 1;
    format_pico(pico.min(max))
        .parse()
        .expect("format_pico writes a schema-valid amount")
}

/// `$0.50`-style text for human messages (rounded to cents, up).
#[must_use]
pub fn dollars_for_humans(pico: u128) -> String {
    let cents = pico.div_ceil(PICO_PER_USD / 100);
    format!("${}.{:02}", cents / 100, cents % 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prices_and_costs() {
        assert_eq!(parse_pico_ceil("0.00000015"), Some(150_000));
        assert_eq!(parse_pico_ceil("0.0000006"), Some(600_000));
        assert_eq!(parse_pico_ceil("0.0024"), Some(2_400_000_000));
        assert_eq!(parse_pico_ceil("1.5e-7"), Some(150_000));
        assert_eq!(parse_pico_ceil("2E-5"), Some(20_000_000));
        assert_eq!(parse_pico_ceil("1e0"), Some(PICO_PER_USD));
        assert_eq!(parse_pico_ceil("0"), Some(0));
        assert_eq!(parse_pico_ceil("0.0"), Some(0));
        assert_eq!(parse_pico_ceil("12"), Some(12 * PICO_PER_USD));
        // Below a picodollar rounds up.
        assert_eq!(parse_pico_ceil("1e-13"), Some(1));
        assert_eq!(parse_pico_ceil("0.0000000000011"), Some(2));
        assert_eq!(parse_pico_ceil("0.0000000000010"), Some(1));
        // Exponent edge cases.
        assert_eq!(parse_pico_ceil("1e+5"), Some(100_000 * PICO_PER_USD));
        assert_eq!(parse_pico_ceil("1e-2147483648"), Some(1));
        assert_eq!(parse_pico_ceil("0e99999"), Some(0));
        assert_eq!(parse_pico_ceil("1e2147483647"), None);
        assert_eq!(parse_pico_ceil("1e9999999999"), None);
        assert_eq!(parse_pico_ceil("1e99999"), None);
        assert_eq!(parse_pico_ceil("1e300"), None);
        assert_eq!(parse_pico_ceil(&"9".repeat(40)), None);
        for bad in [
            "", "-1", "abc", "1.2.3", "1e", "NaN", "inf", "-0.5", ".", "1e+", "e5",
        ] {
            assert_eq!(parse_pico_ceil(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn formats() {
        assert_eq!(format_pico(0), "0");
        assert_eq!(format_pico(36_653_000_000), "0.036653");
        assert_eq!(format_pico(2 * PICO_PER_USD), "2");
        assert_eq!(format_pico(1), "0.000000000001");
        assert_eq!(usd(500_000_000_000).as_str(), "0.5");
        assert_eq!(dollars_for_humans(500_000_000_000), "$0.50");
        assert_eq!(dollars_for_humans(1), "$0.01");
    }

    #[test]
    fn round_trips_through_usd() {
        for p in [0u128, 1, 999, 123_456_789_012, 5 * PICO_PER_USD + 7] {
            assert_eq!(usd(p).picodollars(), p);
        }
    }
}
