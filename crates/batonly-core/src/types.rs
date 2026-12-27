//! Scalar types shared by Batonly documents ([`docs/protocol/README.md` §
//! Conventions](../../../docs/protocol/README.md#conventions) and
//! `schemas/common.schema.json`).
//!
//! Every type here validates on construction and on deserialisation, and
//! serialises back to exactly the string it was parsed from, so a document
//! round-trips byte for byte.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

/// Why a scalar value was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TypeError {
    /// Not a device ID: base64url without padding of a 32-byte Ed25519 key.
    #[error("invalid device ID {0:?}")]
    DeviceId(String),
    /// Not a lowercase hyphenated `UUIDv7`.
    #[error("invalid UUIDv7 {0:?}")]
    Uuid7(String),
    /// Not a slug (`^[a-z0-9][a-z0-9_-]{{0,63}}$`).
    #[error("invalid slug {0:?}")]
    Slug(String),
    /// Not an RFC 3339 UTC timestamp with `Z` and whole seconds or milliseconds.
    #[error("invalid timestamp {0:?}")]
    Timestamp(String),
    /// Not a non-negative decimal USD string with at most 12 fractional digits.
    #[error("invalid USD amount {0:?}")]
    Usd(String),
    /// Not a compute mode of a grant (1, 2 or 3).
    #[error("invalid compute mode {0}")]
    Mode(u64),
}

/// Encode bytes as base64url without padding (RFC 4648 §5).
#[must_use]
pub fn b64u_encode(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode base64url without padding. Rejects padding and non-canonical
/// trailing bits.
///
/// # Errors
///
/// Returns the decoder's error when `s` is not canonical base64url.
pub fn b64u_decode(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD.decode(s)
}

macro_rules! string_newtype {
    ($name:ident) => {
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl TryFrom<String> for $name {
            type Error = TypeError;
            fn try_from(s: String) -> Result<Self, TypeError> {
                s.parse()
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.as_str().to_owned()
            }
        }
    };
}

/// A device ID: base64url (no padding) of a raw 32-byte Ed25519 public key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DeviceId(String);

impl DeviceId {
    /// The ID as its 43-character string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The raw 32-byte public key.
    ///
    /// # Panics
    ///
    /// Never: the ID was validated on construction.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        let bytes = b64u_decode(&self.0).expect("validated on construction");
        bytes.try_into().expect("validated on construction")
    }

    /// The Ed25519 verifying key.
    ///
    /// # Errors
    ///
    /// Returns [`TypeError::DeviceId`] when the 32 bytes are not a valid
    /// curve point.
    pub fn verifying_key(&self) -> Result<VerifyingKey, TypeError> {
        VerifyingKey::from_bytes(&self.to_bytes()).map_err(|_| TypeError::DeviceId(self.0.clone()))
    }

    /// The device ID of a verifying key.
    #[must_use]
    pub fn from_verifying_key(key: &VerifyingKey) -> Self {
        Self(b64u_encode(key.to_bytes()))
    }
}

impl FromStr for DeviceId {
    type Err = TypeError;
    fn from_str(s: &str) -> Result<Self, TypeError> {
        match b64u_decode(s) {
            Ok(bytes) if s.len() == 43 && bytes.len() == 32 => Ok(Self(s.to_owned())),
            _ => Err(TypeError::DeviceId(s.to_owned())),
        }
    }
}
string_newtype!(DeviceId);

/// A `UUIDv7` string, lowercase and hyphenated (grant, record and message IDs).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Uuid7(String);

impl Uuid7 {
    /// The UUID as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Uuid7 {
    type Err = TypeError;
    fn from_str(s: &str) -> Result<Self, TypeError> {
        // ^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$
        let b = s.as_bytes();
        let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
        let ok = b.len() == 36
            && b.iter().enumerate().all(|(i, &c)| match i {
                8 | 13 | 18 | 23 => c == b'-',
                14 => c == b'7',
                19 => matches!(c, b'8' | b'9' | b'a' | b'b'),
                _ => hex(c),
            });
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(TypeError::Uuid7(s.to_owned()))
        }
    }
}
string_newtype!(Uuid7);

/// A slug (`^[a-z0-9][a-z0-9_-]{0,63}$`), used for agent IDs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Slug(String);

impl Slug {
    /// The slug as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Slug {
    type Err = TypeError;
    fn from_str(s: &str) -> Result<Self, TypeError> {
        let b = s.as_bytes();
        let first = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        let ok = !b.is_empty()
            && b.len() <= 64
            && first(b[0])
            && b[1..].iter().all(|&c| first(c) || c == b'_' || c == b'-');
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(TypeError::Slug(s.to_owned()))
        }
    }
}
string_newtype!(Slug);

/// Whether Windows reads `name` as a device, not a file or folder: `CON`,
/// `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM0` to `COM9` and `LPT0`
/// to `LPT9` (and their superscript-digit forms), in any case and with any
/// extension (`con.json` is the console too). For the names B's connector
/// makes into paths (agent IDs, skill names), so a setup made elsewhere
/// does not break on Windows.
///
/// Only spaces are trimmed off the stem's end, as Windows itself strips
/// them (`con .txt`); the client's `results::is_device_name` trims all
/// whitespace. Both agree on every name the slug rules allow.
#[must_use]
pub fn is_windows_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
        .is_some_and(|d| {
            let mut c = d.chars();
            matches!(
                (c.next(), c.next()),
                (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
            )
        })
}

/// An RFC 3339 UTC timestamp with a `Z` suffix and whole seconds or
/// milliseconds, as Batonly documents use.
///
/// Comparison is by instant. Serialisation keeps the precision it was parsed
/// with, so `2026-11-12T14:05:00Z` round-trips unchanged.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Timestamp {
    unix_ms: i64,
    with_millis: bool,
}

impl Timestamp {
    /// A timestamp at whole seconds since the Unix epoch.
    #[must_use]
    pub fn from_unix_seconds(secs: i64) -> Self {
        Self {
            unix_ms: secs * 1000,
            with_millis: false,
        }
    }

    /// A timestamp at milliseconds since the Unix epoch. Written with
    /// milliseconds only when they are not zero.
    #[must_use]
    pub fn from_unix_millis(ms: i64) -> Self {
        Self {
            unix_ms: ms,
            with_millis: ms.rem_euclid(1000) != 0,
        }
    }

    /// The current time from the system clock, in whole milliseconds.
    #[must_use]
    pub fn now() -> Self {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        Self::from_unix_millis(ms)
    }

    /// Milliseconds since the Unix epoch.
    #[must_use]
    pub fn unix_millis(self) -> i64 {
        self.unix_ms
    }

    /// This timestamp plus `secs` seconds, keeping its precision. A sum
    /// past what an `i64` of milliseconds holds stops at that end.
    #[must_use]
    pub fn plus_seconds(self, secs: i64) -> Self {
        Self {
            unix_ms: self.unix_ms.saturating_add(secs.saturating_mul(1000)),
            with_millis: self.with_millis,
        }
    }

    /// Whether this time can be written in the wire format and read back:
    /// its year is 0000 to 9999 (a later year prints with five digits,
    /// which no parser of the format accepts).
    #[must_use]
    pub fn is_writable(self) -> bool {
        (Self::YEAR_0_MS..Self::YEAR_10000_MS).contains(&self.unix_ms)
    }

    /// 0000-01-01T00:00:00Z.
    const YEAR_0_MS: i64 = -62_167_219_200_000;
    /// 10000-01-01T00:00:00Z.
    const YEAR_10000_MS: i64 = 253_402_300_800_000;
}

impl PartialEq for Timestamp {
    fn eq(&self, other: &Self) -> bool {
        self.unix_ms == other.unix_ms
    }
}
impl Eq for Timestamp {}
impl PartialOrd for Timestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Timestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.unix_ms.cmp(&other.unix_ms)
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of a day count since 1970-01-01.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl FromStr for Timestamp {
    type Err = TypeError;
    #[allow(clippy::many_single_char_names)] // date fields
    fn from_str(s: &str) -> Result<Self, TypeError> {
        let err = || TypeError::Timestamp(s.to_owned());
        let b = s.as_bytes();
        // YYYY-MM-DDTHH:MM:SSZ (20) or YYYY-MM-DDTHH:MM:SS.mmmZ (24)
        let with_millis = match b.len() {
            20 => false,
            24 => true,
            _ => return Err(err()),
        };
        let num = |r: std::ops::Range<usize>| -> Result<i64, TypeError> {
            let part = &b[r];
            if part.iter().all(u8::is_ascii_digit) {
                Ok(part.iter().fold(0, |n, &c| n * 10 + i64::from(c - b'0')))
            } else {
                Err(err())
            }
        };
        let seps = b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[16] == b':';
        let tail = if with_millis {
            b[19] == b'.' && b[23] == b'Z'
        } else {
            b[19] == b'Z'
        };
        if !seps || !tail {
            return Err(err());
        }
        let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
        let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
        let ms = if with_millis { num(20..23)? } else { 0 };
        if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 {
            return Err(err());
        }
        // The schema pattern allows no leap second (`[0-5][0-9]`).
        if sec > 59 {
            return Err(err());
        }
        let days = days_from_civil(y, mo, d);
        let unix_ms = ((days * 24 + h) * 60 + mi) * 60_000 + sec * 1000 + ms;
        Ok(Self {
            unix_ms,
            with_millis,
        })
    }
}

impl fmt::Display for Timestamp {
    #[allow(clippy::many_single_char_names)] // date fields
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.unix_ms.div_euclid(86_400_000);
        let rem = self.unix_ms.rem_euclid(86_400_000);
        let (y, m, d) = civil_from_days(days);
        let (h, mi, s, ms) = (
            rem / 3_600_000,
            rem / 60_000 % 60,
            rem / 1000 % 60,
            rem % 1000,
        );
        write!(f, "{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}")?;
        if self.with_millis {
            write!(f, ".{ms:03}")?;
        }
        f.write_str("Z")
    }
}

impl TryFrom<String> for Timestamp {
    type Error = TypeError;
    fn try_from(s: String) -> Result<Self, TypeError> {
        s.parse()
    }
}

impl From<Timestamp> for String {
    fn from(t: Timestamp) -> String {
        t.to_string()
    }
}

/// A non-negative USD amount as a decimal string (`"0.0068778"`), never a
/// JSON float. Comparison is by value; serialisation keeps the original
/// string, so `"2.00"` stays `"2.00"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Usd {
    text: String,
    /// Value in units of 10^-12 USD.
    pico: u128,
}

impl Usd {
    /// The smallest Mode 2 key `limit` A mints, in units of 10^-12 USD: one
    /// micro-dollar (a smaller one would reach the provider as 0, #142). A
    /// spend cap below it admits no Mode 2 task.
    pub const MIN_KEY_LIMIT_PICO: u128 = 1_000_000;

    /// The amount as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The amount in units of 10^-12 USD.
    #[must_use]
    pub fn picodollars(&self) -> u128 {
        self.pico
    }
}

impl FromStr for Usd {
    type Err = TypeError;
    fn from_str(s: &str) -> Result<Self, TypeError> {
        // ^(0|[1-9][0-9]{0,8})(\.[0-9]{1,12})?$
        let err = || TypeError::Usd(s.to_owned());
        let (int, frac) = match s.split_once('.') {
            Some((i, f)) => (i, Some(f)),
            None => (s, None),
        };
        let digits = |p: &str| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit());
        if !digits(int) || int.len() > 9 || (int.len() > 1 && int.starts_with('0')) {
            return Err(err());
        }
        let mut pico: u128 = int.parse::<u128>().map_err(|_| err())? * 1_000_000_000_000;
        if let Some(f) = frac {
            if !digits(f) || f.len() > 12 {
                return Err(err());
            }
            let scale = 10u128.pow(u32::try_from(12 - f.len()).expect("at most 12"));
            pico += f.parse::<u128>().map_err(|_| err())? * scale;
        }
        Ok(Self {
            text: s.to_owned(),
            pico,
        })
    }
}

impl fmt::Display for Usd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl PartialEq for Usd {
    fn eq(&self, other: &Self) -> bool {
        self.pico == other.pico
    }
}
impl Eq for Usd {}
impl PartialOrd for Usd {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Usd {
    fn cmp(&self, other: &Self) -> Ordering {
        self.pico.cmp(&other.pico)
    }
}

impl TryFrom<String> for Usd {
    type Error = TypeError;
    fn try_from(s: String) -> Result<Self, TypeError> {
        s.parse()
    }
}

impl From<Usd> for String {
    fn from(v: Usd) -> String {
        v.text
    }
}

/// A compute mode a grant can allow. Closed enum: mode 4 is not modelled and
/// any other number is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub enum Mode {
    /// Mode 1: B hosts reasoning, tools and token spend.
    BHosts = 1,
    /// Mode 2: A pays for tokens through B's capped proxy.
    APaysTokens = 2,
    /// Mode 3: A hosts execution (reserved in v1).
    AHostsExecution = 3,
}

impl Mode {
    /// The mode number on the wire.
    #[must_use]
    pub fn number(self) -> u64 {
        self as u64
    }
}

impl TryFrom<u64> for Mode {
    type Error = TypeError;
    fn try_from(n: u64) -> Result<Self, TypeError> {
        match n {
            1 => Ok(Self::BHosts),
            2 => Ok(Self::APaysTokens),
            3 => Ok(Self::AHostsExecution),
            _ => Err(TypeError::Mode(n)),
        }
    }
}

impl From<Mode> for u64 {
    fn from(m: Mode) -> u64 {
        m.number()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_accepts_example_and_rejects_bad() {
        let id: DeviceId = "_BgVrUQAQABSoFL7u3fE4uRoh1nd585rFQanIXZMFt4"
            .parse()
            .unwrap();
        assert_eq!(id.to_bytes().len(), 32);
        assert!(id.verifying_key().is_ok());
        // 42 chars, padding, non-canonical last char
        assert!(
            "_BgVrUQAQABSoFL7u3fE4uRoh1nd585rFQanIXZMFt"
                .parse::<DeviceId>()
                .is_err()
        );
        assert!(
            "_BgVrUQAQABSoFL7u3fE4uRoh1nd585rFQanIXZMFt4="
                .parse::<DeviceId>()
                .is_err()
        );
        assert!(
            "_BgVrUQAQABSoFL7u3fE4uRoh1nd585rFQanIXZMFt5"
                .parse::<DeviceId>()
                .is_err()
        );
    }

    #[test]
    fn uuid7_pattern() {
        assert!(
            "019a7a3e-4000-7000-8000-000000000001"
                .parse::<Uuid7>()
                .is_ok()
        );
        assert!(
            "019a7a3e-4000-4000-8000-000000000001"
                .parse::<Uuid7>()
                .is_err()
        );
        assert!(
            "019A7A3E-4000-7000-8000-000000000001"
                .parse::<Uuid7>()
                .is_err()
        );
        assert!(
            "019a7a3e-4000-7000-c000-000000000001"
                .parse::<Uuid7>()
                .is_err()
        );
    }

    #[test]
    fn slug_pattern() {
        assert!("research".parse::<Slug>().is_ok());
        assert!("a_b-9".parse::<Slug>().is_ok());
        assert!("-a".parse::<Slug>().is_err());
        assert!("Research".parse::<Slug>().is_err());
        assert!("a".repeat(65).parse::<Slug>().is_err());
        assert!("a".repeat(64).parse::<Slug>().is_ok());
    }

    #[test]
    fn windows_device_names() {
        for d in [
            "con",
            "CON",
            "prn",
            "aux",
            "nul",
            "Nul",
            "com1",
            "COM9",
            "lpt0",
            "lpt3",
            "con.json",
            "nul.txt",
            "aux.tar.gz",
            "con ",
            "conin$",
            "CONOUT$",
            "com\u{b9}",
            "lpt\u{b3}",
        ] {
            assert!(is_windows_device_name(d), "{d}");
        }
        for ok in [
            "research",
            "console",
            "con1",
            "com",
            "com10",
            "lpt",
            "lptx",
            "nul-x",
            "auxiliary",
            "xcon",
            "c.on",
            "",
        ] {
            assert!(!is_windows_device_name(ok), "{ok}");
        }
    }

    #[test]
    fn timestamp_round_trips_and_orders() {
        for s in [
            "2026-11-12T14:05:00Z",
            "2027-02-12T00:00:00Z",
            "2024-02-29T23:59:59.123Z",
        ] {
            let t: Timestamp = s.parse().unwrap();
            assert_eq!(t.to_string(), s);
        }
        let a: Timestamp = "1970-01-01T00:00:01Z".parse().unwrap();
        assert_eq!(a.unix_millis(), 1000);
        let b: Timestamp = "1970-01-01T00:00:01.000Z".parse().unwrap();
        assert_eq!(a, b);
        assert!(a < "1970-01-01T00:00:01.001Z".parse().unwrap());
        assert_eq!(
            Timestamp::from_unix_seconds(1_794_492_300).to_string(),
            "2026-11-12T14:05:00Z"
        );
        for bad in [
            "2026-11-12T14:05:00+00:00",
            "2026-11-12 14:05:00Z",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-11-12T24:00:00Z",
            "2026-11-12T14:05:60Z",
            "2026-11-12T14:05:00.1Z",
            "2026-11-12t14:05:00Z",
        ] {
            assert!(bad.parse::<Timestamp>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_time_is_writable_only_in_the_years_the_format_holds() {
        let last: Timestamp = "9999-12-31T23:59:59.999Z".parse().unwrap();
        assert!(last.is_writable());
        let first: Timestamp = "0000-01-01T00:00:00Z".parse().unwrap();
        assert!(first.is_writable());
        // One millisecond either side prints as text the parser refuses.
        for t in [
            Timestamp::from_unix_millis(last.unix_millis() + 1),
            Timestamp::from_unix_millis(first.unix_millis() - 1),
            Timestamp::now().plus_seconds(3_000_000 * 86_400),
            Timestamp::now().plus_seconds(i64::MAX),
        ] {
            assert!(!t.is_writable());
            assert!(t.to_string().parse::<Timestamp>().is_err());
        }
    }

    #[test]
    fn usd_values() {
        let a: Usd = "2.00".parse().unwrap();
        let b: Usd = "2".parse().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.as_str(), "2.00");
        assert!("0.50".parse::<Usd>().unwrap() < a);
        assert_eq!("0.000000000001".parse::<Usd>().unwrap().picodollars(), 1);
        assert_eq!(
            "999999999.999999999999"
                .parse::<Usd>()
                .unwrap()
                .picodollars(),
            999_999_999_999_999_999_999
        );
        for bad in [
            "",
            "01",
            "1.",
            ".5",
            "-1",
            "1e3",
            "1.0000000000001",
            "1234567890",
            "1,5",
        ] {
            assert!(bad.parse::<Usd>().is_err(), "{bad}");
        }
    }

    #[test]
    fn mode_is_closed() {
        assert_eq!(
            serde_json::from_str::<Mode>("2").unwrap(),
            Mode::APaysTokens
        );
        assert!(serde_json::from_str::<Mode>("4").is_err());
        assert!(serde_json::from_str::<Mode>("0").is_err());
        assert!(serde_json::from_str::<Mode>("2.0").is_err());
        assert_eq!(serde_json::to_string(&Mode::BHosts).unwrap(), "1");
    }
}
