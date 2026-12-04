//! UUID parsing, formatting and generation for Rust: canonical, braced,
//! URN and simple (no hyphens) forms, validation, nil and max UUIDs,
//! version/variant introspection, timestamp-based v7 and random v4 with a
//! deterministic xorshift PRNG. Zero dependencies.
//!
//! ```rust,ignore
//! use uuid_guru::{Uuid, Xorshift};
//!
//! let id = Uuid::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
//! assert!(Uuid::validate("{550e8400-e29b-41d4-a716-446655440000}"));
//!
//! let random = Uuid::v4_with(&mut Xorshift::seeded(42));
//! let ordered = Uuid::now_v7();
//! assert_eq!(random.version(), Some(4));
//! assert_eq!(ordered.version(), Some(7));
//! ```

use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

/// The all-zero UUID.
pub const NIL_UUID: Uuid = Uuid([0u8; 16]);

/// The all-ones UUID.
pub const MAX_UUID: Uuid = Uuid([0xffu8; 16]);

/// A 128-bit UUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uuid([u8; 16]);

/// Deterministic xorshift64* generator used for v4/v7 randomness.
#[derive(Debug, Clone)]
pub struct Xorshift {
    state: u64,
}

impl Xorshift {
    /// A generator seeded from the system clock.
    pub fn from_clock() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos() as u64)
            .unwrap_or(0x9E3779B97F4A7C15);
        Xorshift::seeded(nanos | 1)
    }

    /// A generator with an explicit non-zero seed.
    pub fn seeded(seed: u64) -> Self {
        Xorshift {
            state: if seed == 0 { 0x9E3779B97F4A7C15 } else { seed },
        }
    }

    /// The next 64 pseudo-random bits.
    pub fn next_u64(&mut self) -> u64 {
        let mut state = self.state;
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        self.state = state;
        state.wrapping_mul(0x2545F4914F6CDD1D)
    }

    /// Fills a byte slice with pseudo-random bytes.
    pub fn fill_bytes(&mut self, target: &mut [u8]) {
        for chunk in target.chunks_mut(8) {
            let random = self.next_u64().to_be_bytes();
            for (index, slot) in chunk.iter_mut().enumerate() {
                *slot = random[index];
            }
        }
    }
}

impl Default for Xorshift {
    fn default() -> Self {
        Self::from_clock()
    }
}

impl Uuid {
    /// The nil UUID (`00000000-0000-0000-0000-000000000000`).
    pub fn nil() -> Self {
        NIL_UUID
    }

    /// The max UUID (`ffffffff-ffff-ffff-ffff-ffffffffffff`).
    pub fn max() -> Self {
        MAX_UUID
    }

    /// Builds from raw 16 bytes.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Uuid(bytes)
    }

    /// The raw 16 bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Random (version 4) UUID from the provided generator.
    pub fn v4_with(random: &mut Xorshift) -> Self {
        let mut bytes = [0u8; 16];
        random.fill_bytes(&mut bytes);
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Uuid(bytes)
    }

    /// Random (version 4) UUID seeded from the system clock.
    pub fn now_v4() -> Self {
        Uuid::v4_with(&mut Xorshift::from_clock())
    }

    /// Timestamp-ordered (version 7) UUID: 48-bit Unix milliseconds
    /// followed by random bits, from the provided generator.
    pub fn v7_with(milliseconds: u64, random: &mut Xorshift) -> Self {
        let mut bytes = [0u8; 16];
        random.fill_bytes(&mut bytes);
        let clamped = milliseconds & 0xffff_ffff_ffff;
        let timestamp_bytes = clamped.to_be_bytes();
        bytes[0..6].copy_from_slice(&timestamp_bytes[2..8]);
        bytes[6] = (bytes[6] & 0x0f) | 0x70;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Uuid(bytes)
    }

    /// Timestamp-ordered (version 7) UUID at the current time.
    pub fn now_v7() -> Self {
        let milliseconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis() as u64)
            .unwrap_or(0);
        Uuid::v7_with(milliseconds, &mut Xorshift::from_clock())
    }

    /// The version nibble (1-8), if the variant encodes one.
    pub fn version(&self) -> Option<u8> {
        let variant = self.0[8] >> 6;
        match variant {
            0b10 => Some(self.0[6] >> 4),
            _ => None,
        }
    }

    /// The RFC 4122 variant letter: `R` for RFC 4122, `N` for nil/max or
    /// other variants.
    pub fn variant(&self) -> char {
        if self.0[8] >> 6 == 0b10 { 'R' } else { 'N' }
    }

    /// Whether `text` parses as a UUID in any supported form.
    pub fn validate(text: &str) -> bool {
        Uuid::parse(text).is_some()
    }

    /// Parses canonical, braced, URN (`uuid:`-prefixed) or simple
    /// (32 hex digits) forms.
    pub fn parse(text: &str) -> Option<Self> {
        let trimmed = text.trim();
        let body = trimmed
            .strip_prefix("urn:uuid:")
            .or_else(|| trimmed.strip_prefix("URN:UUID:"))
            .unwrap_or(trimmed);
        let body = body.strip_prefix('{').unwrap_or(body);
        let body = body.strip_suffix('}').unwrap_or(body);
        let compact: String = body.chars().filter(|c| *c != '-').collect();
        if compact.len() != 32 || !compact.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let mut bytes = [0u8; 16];
        for (index, slot) in bytes.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&compact[index * 2..index * 2 + 2], 16).ok()?;
        }
        Some(Uuid(bytes))
    }

    /// Canonical `8-4-4-4-12` lowercase form.
    pub fn hyphenated(&self) -> String {
        let hex: String = self.0.iter().map(|byte| format!("{byte:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        )
    }

    /// Simple 32-digit form without hyphens.
    pub fn simple(&self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Braced canonical form `{...}`.
    pub fn braced(&self) -> String {
        format!("{{{}}}", self.hyphenated())
    }

    /// URN form `urn:uuid:...`.
    pub fn urn(&self) -> String {
        format!("urn:uuid:{}", self.hyphenated())
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.hyphenated())
    }
}

impl FromStr for Uuid {
    type Err = ParseUuidError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Uuid::parse(text).ok_or(ParseUuidError)
    }
}

/// The parse failure marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseUuidError;

impl fmt::Display for ParseUuidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid UUID")
    }
}

impl std::error::Error for ParseUuidError {}

#[cfg(test)]
mod tests {
    use super::*;

    const CANONICAL: &str = "550e8400-e29b-41d4-a716-446655440000";

    #[test]
    fn parses_all_four_forms_and_round_trips() {
        let id = Uuid::parse(CANONICAL).unwrap();
        assert_eq!(id.hyphenated(), CANONICAL);
        assert_eq!(Uuid::parse(&id.braced()), Some(id));
        assert_eq!(Uuid::parse(&id.urn()), Some(id));
        assert_eq!(Uuid::parse(&id.simple()), Some(id));
        assert_eq!(Uuid::parse(CANONICAL.to_uppercase().as_str()), Some(id));
        assert_eq!(id.to_string(), CANONICAL);
        assert_eq!(CANONICAL.parse::<Uuid>().unwrap(), id);
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(Uuid::parse("").is_none());
        assert!(Uuid::parse("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz").is_none());
        assert!(Uuid::parse("550e8400-e29b-41d4-a716-44665544000").is_none());
        assert!(Uuid::parse("550e8400e29b41d4a716446655440000x").is_none());
        assert!(!Uuid::validate("not-a-uuid"));
        assert_eq!("nope".parse::<Uuid>(), Err(ParseUuidError));
    }

    #[test]
    fn nil_and_max_boundaries() {
        assert_eq!(
            Uuid::nil().hyphenated(),
            "00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(Uuid::nil().simple(), "0".repeat(32));
        assert_eq!(Uuid::max().simple(), "f".repeat(32));
        assert!(Uuid::nil() < Uuid::max());
        assert_eq!(
            Uuid::parse("00000000-0000-0000-0000-000000000000"),
            Some(Uuid::nil())
        );
    }

    #[test]
    fn v4_is_deterministic_with_right_bits() {
        let mut random = Xorshift::seeded(42);
        let first = Uuid::v4_with(&mut random);
        assert_eq!(first.version(), Some(4));
        assert_eq!(first.variant(), 'R');
        let second = Uuid::v4_with(&mut random);
        assert_ne!(first, second);

        let replay = Uuid::v4_with(&mut Xorshift::seeded(42));
        assert_eq!(replay, first);
    }

    #[test]
    fn v7_carries_timestamp_and_orders() {
        let mut random = Xorshift::seeded(7);
        let older = Uuid::v7_with(1_000, &mut random);
        let newer = Uuid::v7_with(2_000, &mut random);
        assert!(older < newer);
        assert_eq!(older.version(), Some(7));
        assert_eq!(newer.version(), Some(7));

        let milliseconds: u64 = u64::from_be_bytes([
            0,
            0,
            older.as_bytes()[0],
            older.as_bytes()[1],
            older.as_bytes()[2],
            older.as_bytes()[3],
            older.as_bytes()[4],
            older.as_bytes()[5],
        ]);
        assert_eq!(milliseconds, 1_000);

        let now = Uuid::now_v7();
        assert_eq!(now.version(), Some(7));
    }

    #[test]
    fn bytes_and_xorshift_fill() {
        let id = Uuid::from_bytes([0xab; 16]);
        assert_eq!(id.as_bytes(), &[0xab; 16]);
        assert_eq!(id.simple(), "ab".repeat(16));

        let mut random = Xorshift::seeded(1);
        let mut buffer = [0u8; 16];
        random.fill_bytes(&mut buffer);
        let mut replay = [0u8; 16];
        Xorshift::seeded(1).fill_bytes(&mut replay);
        assert_eq!(buffer, replay);
    }
}
