// SPDX-License-Identifier: Apache-2.0

//! Mitigation vector.
//!
//! The firmware tracks vulnerability mitigations as a 64-bit mask, one bit per
//! mitigation. The same value appears in several places:
//!
//! - the attestation report (`LAUNCH_MIT_VECTOR` and `CURRENT_MIT_VECTOR`),
//! - the derived key request (`LAUNCH_MIT_VECTOR`, Table 23), and
//! - `SNP_VERIFY_MITIGATION` (`VECTOR`, `MIT_VERIFIED_VECTOR`, and
//!   `MIT_SUPPORTED_VECTOR`, Tables 128 and 130).
//!
//! The ABI does not assign names to the bits, and the assignments differ on
//! each EPYC generation. This type exposes the mask and bit-level checks.
//! [`MitigationInfo`](super::MitigationInfo) names the bits for a
//! [`Generation`](crate::Generation). Every 64-bit value is valid. The value is
//! eight bytes, little-endian. [`Decoder`] and [`Encoder`] take no extra parameter,
//! and [`ByteParser`](sev_core::parser::ByteParser) provides
//! [`from_bytes`](sev_core::parser::ByteParser::from_bytes) and
//! [`to_bytes`](sev_core::parser::ByteParser::to_bytes).

use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder, ParseError};

/// Bit mask of vulnerability mitigations.
///
/// A guest may only mix bits into a derived key that were set in the vector
/// at launch. [`MitigationVector::is_subset_of`] expresses that check.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::MitigationVector;
///
/// let launch = MitigationVector::new(0b1011);
/// let request = MitigationVector::new(0b0011);
/// assert!(request.is_subset_of(launch));
/// assert!(launch.contains(request));
///
/// let bytes = launch.to_bytes().unwrap();
/// assert_eq!(bytes, 0b1011u64.to_le_bytes());
/// assert_eq!(MitigationVector::from_bytes(&bytes).unwrap(), launch);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MitigationVector {
    bits: u64,
}

impl MitigationVector {
    /// Build a vector from its raw mask.
    pub fn new(bits: u64) -> Self {
        Self { bits }
    }

    /// A vector with only `bit` set.
    ///
    /// Returns `None` when `bit` is 64 or more. `SNP_VERIFY_MITIGATION`
    /// requires its `VECTOR` to have a single bit set.
    pub fn from_bit(bit: u32) -> Option<Self> {
        1u64.checked_shl(bit).map(Self::new)
    }

    /// The raw mask.
    pub fn bits(self) -> u64 {
        self.bits
    }

    /// True when no mitigation bit is set.
    pub fn is_empty(self) -> bool {
        self.bits == 0
    }

    /// True when exactly one mitigation bit is set.
    pub fn is_single_bit(self) -> bool {
        self.bits.count_ones() == 1
    }

    /// True when every bit set in `other` is also set in `self`.
    pub fn contains(self, other: Self) -> bool {
        other.is_subset_of(self)
    }

    /// True when every bit set in `self` is also set in `other`.
    pub fn is_subset_of(self, other: Self) -> bool {
        self.bits & !other.bits == 0
    }
}

impl Decoder<()> for MitigationVector {
    type Error = ParseError;

    const LEN: Option<usize> = Some(8);

    /// Read the 8-byte little-endian mask.
    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        Ok(Self::new(input.read_bytes()?))
    }
}

impl Encoder<()> for MitigationVector {
    type Error = ParseError;

    /// Append the 8-byte little-endian mask.
    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        output.write_bytes(&self.bits, ())?;
        Ok(())
    }
}

impl fmt::Display for MitigationVector {
    /// The mask as 16 hex digits with a `0x` prefix.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#018x}", self.bits)
    }
}

impl fmt::LowerHex for MitigationVector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.bits, f)
    }
}

impl fmt::UpperHex for MitigationVector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::UpperHex::fmt(&self.bits, f)
    }
}

impl FromStr for MitigationVector {
    type Err = ParseIntError;

    /// Parse a vector the way the Linux `kstrtoull` base-0 parser does, which
    /// is how `/sys/firmware/sev/vulnerabilities/` reads it.
    ///
    /// A `0x` or `0X` prefix selects hexadecimal and a leading `0` selects
    /// octal. Anything else is decimal. One trailing newline is ignored, since
    /// sysfs writes usually carry one. Signs are rejected.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.strip_suffix('\n').unwrap_or(s);
        let (radix, digits) =
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                (16, hex)
            } else if s.len() > 1 && s.starts_with('0') {
                (8, &s[1..])
            } else {
                (10, s)
            };
        if digits.starts_with('+') {
            return Err(u64::from_str_radix("+", radix).unwrap_err());
        }
        u64::from_str_radix(digits, radix).map(Self::new)
    }
}

impl From<u64> for MitigationVector {
    fn from(bits: u64) -> Self {
        Self::new(bits)
    }
}

impl From<MitigationVector> for u64 {
    fn from(vector: MitigationVector) -> Self {
        vector.bits()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sev_core::parser::ByteParser;

    #[test]
    fn default_is_empty() {
        let vector = MitigationVector::default();
        assert!(vector.is_empty());
        assert_eq!(vector.bits(), 0);
        assert!(!vector.is_single_bit());
    }

    #[test]
    fn round_trips_through_little_endian_bytes() {
        let vector = MitigationVector::new(0x0123_4567_89ab_cdef);
        let bytes = vector.to_bytes().unwrap();
        assert_eq!(bytes, [0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01]);
        assert_eq!(MitigationVector::from_bytes(&bytes).unwrap(), vector);
    }

    #[test]
    fn every_value_is_accepted() {
        for bits in [0, 1, u64::MAX, 1 << 63] {
            let decoded = MitigationVector::from_bytes(&bits.to_le_bytes()).unwrap();
            assert_eq!(decoded.bits(), bits);
        }
    }

    #[test]
    fn from_bit_sets_one_bit_and_rejects_64_and_above() {
        assert_eq!(MitigationVector::from_bit(0).unwrap().bits(), 1);
        assert_eq!(MitigationVector::from_bit(63).unwrap().bits(), 1 << 63);
        assert!(MitigationVector::from_bit(63).unwrap().is_single_bit());
        assert_eq!(MitigationVector::from_bit(64), None);
        assert_eq!(MitigationVector::from_bit(u32::MAX), None);
    }

    #[test]
    fn single_bit_means_exactly_one() {
        assert!(MitigationVector::new(0b100).is_single_bit());
        assert!(!MitigationVector::new(0).is_single_bit());
        assert!(!MitigationVector::new(0b110).is_single_bit());
    }

    #[test]
    fn subset_and_contains_compare_bits() {
        let launch = MitigationVector::new(0b1011);
        assert!(MitigationVector::new(0b0011).is_subset_of(launch));
        assert!(launch.contains(MitigationVector::new(0b1000)));
        assert!(launch.is_subset_of(launch));
        assert!(MitigationVector::default().is_subset_of(launch));
        assert!(!MitigationVector::new(0b0100).is_subset_of(launch));
        assert!(!launch.contains(MitigationVector::new(0b1111)));
    }

    #[test]
    fn display_is_sixteen_hex_digits() {
        assert_eq!(MitigationVector::new(0).to_string(), "0x0000000000000000");
        assert_eq!(
            MitigationVector::new(0xa5).to_string(),
            "0x00000000000000a5"
        );
    }

    #[test]
    fn parser_rejects_a_short_buffer() {
        let err = MitigationVector::from_bytes(&[1, 2, 3]).unwrap_err();
        assert_eq!(
            err,
            ParseError::LengthMismatch {
                expected: 8,
                actual: 3,
            }
        );
    }

    #[test]
    fn hex_formatting_matches_the_raw_mask() {
        let vector = MitigationVector::new(0xa5);
        assert_eq!(format!("{:x}", vector), "a5");
        assert_eq!(format!("{:#x}", vector), "0xa5");
        assert_eq!(format!("{:#X}", vector), "0xA5");
        assert_eq!(format!("{:#018x}", vector), vector.to_string());
    }

    #[test]
    fn from_str_follows_kernel_base_zero_rules() {
        let parse = |s: &str| s.parse::<MitigationVector>().map(MitigationVector::bits);
        assert_eq!(parse("0x1000"), Ok(0x1000));
        assert_eq!(parse("0X1000\n"), Ok(0x1000));
        assert_eq!(parse("4096"), Ok(4096));
        assert_eq!(parse("010"), Ok(8));
        assert_eq!(parse("0"), Ok(0));
        assert_eq!(parse("0xffffffffffffffff"), Ok(u64::MAX));
    }

    #[test]
    fn from_str_rejects_malformed_input() {
        for input in [
            "",
            "0x",
            "-1",
            "+1",
            "0x+1",
            "08",
            "zz",
            "0x10000000000000000",
            " 1",
        ] {
            assert!(input.parse::<MitigationVector>().is_err(), "{:?}", input);
        }
    }

    #[test]
    fn display_round_trips_through_from_str() {
        let vector = MitigationVector::new(0x0123_4567_89ab_cdef);
        assert_eq!(vector.to_string().parse::<MitigationVector>(), Ok(vector));
    }

    #[test]
    fn converts_to_and_from_u64() {
        let vector = MitigationVector::from(5u64);
        assert_eq!(u64::from(vector), 5);
    }
}
