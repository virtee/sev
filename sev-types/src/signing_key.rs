// SPDX-License-Identifier: Apache-2.0

//! Key that signed an SNP report.
//!
//! `SIGNING_KEY` is bits 4:2 of the report `KEY_INFO` and of `TPM_INFO`
//! (ABI 1.59 Table 7). Both use the same codes. This type is the 3-bit value
//! after those bits have been shifted out. [`Decoder`] and [`Encoder`] read
//! and write it as one byte.

use std::fmt;

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder};

pub use crate::error::SigningKeyError;

/// Key that signed a report.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::SigningKey;
///
/// let key = SigningKey::from_bytes(&[2]).unwrap();
/// assert_eq!(key, SigningKey::Csvcek);
/// assert_eq!(key.bits(), 2);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigningKey {
    /// Legacy VCEK. Code 0.
    Vcek,
    /// VLEK. Code 1.
    Vlek,
    /// Chip-secret VCEK. Code 2.
    Csvcek,
    /// The report is not signed. Code 7.
    None,
}

impl SigningKey {
    /// The 3-bit ABI code.
    pub fn bits(self) -> u8 {
        match self {
            Self::Vcek => 0,
            Self::Vlek => 1,
            Self::Csvcek => 2,
            Self::None => 7,
        }
    }

    /// Parse a 3-bit `SIGNING_KEY` code.
    ///
    /// Codes 3 through 6 are reserved. A value above 7 does not fit the field.
    pub fn from_bits(bits: u8) -> Result<Self, SigningKeyError> {
        match bits {
            0 => Ok(Self::Vcek),
            1 => Ok(Self::Vlek),
            2 => Ok(Self::Csvcek),
            7 => Ok(Self::None),
            value => Err(SigningKeyError::Reserved { value }),
        }
    }
}

impl fmt::Display for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Vcek => "VCEK",
            Self::Vlek => "VLEK",
            Self::Csvcek => "CSVCEK",
            Self::None => "none",
        })
    }
}

impl Decoder<()> for SigningKey {
    type Error = SigningKeyError;

    const LEN: Option<usize> = Some(1);

    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        Self::from_bits(input.read_bytes()?)
    }
}

impl Encoder<()> for SigningKey {
    type Error = SigningKeyError;

    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        output.write_bytes(&self.bits(), ())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sev_core::parser::{ByteParser, ParseError};

    #[test]
    fn codes_match_the_abi() {
        let cases = [
            (0, SigningKey::Vcek),
            (1, SigningKey::Vlek),
            (2, SigningKey::Csvcek),
            (7, SigningKey::None),
        ];
        for (bits, key) in cases {
            assert_eq!(SigningKey::from_bits(bits).unwrap(), key);
            assert_eq!(key.bits(), bits);
            assert_eq!(key.to_bytes().unwrap(), [bits]);
            assert_eq!(SigningKey::from_bytes(&[bits]).unwrap(), key);
        }
    }

    #[test]
    fn rejects_reserved_codes() {
        for value in [3, 4, 5, 6, 8] {
            assert_eq!(
                SigningKey::from_bits(value).unwrap_err(),
                SigningKeyError::Reserved { value }
            );
        }
    }

    #[test]
    fn parser_rejects_a_short_buffer() {
        let err = SigningKey::from_bytes(&[]).unwrap_err();
        assert_eq!(
            err,
            SigningKeyError::Parse(ParseError::LengthMismatch {
                expected: 1,
                actual: 0,
            })
        );
    }
}
