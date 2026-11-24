// SPDX-License-Identifier: Apache-2.0

//! Launch digest.
//!
//! The launch digest is the 384-bit measurement of the guest at launch. The ID
//! block carries it as `LD` (ABI 1.59 Table 79), and the attestation report
//! carries it as `MEASUREMENT` (offset `0x90`). The bytes are opaque, so
//! [`Decoder`] and [`Encoder`] take no extra parameter.

use std::fmt;

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder, ParseError};

/// Length of a launch digest in bytes. SHA-384 output.
pub const LAUNCH_DIGEST_LEN: usize = 48;

/// The expected or measured launch digest of a guest.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::LaunchDigest;
///
/// let digest = LaunchDigest::new([0xAB; 48]);
/// let bytes = digest.to_bytes().unwrap();
/// assert_eq!(LaunchDigest::from_bytes(&bytes).unwrap(), digest);
/// assert_eq!(digest.as_bytes()[0], 0xAB);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchDigest {
    bytes: [u8; LAUNCH_DIGEST_LEN],
}

impl Default for LaunchDigest {
    fn default() -> Self {
        Self::new([0; LAUNCH_DIGEST_LEN])
    }
}

impl LaunchDigest {
    /// Wrap the 48 bytes of a digest.
    pub fn new(bytes: [u8; LAUNCH_DIGEST_LEN]) -> Self {
        Self { bytes }
    }

    /// The digest bytes.
    pub fn as_bytes(&self) -> &[u8; LAUNCH_DIGEST_LEN] {
        &self.bytes
    }
}

impl fmt::LowerHex for LaunchDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.bytes {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Decoder<()> for LaunchDigest {
    type Error = ParseError;

    const LEN: Option<usize> = Some(LAUNCH_DIGEST_LEN);

    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        Ok(Self::new(input.read_bytes()?))
    }
}

impl Encoder<()> for LaunchDigest {
    type Error = ParseError;

    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        output.write_bytes(&self.bytes, ())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sev_core::parser::ByteParser;

    #[test]
    fn round_trips_all_48_bytes() {
        let mut bytes = [0u8; LAUNCH_DIGEST_LEN];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let digest = LaunchDigest::from_bytes(&bytes).unwrap();
        assert_eq!(digest.as_bytes(), &bytes);
        assert_eq!(digest.to_bytes().unwrap(), bytes);
    }

    #[test]
    fn default_is_all_zero() {
        assert_eq!(
            LaunchDigest::default().as_bytes(),
            &[0u8; LAUNCH_DIGEST_LEN]
        );
    }

    #[test]
    fn lower_hex_prints_each_byte() {
        let digest = LaunchDigest::new([0x0F; LAUNCH_DIGEST_LEN]);
        let hex = format!("{digest:x}");
        assert_eq!(hex.len(), 2 * LAUNCH_DIGEST_LEN);
        assert!(hex.chars().all(|c| c == '0' || c == 'f'));
    }

    #[test]
    fn parser_rejects_a_wrong_length() {
        let err = LaunchDigest::from_bytes(&[0u8; 32]).unwrap_err();
        assert_eq!(
            err,
            ParseError::LengthMismatch {
                expected: LAUNCH_DIGEST_LEN,
                actual: 32,
            }
        );
    }
}
