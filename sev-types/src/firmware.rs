// SPDX-License-Identifier: Apache-2.0

//! SNP firmware version.
//!
//! The attestation report stores `CurrentVersion` and `CommittedVersion` as
//! three bytes: build, minor, then major. A reserved byte follows each one and
//! is not part of this value. [`Decoder`] and [`Encoder`] take no extra
//! parameter, and [`ByteParser`](sev_core::parser::ByteParser) provides
//! [`from_bytes`](sev_core::parser::ByteParser::from_bytes) and
//! [`to_bytes`](sev_core::parser::ByteParser::to_bytes).

use std::fmt;

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder, ParseError};

/// SNP firmware version, `major.minor.build`.
///
/// Ordering compares major, then minor, then build.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::FirmwareVersion;
///
/// let version = FirmwareVersion::from_bytes(&[1, 2, 3]).unwrap();
/// assert_eq!(version.build(), 1);
/// assert_eq!(version.minor(), 2);
/// assert_eq!(version.major(), 3);
/// assert_eq!(version.to_string(), "3.2.1");
/// assert_eq!(version.to_bytes().unwrap(), [1, 2, 3]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirmwareVersion {
    major: u8,
    minor: u8,
    build: u8,
}

impl FirmwareVersion {
    /// Major number.
    pub fn major(self) -> u8 {
        self.major
    }

    /// Minor number.
    pub fn minor(self) -> u8 {
        self.minor
    }

    /// Build number.
    pub fn build(self) -> u8 {
        self.build
    }
}

impl Decoder<()> for FirmwareVersion {
    type Error = ParseError;

    const LEN: Option<usize> = Some(3);

    /// Read build, minor, and major.
    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        let build = input.read_bytes()?;
        let minor = input.read_bytes()?;
        let major = input.read_bytes()?;
        Ok(Self {
            major,
            minor,
            build,
        })
    }
}

impl Encoder<()> for FirmwareVersion {
    type Error = ParseError;

    /// Append build, minor, and major.
    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        output.write_bytes(&self.build, ())?;
        output.write_bytes(&self.minor, ())?;
        output.write_bytes(&self.major, ())?;
        Ok(())
    }
}

impl fmt::Display for FirmwareVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.build)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sev_core::parser::ByteParser;

    #[test]
    fn reads_build_then_minor_then_major() {
        let version = FirmwareVersion::from_bytes(&[1, 2, 3]).unwrap();
        assert_eq!(version.build(), 1);
        assert_eq!(version.minor(), 2);
        assert_eq!(version.major(), 3);
        assert_eq!(version.to_string(), "3.2.1");
        assert_eq!(version.to_bytes().unwrap(), [1, 2, 3]);
    }

    #[test]
    fn ordering_follows_major_then_minor_then_build() {
        let parse = |bytes| FirmwareVersion::from_bytes(bytes).unwrap();
        let older = parse(&[0, 0, 1]);
        let newer_build = parse(&[1, 0, 1]);
        let newer_minor = parse(&[0, 1, 1]);
        let newer_major = parse(&[0, 0, 2]);
        assert!(older < newer_build);
        assert!(newer_build < newer_minor);
        assert!(newer_minor < newer_major);
    }

    #[test]
    fn parser_rejects_a_short_buffer() {
        let err = FirmwareVersion::from_bytes(&[1, 2]).unwrap_err();
        assert_eq!(
            err,
            ParseError::LengthMismatch {
                expected: 3,
                actual: 2,
            }
        );
    }
}
