// SPDX-License-Identifier: Apache-2.0

//! Guest family and image identifiers.
//!
//! ABI 1.59 Table 79 defines both as 16 bytes supplied by the guest owner.
//! The firmware does not interpret them. [`Decoder`] and [`Encoder`] take no
//! extra parameter.

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder, ParseError};

/// Length of a guest family or image identifier, in bytes.
pub const GUEST_ID_LEN: usize = 16;

/// Family identifier of a guest.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::FamilyId;
///
/// let id = FamilyId::new([0x11; 16]);
/// assert_eq!(FamilyId::from_bytes(&id.to_bytes().unwrap()).unwrap(), id);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FamilyId {
    bytes: [u8; GUEST_ID_LEN],
}

/// Image identifier of a guest.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::ImageId;
///
/// let id = ImageId::new([0x22; 16]);
/// assert_eq!(ImageId::from_bytes(&id.to_bytes().unwrap()).unwrap(), id);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImageId {
    bytes: [u8; GUEST_ID_LEN],
}

// Writes the impls that `FamilyId` and `ImageId` share: `new`, `as_bytes`,
// `Decoder`, and `Encoder`. Each struct is still declared separately above so
// the two stay distinct types.
macro_rules! guest_id {
    ($name:ident) => {
        impl $name {
            /// Wrap the 16 identifier bytes.
            pub fn new(bytes: [u8; GUEST_ID_LEN]) -> Self {
                Self { bytes }
            }

            /// The identifier bytes.
            pub fn as_bytes(&self) -> &[u8; GUEST_ID_LEN] {
                &self.bytes
            }
        }

        impl Decoder<()> for $name {
            type Error = ParseError;

            const LEN: Option<usize> = Some(GUEST_ID_LEN);

            fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
                Ok(Self::new(input.read_bytes()?))
            }
        }

        impl Encoder<()> for $name {
            type Error = ParseError;

            fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
                output.write_bytes(&self.bytes, ())?;
                Ok(())
            }
        }
    };
}

guest_id!(FamilyId);
guest_id!(ImageId);

#[cfg(test)]
mod tests {
    use super::*;
    use sev_core::parser::ByteParser;

    #[test]
    fn family_id_round_trips() {
        let bytes = [0x11u8; GUEST_ID_LEN];
        let id = FamilyId::from_bytes(&bytes).unwrap();
        assert_eq!(id.as_bytes(), &bytes);
        assert_eq!(id.to_bytes().unwrap(), bytes);
    }

    #[test]
    fn image_id_round_trips() {
        let bytes = [0x22u8; GUEST_ID_LEN];
        let id = ImageId::from_bytes(&bytes).unwrap();
        assert_eq!(id.as_bytes(), &bytes);
        assert_eq!(id.to_bytes().unwrap(), bytes);
    }

    #[test]
    fn default_is_all_zero() {
        assert_eq!(FamilyId::default().as_bytes(), &[0u8; GUEST_ID_LEN]);
        assert_eq!(ImageId::default().as_bytes(), &[0u8; GUEST_ID_LEN]);
    }

    #[test]
    fn parser_rejects_a_wrong_length() {
        let err = FamilyId::from_bytes(&[0u8; 8]).unwrap_err();
        assert_eq!(
            err,
            ParseError::LengthMismatch {
                expected: GUEST_ID_LEN,
                actual: 8,
            }
        );
        assert!(ImageId::from_bytes(&[0u8; 15]).is_err());
    }
}
