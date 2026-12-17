// SPDX-License-Identifier: Apache-2.0

//! Certificate GUIDs used in an SNP certificate table.
//!
//! Each named variant is the 16-byte GUID from the legacy certificate table.
//! An unrecognized GUID is [`CertType::Other`]. [`Decoder`] and [`Encoder`]
//! read and write those 16 bytes.

use std::fmt;

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder, ParseError};

/// GUID of an empty entry: `00000000-0000-0000-0000-000000000000`.
const EMPTY_GUID: [u8; 16] = [0; 16];
/// GUID of the AMD Root Key certificate: `c0b406a4-a803-4952-9743-3fb6014cd0ae`.
const ARK_GUID: [u8; 16] = [
    0xC0, 0xB4, 0x06, 0xA4, 0xA8, 0x03, 0x49, 0x52, 0x97, 0x43, 0x3F, 0xB6, 0x01, 0x4C, 0xD0, 0xAE,
];
/// GUID of the AMD SEV Key certificate: `4ab7b379-bbac-4fe4-a02f-05aef327c782`.
const ASK_GUID: [u8; 16] = [
    0x4A, 0xB7, 0xB3, 0x79, 0xBB, 0xAC, 0x4F, 0xE4, 0xA0, 0x2F, 0x05, 0xAE, 0xF3, 0x27, 0xC7, 0x82,
];
/// GUID of the Versioned Chip Endorsement Key certificate: `63da758d-e664-4564-adc5-f4b93be8accd`.
const VCEK_GUID: [u8; 16] = [
    0x63, 0xDA, 0x75, 0x8D, 0xE6, 0x64, 0x45, 0x64, 0xAD, 0xC5, 0xF4, 0xB9, 0x3B, 0xE8, 0xAC, 0xCD,
];
/// GUID of the Versioned Loaded Endorsement Key certificate: `a8074bc2-a25a-483e-aae6-39c045a0b8a1`.
const VLEK_GUID: [u8; 16] = [
    0xA8, 0x07, 0x4B, 0xC2, 0xA2, 0x5A, 0x48, 0x3E, 0xAA, 0xE6, 0x39, 0xC0, 0x45, 0xA0, 0xB8, 0xA1,
];
/// GUID of the certificate revocation list: `92f81bc3-5811-4d3d-97ff-d19f88dc67ea`.
const CRL_GUID: [u8; 16] = [
    0x92, 0xF8, 0x1B, 0xC3, 0x58, 0x11, 0x4D, 0x3D, 0x97, 0xFF, 0xD1, 0x9F, 0x88, 0xDC, 0x67, 0xEA,
];

/// Kind of certificate in a [`crate::CertTableEntry`].
///
/// Ordering is the certificate-chain order: ARK, VCEK, VLEK, ASK, CRL, any
/// other GUID, then the empty entry.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::CertType;
///
/// let kind = CertType::from_bytes(&CertType::Ark.guid()).unwrap();
/// assert_eq!(kind, CertType::Ark);
/// assert_eq!(kind.to_string(), "ARK");
/// assert_eq!(kind.guid_string(), "c0b406a4-a803-4952-9743-3fb6014cd0ae");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CertType {
    /// Closing entry. GUID is all zeroes.
    Empty,
    /// AMD Root Key certificate.
    Ark,
    /// AMD SEV Key certificate.
    Ask,
    /// Versioned Chip Endorsement Key certificate.
    Vcek,
    /// Versioned Loaded Endorsement Key certificate.
    Vlek,
    /// Certificate revocation list.
    Crl,
    /// A GUID that is not one of the named certificates.
    Other([u8; 16]),
}

impl CertType {
    /// The 16-byte GUID.
    pub fn guid(self) -> [u8; 16] {
        match self {
            Self::Empty => EMPTY_GUID,
            Self::Ark => ARK_GUID,
            Self::Ask => ASK_GUID,
            Self::Vcek => VCEK_GUID,
            Self::Vlek => VLEK_GUID,
            Self::Crl => CRL_GUID,
            Self::Other(guid) => guid,
        }
    }

    /// Map a GUID to a named variant, or [`CertType::Other`].
    pub fn from_guid(guid: [u8; 16]) -> Self {
        match guid {
            EMPTY_GUID => Self::Empty,
            ARK_GUID => Self::Ark,
            ASK_GUID => Self::Ask,
            VCEK_GUID => Self::Vcek,
            VLEK_GUID => Self::Vlek,
            CRL_GUID => Self::Crl,
            other => Self::Other(other),
        }
    }
}

impl CertType {
    /// The GUID in the usual hyphenated form, such as
    /// `c0b406a4-a803-4952-9743-3fb6014cd0ae`.
    pub fn guid_string(self) -> String {
        let b = self.guid();
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
        )
    }
}

/// Prints the certificate name: `ARK`, `ASK`, `VCEK`, `VLEK`, `CRL`, `empty`,
/// or `other` followed by the GUID for an unrecognized entry.
impl fmt::Display for CertType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty"),
            Self::Ark => f.write_str("ARK"),
            Self::Ask => f.write_str("ASK"),
            Self::Vcek => f.write_str("VCEK"),
            Self::Vlek => f.write_str("VLEK"),
            Self::Crl => f.write_str("CRL"),
            Self::Other(_) => write!(f, "other ({})", self.guid_string()),
        }
    }
}

impl Ord for CertType {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        rank(self)
            .cmp(&rank(other))
            .then_with(|| match (self, other) {
                (Self::Other(left), Self::Other(right)) => left.cmp(right),
                _ => std::cmp::Ordering::Equal,
            })
    }
}

impl PartialOrd for CertType {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn rank(kind: &CertType) -> u8 {
    match kind {
        CertType::Ark => 0,
        CertType::Vcek => 1,
        CertType::Vlek => 2,
        CertType::Ask => 3,
        CertType::Crl => 4,
        CertType::Other(_) => 5,
        CertType::Empty => 6,
    }
}

impl Decoder<()> for CertType {
    type Error = ParseError;

    const LEN: Option<usize> = Some(16);

    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        Ok(Self::from_guid(input.read_bytes()?))
    }
}

impl Encoder<()> for CertType {
    type Error = ParseError;

    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        output.write_bytes(&self.guid(), ())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sev_core::parser::ByteParser;

    #[test]
    fn named_guids_round_trip() {
        for kind in [
            CertType::Empty,
            CertType::Ark,
            CertType::Ask,
            CertType::Vcek,
            CertType::Vlek,
            CertType::Crl,
        ] {
            assert_eq!(CertType::from_bytes(&kind.guid()).unwrap(), kind);
            assert_eq!(kind.to_bytes().unwrap(), kind.guid());
        }
    }

    #[test]
    fn guid_strings_match_named_guids() {
        for (kind, text) in [
            (CertType::Empty, "00000000-0000-0000-0000-000000000000"),
            (CertType::Ark, "c0b406a4-a803-4952-9743-3fb6014cd0ae"),
            (CertType::Ask, "4ab7b379-bbac-4fe4-a02f-05aef327c782"),
            (CertType::Vcek, "63da758d-e664-4564-adc5-f4b93be8accd"),
            (CertType::Vlek, "a8074bc2-a25a-483e-aae6-39c045a0b8a1"),
            (CertType::Crl, "92f81bc3-5811-4d3d-97ff-d19f88dc67ea"),
        ] {
            assert_eq!(kind.guid_string(), text);
        }
    }

    #[test]
    fn display_prints_the_name() {
        assert_eq!(CertType::Ark.to_string(), "ARK");
        assert_eq!(CertType::Vcek.to_string(), "VCEK");
        assert_eq!(CertType::Empty.to_string(), "empty");
        assert_eq!(
            CertType::Other([0x11; 16]).to_string(),
            "other (11111111-1111-1111-1111-111111111111)"
        );
    }

    #[test]
    fn unknown_guid_is_other() {
        let guid = [0x11; 16];
        assert_eq!(CertType::from_guid(guid), CertType::Other(guid));
    }

    #[test]
    fn chain_order_is_ark_vcek_vlek_ask_crl_other_empty() {
        let mut kinds = [
            CertType::Empty,
            CertType::Crl,
            CertType::Other([0x22; 16]),
            CertType::Other([0x11; 16]),
            CertType::Ark,
            CertType::Ask,
            CertType::Vcek,
            CertType::Vlek,
        ];
        kinds.sort();
        assert_eq!(
            kinds,
            [
                CertType::Ark,
                CertType::Vcek,
                CertType::Vlek,
                CertType::Ask,
                CertType::Crl,
                CertType::Other([0x11; 16]),
                CertType::Other([0x22; 16]),
                CertType::Empty,
            ]
        );
    }
}
