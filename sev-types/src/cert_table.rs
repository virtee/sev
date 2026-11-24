// SPDX-License-Identifier: Apache-2.0

//! The SNP certificate table.
//!
//! The extended guest request returns, and a hypervisor can be given, a table
//! of certificates. [`CertTable`] reads and writes that layout. A
//! [`CertTableEntry`] is one certificate in it.
//!
//! The layout is a list of 24-byte headers, an all-zero header that ends the
//! list, and then the certificate bytes in header order:
//!
//! ```text
//! offset 0       guid[16] | offset u32 | length u32     entry 0
//!                ...                                    entry n-1
//!                24 zero bytes                          terminator
//! offset 24(n+1) certificate 0, certificate 1, ...
//! ```
//!
//! Each `offset` counts from the first byte of the table, and integers are
//! little-endian. Bytes after the last certificate, such as page padding, are
//! ignored when reading.

use std::convert::TryFrom;

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder};

use crate::CertType;

pub use crate::error::CertTableError;

/// Size of one header in the table: a GUID, an offset, and a length.
const HEADER_LEN: usize = 24;

/// A certificate GUID and its bytes.
///
/// Ordering follows [`CertType`], so a table sorts into chain order.
///
/// # Examples
///
/// ```
/// use sev_types::{CertTableEntry, CertType};
///
/// let entry = CertTableEntry::new(CertType::Vcek, vec![0x30, 0x82]);
/// assert_eq!(entry.cert_type(), CertType::Vcek);
/// assert_eq!(entry.data(), &[0x30, 0x82]);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertTableEntry {
    cert_type: CertType,
    data: Vec<u8>,
}

impl CertTableEntry {
    /// An entry of `cert_type` carrying `data`.
    pub fn new(cert_type: CertType, data: Vec<u8>) -> Self {
        Self { cert_type, data }
    }

    /// The certificate kind.
    pub fn cert_type(&self) -> CertType {
        self.cert_type
    }

    /// The certificate bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

impl Ord for CertTableEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.cert_type.cmp(&other.cert_type)
    }
}

impl PartialOrd for CertTableEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The certificates of one table, in table order.
///
/// A table that holds an [`CertType::Empty`] entry cannot be written, because
/// its all-zero GUID is how the table ends.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::{CertTable, CertTableEntry, CertType};
///
/// let table = CertTable::new(vec![
///     CertTableEntry::new(CertType::Ark, vec![1, 2, 3]),
///     CertTableEntry::new(CertType::Vcek, vec![4, 5]),
/// ]);
/// let bytes = table.to_bytes().unwrap();
/// assert_eq!(CertTable::from_bytes(&bytes).unwrap(), table);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertTable {
    entries: Vec<CertTableEntry>,
}

impl CertTable {
    /// A table holding `entries` in the order given.
    pub fn new(entries: Vec<CertTableEntry>) -> Self {
        Self { entries }
    }

    /// The entries, in table order.
    pub fn entries(&self) -> &[CertTableEntry] {
        &self.entries
    }

    /// Take the entries out of the table.
    pub fn into_entries(self) -> Vec<CertTableEntry> {
        self.entries
    }
}

impl Decoder<()> for CertTable {
    type Error = CertTableError;

    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        // Offsets count from where the table starts, which is here.
        let table = input.rest();

        let mut headers = Vec::new();
        loop {
            let cert_type: CertType = input.read_bytes()?;
            if cert_type == CertType::Empty {
                input.skip_bytes(HEADER_LEN - 16)?;
                break;
            }
            let offset: u32 = input.read_bytes()?;
            let length: u32 = input.read_bytes()?;
            headers.push((cert_type, offset, length));
        }

        let mut entries = Vec::with_capacity(headers.len());
        for (cert_type, offset, length) in headers {
            let start = offset as usize;
            let data = start
                .checked_add(length as usize)
                .and_then(|end| table.get(start..end))
                .ok_or(CertTableError::OutOfBounds {
                    offset,
                    length,
                    table_len: table.len(),
                })?;
            entries.push(CertTableEntry::new(cert_type, data.to_vec()));
        }

        let trailing = input.remaining();
        input.take(trailing)?;
        Ok(Self { entries })
    }
}

impl Encoder<()> for CertTable {
    type Error = CertTableError;

    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        let header_len = HEADER_LEN * (self.entries.len() + 1);
        let mut offset = u32::try_from(header_len).map_err(|_| CertTableError::TooLarge)?;

        for entry in &self.entries {
            if entry.cert_type == CertType::Empty {
                return Err(CertTableError::EmptyEntry);
            }
            let length = u32::try_from(entry.data.len()).map_err(|_| CertTableError::TooLarge)?;
            output.write_bytes(&entry.cert_type, ())?;
            output.write_bytes(&offset, ())?;
            output.write_bytes(&length, ())?;
            offset = offset.checked_add(length).ok_or(CertTableError::TooLarge)?;
        }
        output.skip_bytes(HEADER_LEN);

        for entry in &self.entries {
            output.write_bytes(&entry.data, ())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sev_core::parser::{ByteParser, ParseError};

    fn sample() -> CertTable {
        CertTable::new(vec![
            CertTableEntry::new(CertType::Ark, vec![1; 25]),
            CertTableEntry::new(CertType::Ask, vec![2; 25]),
            CertTableEntry::new(CertType::Vcek, vec![5; 15]),
            CertTableEntry::new(
                CertType::Other([
                    0xFB, 0xB6, 0xED, 0x74, 0xE7, 0x3E, 0x44, 0xAB, 0x88, 0x93, 0x42, 0x52, 0x79,
                    0x2D, 0x73, 0x7A,
                ]),
                vec![7; 6],
            ),
        ])
    }

    /// The same table the legacy kernel-format encoder produces.
    fn sample_bytes() -> Vec<u8> {
        vec![
            192, 180, 6, 164, 168, 3, 73, 82, 151, 67, 63, 182, 1, 76, 208, 174, 120, 0, 0, 0, 25,
            0, 0, 0, 74, 183, 179, 121, 187, 172, 79, 228, 160, 47, 5, 174, 243, 39, 199, 130, 145,
            0, 0, 0, 25, 0, 0, 0, 99, 218, 117, 141, 230, 100, 69, 100, 173, 197, 244, 185, 59,
            232, 172, 205, 170, 0, 0, 0, 15, 0, 0, 0, 251, 182, 237, 116, 231, 62, 68, 171, 136,
            147, 66, 82, 121, 45, 115, 122, 185, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            2, 2, 2, 2, 2, 2, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 7, 7, 7, 7, 7, 7,
        ]
    }

    #[test]
    fn encode_matches_the_kernel_layout() {
        assert_eq!(sample().to_bytes().unwrap(), sample_bytes());
    }

    #[test]
    fn decode_matches_the_kernel_layout() {
        assert_eq!(CertTable::from_bytes(&sample_bytes()).unwrap(), sample());
    }

    #[test]
    fn empty_table_is_one_zero_header() {
        let bytes = CertTable::default().to_bytes().unwrap();
        assert_eq!(bytes, [0u8; 24]);
        assert_eq!(CertTable::from_bytes(&bytes).unwrap(), CertTable::default());
    }

    #[test]
    fn trailing_padding_is_ignored() {
        let mut bytes = sample_bytes();
        bytes.resize(4096, 0);
        assert_eq!(CertTable::from_bytes(&bytes).unwrap(), sample());
    }

    #[test]
    fn decode_leaves_the_cursor_at_the_end() {
        let mut bytes = sample_bytes();
        bytes.resize(4096, 0);
        let mut input = Cursor::new(&bytes);
        CertTable::decode(&mut input, ()).unwrap();
        assert!(input.is_empty());
    }

    #[test]
    fn offsets_count_from_where_the_table_starts() {
        let mut bytes = vec![0xEE; 8];
        bytes.extend(sample_bytes());
        let mut input = Cursor::new(&bytes);
        input.take(8).unwrap();
        assert_eq!(CertTable::decode(&mut input, ()).unwrap(), sample());
    }

    #[test]
    fn offset_past_the_end_is_rejected() {
        let mut bytes = sample_bytes();
        let end = u32::try_from(bytes.len()).unwrap();
        // First header: offset field is bytes 16..20.
        bytes[16..20].copy_from_slice(&end.to_le_bytes());
        assert_eq!(
            CertTable::from_bytes(&bytes).unwrap_err(),
            CertTableError::OutOfBounds {
                offset: end,
                length: 25,
                table_len: bytes.len(),
            }
        );
    }

    #[test]
    fn length_past_the_end_is_rejected() {
        let mut bytes = sample_bytes();
        // Last certificate length field: header 3, bytes 92..96.
        bytes[92..96].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            CertTable::from_bytes(&bytes).unwrap_err(),
            CertTableError::OutOfBounds {
                length: u32::MAX,
                ..
            }
        ));
    }

    #[test]
    fn missing_terminator_is_a_parse_error() {
        let bytes = sample_bytes();
        assert!(matches!(
            CertTable::from_bytes(&bytes[..24 * 4]).unwrap_err(),
            CertTableError::Parse(ParseError::UnexpectedEof { .. })
        ));
    }

    #[test]
    fn non_zero_terminator_tail_is_rejected() {
        let mut bytes = CertTable::default().to_bytes().unwrap();
        bytes[20] = 1;
        assert_eq!(
            CertTable::from_bytes(&bytes).unwrap_err(),
            CertTableError::Parse(ParseError::NonZeroReserved { at: 16, len: 8 })
        );
    }

    #[test]
    fn empty_entry_cannot_be_written() {
        let table = CertTable::new(vec![CertTableEntry::new(CertType::Empty, vec![1])]);
        assert_eq!(table.to_bytes().unwrap_err(), CertTableError::EmptyEntry);
    }

    #[test]
    fn entries_sort_by_certificate_kind() {
        let mut entries = [
            CertTableEntry::new(CertType::Empty, vec![]),
            CertTableEntry::new(CertType::Vcek, vec![1]),
            CertTableEntry::new(CertType::Ark, vec![2]),
        ];
        entries.sort();
        assert_eq!(entries[0].cert_type(), CertType::Ark);
        assert_eq!(entries[1].cert_type(), CertType::Vcek);
        assert_eq!(entries[2].cert_type(), CertType::Empty);
    }
}
