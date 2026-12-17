// SPDX-License-Identifier: Apache-2.0

//! Errors returned when parsing SNP ABI values.

use sev_core::parser::ParseError;

use crate::Generation;

/// A family, model, and package type that do not select a product.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GenerationError {
    /// Family and model do not match a known product line.
    #[error(
        "unknown EPYC generation (family {family:#04x}, model {model:#04x}, stepping {stepping:#04x})"
    )]
    UnknownProduct {
        /// Combined extended and base CPUID family.
        family: u8,
        /// Combined extended and base CPUID model.
        model: u8,
        /// CPUID stepping.
        stepping: u8,
    },
    /// Family and model match a range that the package type selects, and this
    /// package type does not.
    ///
    /// `pkg_type` is CPUID `8000_0001` EBX bits 31:28.
    #[error(
        "unknown package type {pkg_type:#x} (family {family:#04x}, model {model:#04x}, stepping {stepping:#04x})"
    )]
    UnknownPkgType {
        /// Combined extended and base CPUID family.
        family: u8,
        /// Combined extended and base CPUID model.
        model: u8,
        /// CPUID stepping.
        stepping: u8,
        /// CPUID `8000_0001` EBX bits 31:28.
        pkg_type: u8,
    },
}

/// A product name that [`Generation`](super::Generation) does not recognize.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown EPYC generation name {name:?}")]
pub struct UnknownGenerationName {
    /// The name that was passed in.
    pub name: String,
}

/// A TCB version that could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TcbError {
    /// The byte buffer could not be read or written.
    ///
    /// A non-zero reserved region is [`ParseError::NonZeroReserved`].
    #[error("TCB version: {0}")]
    Parse(#[from] ParseError),
    /// The product passed to encode uses a different TCB layout than this value.
    #[error("cannot encode a {value} TCB version as {requested}")]
    LayoutMismatch {
        /// Product stored in the value.
        value: Generation,
        /// Product passed to encode.
        requested: Generation,
    },
}

/// An extended TCB version that could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EtcbError {
    /// The byte buffer could not be read or written.
    ///
    /// A non-zero reserved region is [`ParseError::NonZeroReserved`].
    #[error("extended TCB version: {0}")]
    Parse(#[from] ParseError),
    /// This product does not report an extended TCB.
    ///
    /// ABI 1.59 Table 6 defines `ETCB_VERSION` for Venice only.
    #[error("extended TCB is not supported for {generation}")]
    UnsupportedGeneration {
        /// Product that was passed in.
        generation: Generation,
    },
}

/// A guest policy that could not be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GuestPolicyError {
    /// The byte buffer could not be read or written.
    #[error("guest policy: {0}")]
    Parse(#[from] ParseError),
    /// Bits 63:26 were not zero.
    #[error("guest policy reserved bits {bits:#x} are not zero")]
    ReservedBits {
        /// The reserved bits that were set.
        bits: u64,
    },
    /// Bit 17 was clear. The ABI requires it to be one.
    #[error("guest policy reserved bit 17 is clear")]
    ReservedBitClear,
}

/// A signing-key code that could not be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SigningKeyError {
    /// The byte buffer could not be read or written.
    #[error("signing key: {0}")]
    Parse(#[from] ParseError),
    /// The 3-bit code is reserved.
    ///
    /// ABI values 3 through 6 are reserved, and any value above 7 does not fit
    /// the field.
    #[error("signing key {value:#x} is reserved")]
    Reserved {
        /// The value that was read.
        value: u8,
    },
}

/// A certificate table that could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CertTableError {
    /// The byte buffer could not be read or written.
    ///
    /// A buffer that ends before the all-zero terminator entry is
    /// [`ParseError::UnexpectedEof`]. A non-zero tail on the terminator entry is
    /// [`ParseError::NonZeroReserved`].
    #[error("certificate table: {0}")]
    Parse(#[from] ParseError),
    /// An entry points at bytes that are not inside the table buffer.
    #[error(
        "certificate at offset {offset} with length {length} is outside the {table_len}-byte table"
    )]
    OutOfBounds {
        /// Offset of the certificate from the start of the table.
        offset: u32,
        /// Length of the certificate.
        length: u32,
        /// Length of the buffer the table was read from.
        table_len: usize,
    },
    /// An entry has the all-zero GUID, which would end the table early.
    #[error("certificate table entry has the all-zero GUID")]
    EmptyEntry,
    /// The table is too large for its 32-bit offsets and lengths.
    #[error("certificate table is too large for 32-bit offsets")]
    TooLarge,
}

/// An ECDSA signature or public key that could not be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SignatureError {
    /// The byte buffer could not be read or written.
    #[error("signature: {0}")]
    Parse(#[from] ParseError),
    /// The `SIGNATURE_ALGO` code is not an ABI 1.59 algorithm.
    ///
    /// Only code 1 (ECDSA P-384 with SHA-384) is defined. Every other code is reserved.
    #[error("signature algorithm {value:#x} is reserved")]
    UnknownAlgorithm {
        /// The code that was read.
        value: u32,
    },
    /// The `CURVE` code is not an ABI 1.59 curve.
    ///
    /// Only code 2 (P-384) is defined. Every other code is reserved.
    #[error("elliptic curve {value:#x} is reserved")]
    UnknownCurve {
        /// The code that was read.
        value: u32,
    },
}

/// An ID block that could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdBlockError {
    /// The byte buffer could not be read or written.
    #[error("ID block: {0}")]
    Parse(#[from] ParseError),
    /// The embedded guest policy is not valid.
    #[error("ID block: {0}")]
    Policy(#[from] GuestPolicyError),
    /// The `VERSION` field is not 1.
    #[error("ID block version {value} is not supported (expected 1)")]
    UnsupportedVersion {
        /// The version that was read.
        value: u32,
    },
}

/// An ID authentication block that could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdAuthError {
    /// The byte buffer could not be read or written.
    #[error("ID auth block: {0}")]
    Parse(#[from] ParseError),
    /// A signing algorithm, signature, or public key is not valid.
    #[error("ID auth block: {0}")]
    Signature(#[from] SignatureError),
}
