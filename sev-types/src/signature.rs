// SPDX-License-Identifier: Apache-2.0

//! ECDSA P-384 signatures and public keys from the SNP ABI.
//!
//! The attestation report and the ID block are signed with ECDSA P-384 and
//! SHA-384. ABI 1.59 Appendix B defines the algorithm and curve codes (Tables
//! 146 and 147), the signature layout (Table 148), and the public key layout
//! (Table 149).
//!
//! Each `R`, `S`, `QX`, and `QY` component is a 576-bit little-endian value,
//! stored zero-extended in 72 bytes. The reserved tails must be zero.

use std::fmt;

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder};

pub use crate::error::SignatureError;

/// Bytes in one zero-extended 576-bit component.
const COMPONENT_LEN: usize = 72;

/// Bytes of an ECDSA signature: `R`, `S`, and 368 reserved bytes (`0x000..0x200`).
const SIGNATURE_RESERVED_LEN: usize = 0x200 - 2 * COMPONENT_LEN;

/// Bytes of an ECDSA public key: curve, `QX`, `QY`, and 880 reserved bytes (`0x000..0x404`).
const PUBLIC_KEY_LEN: usize = 0x404;
const PUBLIC_KEY_RESERVED_LEN: usize = PUBLIC_KEY_LEN - 4 - 2 * COMPONENT_LEN;

/// Signing algorithm, the `SIGNATURE_ALGO` encoding (ABI 1.59 Table 146).
///
/// # Examples
///
/// ```
/// use sev_types::SignatureAlgorithm;
///
/// assert_eq!(SignatureAlgorithm::from_code(1), Ok(SignatureAlgorithm::EcdsaP384Sha384));
/// assert!(SignatureAlgorithm::from_code(2).is_err());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// ECDSA P-384 with SHA-384. Code 1.
    EcdsaP384Sha384,
}

impl SignatureAlgorithm {
    /// The 32-bit ABI code.
    pub fn code(self) -> u32 {
        match self {
            Self::EcdsaP384Sha384 => 1,
        }
    }

    /// Parse a 32-bit algorithm code. Every other code is reserved.
    pub fn from_code(code: u32) -> Result<Self, SignatureError> {
        match code {
            1 => Ok(Self::EcdsaP384Sha384),
            value => Err(SignatureError::UnknownAlgorithm { value }),
        }
    }
}

impl Decoder<()> for SignatureAlgorithm {
    type Error = SignatureError;

    const LEN: Option<usize> = Some(4);

    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        Self::from_code(input.read_bytes()?)
    }
}

impl Encoder<()> for SignatureAlgorithm {
    type Error = SignatureError;

    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        output.write_bytes(&self.code(), ())?;
        Ok(())
    }
}

/// Elliptic curve, the `CURVE` encoding (ABI 1.59 Table 147).
///
/// # Examples
///
/// ```
/// use sev_types::EccCurve;
///
/// assert_eq!(EccCurve::from_code(2), Ok(EccCurve::P384));
/// assert!(EccCurve::from_code(1).is_err());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EccCurve {
    /// NIST P-384. Code 2.
    P384,
}

impl EccCurve {
    /// The 32-bit ABI code.
    pub fn code(self) -> u32 {
        match self {
            Self::P384 => 2,
        }
    }

    /// Parse a 32-bit curve code. Every other code is reserved.
    pub fn from_code(code: u32) -> Result<Self, SignatureError> {
        match code {
            2 => Ok(Self::P384),
            value => Err(SignatureError::UnknownCurve { value }),
        }
    }
}

impl fmt::Display for EccCurve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::P384 => f.write_str("P-384"),
        }
    }
}

impl Decoder<()> for EccCurve {
    type Error = SignatureError;

    const LEN: Option<usize> = Some(4);

    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        Self::from_code(input.read_bytes()?)
    }
}

impl Encoder<()> for EccCurve {
    type Error = SignatureError;

    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        output.write_bytes(&self.code(), ())?;
        Ok(())
    }
}

/// An ECDSA P-384 signature: `R` and `S`, each zero-extended to 72 bytes.
///
/// The layout is 512 bytes. `R` is at `0x000`, `S` is at `0x048`, and bytes
/// `0x090..0x200` are reserved and must be zero.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::EcdsaSignature;
///
/// let sig = EcdsaSignature::new([1; 72], [2; 72]);
/// let bytes = sig.to_bytes().unwrap();
/// assert_eq!(bytes.len(), 512);
/// assert_eq!(EcdsaSignature::from_bytes(&bytes).unwrap(), sig);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EcdsaSignature {
    r: [u8; COMPONENT_LEN],
    s: [u8; COMPONENT_LEN],
}

impl EcdsaSignature {
    /// A signature with the given `R` and `S` components.
    pub fn new(r: [u8; COMPONENT_LEN], s: [u8; COMPONENT_LEN]) -> Self {
        Self { r, s }
    }

    /// The `R` component, little-endian and zero-extended.
    pub fn r(&self) -> &[u8; COMPONENT_LEN] {
        &self.r
    }

    /// The `S` component, little-endian and zero-extended.
    pub fn s(&self) -> &[u8; COMPONENT_LEN] {
        &self.s
    }
}

impl Decoder<()> for EcdsaSignature {
    type Error = SignatureError;

    const LEN: Option<usize> = Some(0x200);

    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        let r = input.read_bytes()?;
        let s = input.read_bytes()?;
        input.skip_bytes(SIGNATURE_RESERVED_LEN)?;
        Ok(Self { r, s })
    }
}

impl Encoder<()> for EcdsaSignature {
    type Error = SignatureError;

    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        output.write_bytes(&self.r, ())?;
        output.write_bytes(&self.s, ())?;
        output.skip_bytes(SIGNATURE_RESERVED_LEN);
        Ok(())
    }
}

/// An ECDSA P-384 public key: the curve and the `QX` and `QY` coordinates.
///
/// The layout is 1028 bytes. `CURVE` is at `0x000`, `QX` is at `0x004`, `QY`
/// is at `0x04C`, and bytes `0x094..0x404` are reserved and must be zero.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::{EccCurve, EcdsaPublicKey};
///
/// let key = EcdsaPublicKey::new(EccCurve::P384, [3; 72], [4; 72]);
/// let bytes = key.to_bytes().unwrap();
/// assert_eq!(bytes.len(), 1028);
/// assert_eq!(EcdsaPublicKey::from_bytes(&bytes).unwrap(), key);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EcdsaPublicKey {
    curve: EccCurve,
    qx: [u8; COMPONENT_LEN],
    qy: [u8; COMPONENT_LEN],
}

impl EcdsaPublicKey {
    /// A public key on `curve` with the given coordinates.
    pub fn new(curve: EccCurve, qx: [u8; COMPONENT_LEN], qy: [u8; COMPONENT_LEN]) -> Self {
        Self { curve, qx, qy }
    }

    /// The curve.
    pub fn curve(&self) -> EccCurve {
        self.curve
    }

    /// The `QX` coordinate, little-endian and zero-extended.
    pub fn qx(&self) -> &[u8; COMPONENT_LEN] {
        &self.qx
    }

    /// The `QY` coordinate, little-endian and zero-extended.
    pub fn qy(&self) -> &[u8; COMPONENT_LEN] {
        &self.qy
    }
}

impl Decoder<()> for EcdsaPublicKey {
    type Error = SignatureError;

    const LEN: Option<usize> = Some(PUBLIC_KEY_LEN);

    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        let curve = input.read_bytes()?;
        let qx = input.read_bytes()?;
        let qy = input.read_bytes()?;
        input.skip_bytes(PUBLIC_KEY_RESERVED_LEN)?;
        Ok(Self { curve, qx, qy })
    }
}

impl Encoder<()> for EcdsaPublicKey {
    type Error = SignatureError;

    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        output.write_bytes(&self.curve, ())?;
        output.write_bytes(&self.qx, ())?;
        output.write_bytes(&self.qy, ())?;
        output.skip_bytes(PUBLIC_KEY_RESERVED_LEN);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sev_core::parser::{ByteParser, ParseError};

    #[test]
    fn algorithm_code_is_one() {
        assert_eq!(SignatureAlgorithm::EcdsaP384Sha384.code(), 1);
        assert_eq!(
            SignatureAlgorithm::from_bytes(&1u32.to_le_bytes()).unwrap(),
            SignatureAlgorithm::EcdsaP384Sha384
        );
    }

    #[test]
    fn reserved_algorithm_codes_are_rejected() {
        for value in [0, 2, 0xFFFF_FFFF] {
            assert_eq!(
                SignatureAlgorithm::from_code(value),
                Err(SignatureError::UnknownAlgorithm { value })
            );
        }
    }

    #[test]
    fn curve_code_is_two() {
        assert_eq!(EccCurve::P384.code(), 2);
        assert_eq!(
            EccCurve::from_bytes(&2u32.to_le_bytes()).unwrap(),
            EccCurve::P384
        );
        assert_eq!(EccCurve::P384.to_string(), "P-384");
    }

    #[test]
    fn reserved_curve_codes_are_rejected() {
        for value in [0, 1, 3] {
            assert_eq!(
                EccCurve::from_code(value),
                Err(SignatureError::UnknownCurve { value })
            );
        }
    }

    #[test]
    fn signature_places_s_after_r_and_zero_pads() {
        let sig = EcdsaSignature::new([0x11; 72], [0x22; 72]);
        let bytes = sig.to_bytes().unwrap();
        assert_eq!(bytes.len(), 512);
        assert_eq!(&bytes[..72], &[0x11; 72]);
        assert_eq!(&bytes[72..144], &[0x22; 72]);
        assert!(bytes[0x90..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn signature_round_trips() {
        let sig = EcdsaSignature::new([0xAA; 72], [0xBB; 72]);
        let decoded = EcdsaSignature::from_bytes(&sig.to_bytes().unwrap()).unwrap();
        assert_eq!(decoded, sig);
        assert_eq!(decoded.r(), &[0xAA; 72]);
        assert_eq!(decoded.s(), &[0xBB; 72]);
    }

    #[test]
    fn signature_reserved_bytes_must_be_zero() {
        let mut bytes = EcdsaSignature::new([0; 72], [0; 72]).to_bytes().unwrap();
        bytes[0x90] = 1;
        assert_eq!(
            EcdsaSignature::from_bytes(&bytes).unwrap_err(),
            SignatureError::Parse(ParseError::NonZeroReserved { at: 0x90, len: 368 })
        );
    }

    #[test]
    fn signature_rejects_a_short_buffer() {
        assert_eq!(
            EcdsaSignature::from_bytes(&[0; 511]).unwrap_err(),
            SignatureError::Parse(ParseError::LengthMismatch {
                expected: 512,
                actual: 511,
            })
        );
    }

    #[test]
    fn public_key_places_components_at_the_abi_offsets() {
        let key = EcdsaPublicKey::new(EccCurve::P384, [0x33; 72], [0x44; 72]);
        let bytes = key.to_bytes().unwrap();
        assert_eq!(bytes.len(), 1028);
        assert_eq!(&bytes[0..4], &2u32.to_le_bytes());
        assert_eq!(&bytes[4..76], &[0x33; 72]);
        assert_eq!(&bytes[76..148], &[0x44; 72]);
        assert!(bytes[0x94..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn public_key_round_trips() {
        let key = EcdsaPublicKey::new(EccCurve::P384, [0x55; 72], [0x66; 72]);
        let decoded = EcdsaPublicKey::from_bytes(&key.to_bytes().unwrap()).unwrap();
        assert_eq!(decoded, key);
        assert_eq!(decoded.curve(), EccCurve::P384);
        assert_eq!(decoded.qx(), &[0x55; 72]);
        assert_eq!(decoded.qy(), &[0x66; 72]);
    }

    #[test]
    fn public_key_rejects_an_unknown_curve() {
        let mut bytes = EcdsaPublicKey::new(EccCurve::P384, [0; 72], [0; 72])
            .to_bytes()
            .unwrap();
        bytes[0..4].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            EcdsaPublicKey::from_bytes(&bytes).unwrap_err(),
            SignatureError::UnknownCurve { value: 1 }
        );
    }

    #[test]
    fn public_key_reserved_bytes_must_be_zero() {
        let mut bytes = EcdsaPublicKey::new(EccCurve::P384, [0; 72], [0; 72])
            .to_bytes()
            .unwrap();
        bytes[0x403] = 1;
        assert_eq!(
            EcdsaPublicKey::from_bytes(&bytes).unwrap_err(),
            SignatureError::Parse(ParseError::NonZeroReserved { at: 0x94, len: 880 })
        );
    }
}
