// SPDX-License-Identifier: Apache-2.0

//! Guest policy.
//!
//! ABI 1.59 Table 12 is an 8-byte little-endian value. Bits 63:26 must be
//! zero, and bit 17 must be one. [`Decoder`] and [`Encoder`] take no extra
//! parameter. [`ByteParser`](sev_core::parser::ByteParser) provides
//! [`from_bytes`](sev_core::parser::ByteParser::from_bytes) and
//! [`to_bytes`](sev_core::parser::ByteParser::to_bytes).

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder};

pub use crate::error::GuestPolicyError;

/// Bits 63:26. Reserved, must be zero.
const RESERVED_MBZ: u64 = !((1 << 26) - 1);
/// Bit 17. Reserved, must be one.
const RESERVED_ONE: u64 = 1 << 17;

/// Policy the firmware binds to a guest at launch.
///
/// Build one with [`GuestPolicy::new`] and the `with_*` methods. The minimum
/// ABI version is `abi_major.abi_minor`. Bit 17 is not a field: encoding
/// always sets it.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::GuestPolicy;
///
/// let policy = GuestPolicy::new(1, 55).with_smt(true);
/// let bytes = policy.to_bytes().unwrap();
/// assert_eq!(GuestPolicy::from_bytes(&bytes).unwrap(), policy);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GuestPolicy {
    abi_minor: u8,
    abi_major: u8,
    smt: bool,
    migrate_ma: bool,
    debug: bool,
    single_socket: bool,
    cxl_allow: bool,
    mem_aes_256_xts: bool,
    rapl_dis: bool,
    ciphertext_hiding_dram: bool,
    page_swap_disable: bool,
}

impl GuestPolicy {
    /// Minimum ABI version, with every flag clear.
    pub fn new(abi_major: u8, abi_minor: u8) -> Self {
        Self {
            abi_minor,
            abi_major,
            smt: false,
            migrate_ma: false,
            debug: false,
            single_socket: false,
            cxl_allow: false,
            mem_aes_256_xts: false,
            rapl_dis: false,
            ciphertext_hiding_dram: false,
            page_swap_disable: false,
        }
    }

    /// Minimum ABI minor version. Bits 7:0.
    pub fn abi_minor(self) -> u8 {
        self.abi_minor
    }

    /// Minimum ABI major version. Bits 15:8.
    pub fn abi_major(self) -> u8 {
        self.abi_major
    }

    /// `POLICY.SMT`. Bit 16.
    pub fn smt(self) -> bool {
        self.smt
    }

    /// Allow host SMT.
    pub fn with_smt(mut self, enabled: bool) -> Self {
        self.smt = enabled;
        self
    }

    /// `POLICY.MIGRATE_MA`. Bit 18.
    pub fn migrate_ma(self) -> bool {
        self.migrate_ma
    }

    /// Allow association with a migration agent.
    pub fn with_migrate_ma(mut self, enabled: bool) -> Self {
        self.migrate_ma = enabled;
        self
    }

    /// `POLICY.DEBUG`. Bit 19.
    pub fn debug(self) -> bool {
        self.debug
    }

    /// Allow debugging.
    pub fn with_debug(mut self, enabled: bool) -> Self {
        self.debug = enabled;
        self
    }

    /// `POLICY.SINGLE_SOCKET`. Bit 20.
    pub fn single_socket(self) -> bool {
        self.single_socket
    }

    /// Restrict the guest to one socket.
    pub fn with_single_socket(mut self, enabled: bool) -> Self {
        self.single_socket = enabled;
        self
    }

    /// `POLICY.CXL_ALLOW`. Bit 21.
    pub fn cxl_allow(self) -> bool {
        self.cxl_allow
    }

    /// Allow CXL devices or memory.
    pub fn with_cxl_allow(mut self, enabled: bool) -> Self {
        self.cxl_allow = enabled;
        self
    }

    /// `POLICY.MEM_AES_256_XTS`. Bit 22.
    pub fn mem_aes_256_xts(self) -> bool {
        self.mem_aes_256_xts
    }

    /// Require AES-256-XTS for memory encryption.
    pub fn with_mem_aes_256_xts(mut self, enabled: bool) -> Self {
        self.mem_aes_256_xts = enabled;
        self
    }

    /// `POLICY.RAPL_DIS`. Bit 23.
    pub fn rapl_dis(self) -> bool {
        self.rapl_dis
    }

    /// Require Running Average Power Limit to be disabled.
    pub fn with_rapl_dis(mut self, enabled: bool) -> Self {
        self.rapl_dis = enabled;
        self
    }

    /// `POLICY.CIPHERTEXT_HIDING_DRAM`. Bit 24.
    pub fn ciphertext_hiding_dram(self) -> bool {
        self.ciphertext_hiding_dram
    }

    /// Require ciphertext hiding for DRAM.
    pub fn with_ciphertext_hiding_dram(mut self, enabled: bool) -> Self {
        self.ciphertext_hiding_dram = enabled;
        self
    }

    /// `POLICY.PAGE_SWAP_DISABLE`. Bit 25.
    pub fn page_swap_disable(self) -> bool {
        self.page_swap_disable
    }

    /// Disable guest access to the page-move and page-swap commands.
    pub fn with_page_swap_disable(mut self, enabled: bool) -> Self {
        self.page_swap_disable = enabled;
        self
    }

    fn to_raw(self) -> u64 {
        u64::from(self.abi_minor)
            | (u64::from(self.abi_major) << 8)
            | flag(self.smt, 16)
            | RESERVED_ONE
            | flag(self.migrate_ma, 18)
            | flag(self.debug, 19)
            | flag(self.single_socket, 20)
            | flag(self.cxl_allow, 21)
            | flag(self.mem_aes_256_xts, 22)
            | flag(self.rapl_dis, 23)
            | flag(self.ciphertext_hiding_dram, 24)
            | flag(self.page_swap_disable, 25)
    }

    fn from_raw(raw: u64) -> Result<Self, GuestPolicyError> {
        let reserved = raw & RESERVED_MBZ;
        if reserved != 0 {
            return Err(GuestPolicyError::ReservedBits { bits: reserved });
        }
        if raw & RESERVED_ONE == 0 {
            return Err(GuestPolicyError::ReservedBitClear);
        }
        Ok(Self {
            abi_minor: raw as u8,
            abi_major: (raw >> 8) as u8,
            smt: flag_set(raw, 16),
            migrate_ma: flag_set(raw, 18),
            debug: flag_set(raw, 19),
            single_socket: flag_set(raw, 20),
            cxl_allow: flag_set(raw, 21),
            mem_aes_256_xts: flag_set(raw, 22),
            rapl_dis: flag_set(raw, 23),
            ciphertext_hiding_dram: flag_set(raw, 24),
            page_swap_disable: flag_set(raw, 25),
        })
    }
}

fn flag(enabled: bool, bit: u32) -> u64 {
    u64::from(enabled) << bit
}

fn flag_set(raw: u64, bit: u32) -> bool {
    raw & (1 << bit) != 0
}

impl Decoder<()> for GuestPolicy {
    type Error = GuestPolicyError;

    const LEN: Option<usize> = Some(8);

    /// Read Table 12.
    ///
    /// Bits 63:26 must be zero. Bit 17 must be one.
    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        Self::from_raw(input.read_bytes()?)
    }
}

impl Encoder<()> for GuestPolicy {
    type Error = GuestPolicyError;

    /// Append the 8-byte policy.
    ///
    /// Bit 17 is written as one. Bits 63:26 are written as zero.
    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        output.write_bytes(&self.to_raw(), ())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sev_core::parser::{ByteParser, ParseError};

    fn raw(policy: GuestPolicy) -> u64 {
        let bytes = policy.to_bytes().unwrap();
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes);
        u64::from_le_bytes(raw)
    }

    #[test]
    fn new_sets_the_abi_version_and_bit_17() {
        let policy = GuestPolicy::new(1, 55);
        assert_eq!(policy.abi_major(), 1);
        assert_eq!(policy.abi_minor(), 55);
        assert!(!policy.smt());
        assert_eq!(raw(policy), 55 | (1 << 8) | (1 << 17));
    }

    #[test]
    fn flags_occupy_bits_16_and_18_through_25() {
        let policy = GuestPolicy::new(0, 0)
            .with_smt(true)
            .with_migrate_ma(true)
            .with_debug(true)
            .with_single_socket(true)
            .with_cxl_allow(true)
            .with_mem_aes_256_xts(true)
            .with_rapl_dis(true)
            .with_ciphertext_hiding_dram(true)
            .with_page_swap_disable(true);
        let expected = (1 << 17)
            | (1 << 16)
            | (1 << 18)
            | (1 << 19)
            | (1 << 20)
            | (1 << 21)
            | (1 << 22)
            | (1 << 23)
            | (1 << 24)
            | (1 << 25);
        assert_eq!(raw(policy), expected);
        let decoded = GuestPolicy::from_bytes(&expected.to_le_bytes()).unwrap();
        assert_eq!(decoded, policy);
        assert!(decoded.page_swap_disable());
        assert!(decoded.ciphertext_hiding_dram());
    }

    #[test]
    fn rejects_a_clear_reserved_bit_and_nonzero_high_bits() {
        assert_eq!(
            GuestPolicy::from_bytes(&0u64.to_le_bytes()).unwrap_err(),
            GuestPolicyError::ReservedBitClear
        );
        let high: u64 = (1 << 17) | (1 << 26);
        assert_eq!(
            GuestPolicy::from_bytes(&high.to_le_bytes()).unwrap_err(),
            GuestPolicyError::ReservedBits { bits: 1 << 26 }
        );
    }

    #[test]
    fn parser_rejects_a_short_buffer() {
        let err = GuestPolicy::from_bytes(&[0, 1, 2]).unwrap_err();
        assert_eq!(
            err,
            GuestPolicyError::Parse(ParseError::LengthMismatch {
                expected: 8,
                actual: 3,
            })
        );
    }
}
