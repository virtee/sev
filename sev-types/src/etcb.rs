// SPDX-License-Identifier: Apache-2.0

//! Extended SNP TCB version.
//!
//! ABI 1.59 Table 6 defines `ETCB_VERSION` for Venice. [`Decoder`] and
//! [`Encoder`] both take a [`Generation`] and reject every other product.
//! [`ByteParser`](sev_core::parser::ByteParser) provides
//! [`from_bytes_with`](sev_core::parser::ByteParser::from_bytes_with) and
//! [`to_bytes_with`](sev_core::parser::ByteParser::to_bytes_with). This module
//! does not read the CPU that is compiling or running the process.

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder};

use crate::Generation;

pub use crate::error::EtcbError;

/// Security version numbers of the extended TCB.
///
/// Venice reports this 32-byte value. The first 14 bytes are single-byte SVNs,
/// little-endian, with the IP Key Manager at byte 0. Bytes 14 through 31 are
/// reserved.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::{EtcbVersion, Generation};
///
/// let mut bytes = [0u8; 32];
/// bytes[0] = 0x01;
/// bytes[13] = 0x0E;
/// let etcb = EtcbVersion::from_bytes_with(&bytes, Generation::VeniceSp7).unwrap();
/// assert_eq!(etcb.ip_key_manager(), 0x01);
/// assert_eq!(etcb.arg(), 0x0E);
/// assert_eq!(etcb.to_bytes_with(Generation::VeniceSp7).unwrap(), bytes);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EtcbVersion {
    generation: Generation,
    ip_key_manager: u8,
    mp1: u8,
    art_fmc: u8,
    art_rt: u8,
    had_driver: u8,
    boot_driver: u8,
    pre_esid: u8,
    tmpm: u8,
    microcode: u8,
    soc_driver: u8,
    asp_os_driver: u8,
    fhp_driver: u8,
    dpe_driver: u8,
    arg: u8,
}

impl EtcbVersion {
    /// Product these bytes were parsed as.
    ///
    /// This is [`Generation::VeniceSp7`].
    pub fn generation(self) -> Generation {
        self.generation
    }

    /// SVN of the IP Key Manager firmware. Bits 7:0.
    pub fn ip_key_manager(self) -> u8 {
        self.ip_key_manager
    }

    /// SVN of the MP1 power-management firmware. Bits 15:8.
    pub fn mp1(self) -> u8 {
        self.mp1
    }

    /// SVN of the AMD Root of Trust FMC. Bits 23:16.
    pub fn art_fmc(self) -> u8 {
        self.art_fmc
    }

    /// SVN of the AMD Root of Trust runtime. Bits 31:24.
    pub fn art_rt(self) -> u8 {
        self.art_rt
    }

    /// SVN of the High Availability and Debuggability firmware. Bits 39:32.
    pub fn had_driver(self) -> u8 {
        self.had_driver
    }

    /// SVN of the driver-boot firmware. Bits 47:40.
    pub fn boot_driver(self) -> u8 {
        self.boot_driver
    }

    /// SVN of the PreEsid driver firmware. Bits 55:48.
    pub fn pre_esid(self) -> u8 {
        self.pre_esid
    }

    /// SVN of the TMPM firmware. Bits 63:56.
    pub fn tmpm(self) -> u8 {
        self.tmpm
    }

    /// Lowest microcode patch level of all cores. Bits 71:64.
    pub fn microcode(self) -> u8 {
        self.microcode
    }

    /// SVN of the SoC driver firmware. Bits 79:72.
    pub fn soc_driver(self) -> u8 {
        self.soc_driver
    }

    /// SVN of the ASP OS driver firmware. Bits 87:80.
    pub fn asp_os_driver(self) -> u8 {
        self.asp_os_driver
    }

    /// SVN of the FHP driver firmware. Bits 95:88.
    pub fn fhp_driver(self) -> u8 {
        self.fhp_driver
    }

    /// SVN of the DPE driver firmware. Bits 103:96.
    pub fn dpe_driver(self) -> u8 {
        self.dpe_driver
    }

    /// SVN of the AMD Root Guest. Bits 111:104.
    pub fn arg(self) -> u8 {
        self.arg
    }
}

impl Decoder<Generation> for EtcbVersion {
    type Error = EtcbError;

    const LEN: Option<usize> = Some(32);

    /// Read a Venice `ETCB_VERSION`.
    ///
    /// Any product other than [`Generation::VeniceSp7`] is an error. Bytes 14
    /// through 31 must be zero.
    fn decode(input: &mut Cursor<'_>, generation: Generation) -> Result<Self, Self::Error> {
        require_venice(generation)?;
        let ip_key_manager = input.read_bytes()?;
        let mp1 = input.read_bytes()?;
        let art_fmc = input.read_bytes()?;
        let art_rt = input.read_bytes()?;
        let had_driver = input.read_bytes()?;
        let boot_driver = input.read_bytes()?;
        let pre_esid = input.read_bytes()?;
        let tmpm = input.read_bytes()?;
        let microcode = input.read_bytes()?;
        let soc_driver = input.read_bytes()?;
        let asp_os_driver = input.read_bytes()?;
        let fhp_driver = input.read_bytes()?;
        let dpe_driver = input.read_bytes()?;
        let arg = input.read_bytes()?;
        input.skip_bytes(18)?;
        Ok(Self {
            generation,
            ip_key_manager,
            mp1,
            art_fmc,
            art_rt,
            had_driver,
            boot_driver,
            pre_esid,
            tmpm,
            microcode,
            soc_driver,
            asp_os_driver,
            fhp_driver,
            dpe_driver,
            arg,
        })
    }
}

impl Encoder<Generation> for EtcbVersion {
    type Error = EtcbError;

    /// Append the 32-byte Venice layout.
    ///
    /// `generation` must be [`Generation::VeniceSp7`]. Reserved bytes are
    /// written as zero.
    fn encode(&self, output: &mut Vec<u8>, generation: Generation) -> Result<(), Self::Error> {
        require_venice(generation)?;
        output.write_bytes(&self.ip_key_manager, ())?;
        output.write_bytes(&self.mp1, ())?;
        output.write_bytes(&self.art_fmc, ())?;
        output.write_bytes(&self.art_rt, ())?;
        output.write_bytes(&self.had_driver, ())?;
        output.write_bytes(&self.boot_driver, ())?;
        output.write_bytes(&self.pre_esid, ())?;
        output.write_bytes(&self.tmpm, ())?;
        output.write_bytes(&self.microcode, ())?;
        output.write_bytes(&self.soc_driver, ())?;
        output.write_bytes(&self.asp_os_driver, ())?;
        output.write_bytes(&self.fhp_driver, ())?;
        output.write_bytes(&self.dpe_driver, ())?;
        output.write_bytes(&self.arg, ())?;
        output.skip_bytes(18);
        Ok(())
    }
}

fn require_venice(generation: Generation) -> Result<(), EtcbError> {
    match generation {
        Generation::VeniceSp7 => Ok(()),
        generation => Err(EtcbError::UnsupportedGeneration { generation }),
    }
}

#[cfg(test)]
mod tests {
    use sev_core::parser::{ByteParser, ParseError};

    use super::*;

    fn sample_bytes() -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().take(14).enumerate() {
            *byte = (index + 1) as u8;
        }
        bytes
    }

    #[test]
    fn venice_sp7_round_trip_places_each_svn() {
        let bytes = sample_bytes();
        let etcb = EtcbVersion::from_bytes_with(&bytes, Generation::VeniceSp7).unwrap();
        assert_eq!(etcb.generation(), Generation::VeniceSp7);
        assert_eq!(etcb.ip_key_manager(), 1);
        assert_eq!(etcb.mp1(), 2);
        assert_eq!(etcb.art_fmc(), 3);
        assert_eq!(etcb.art_rt(), 4);
        assert_eq!(etcb.had_driver(), 5);
        assert_eq!(etcb.boot_driver(), 6);
        assert_eq!(etcb.pre_esid(), 7);
        assert_eq!(etcb.tmpm(), 8);
        assert_eq!(etcb.microcode(), 9);
        assert_eq!(etcb.soc_driver(), 10);
        assert_eq!(etcb.asp_os_driver(), 11);
        assert_eq!(etcb.fhp_driver(), 12);
        assert_eq!(etcb.dpe_driver(), 13);
        assert_eq!(etcb.arg(), 14);
        assert_eq!(etcb.to_bytes_with(Generation::VeniceSp7).unwrap(), bytes);
    }

    #[test]
    fn rejects_a_non_venice_product() {
        let bytes = sample_bytes();
        for generation in [
            Generation::Milan,
            Generation::Genoa,
            Generation::Bergamo,
            Generation::Siena,
            Generation::Turin,
            Generation::Sorano,
        ] {
            assert_eq!(
                EtcbVersion::from_bytes_with(&bytes, generation).unwrap_err(),
                EtcbError::UnsupportedGeneration { generation }
            );
        }

        let etcb = EtcbVersion::from_bytes_with(&bytes, Generation::VeniceSp7).unwrap();
        assert_eq!(
            etcb.to_bytes_with(Generation::Turin).unwrap_err(),
            EtcbError::UnsupportedGeneration {
                generation: Generation::Turin,
            }
        );
    }

    #[test]
    fn rejects_a_non_zero_reserved_byte() {
        let mut bytes = sample_bytes();
        bytes[14] = 0xFF;
        assert_eq!(
            EtcbVersion::from_bytes_with(&bytes, Generation::VeniceSp7).unwrap_err(),
            EtcbError::Parse(ParseError::NonZeroReserved { at: 14, len: 18 })
        );
    }

    #[test]
    fn parser_rejects_a_short_buffer() {
        let err = EtcbVersion::from_bytes_with(&[0u8; 8], Generation::VeniceSp7).unwrap_err();
        assert_eq!(
            err,
            EtcbError::Parse(ParseError::LengthMismatch {
                expected: 32,
                actual: 8,
            })
        );
    }
}
