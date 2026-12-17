// SPDX-License-Identifier: Apache-2.0

//! SNP TCB version.
//!
//! [`Decoder`] and [`Encoder`] both take a [`Generation`].
//! [`ByteParser`](sev_core::parser::ByteParser) then provides
//! [`from_bytes_with`](sev_core::parser::ByteParser::from_bytes_with) and
//! [`to_bytes_with`](sev_core::parser::ByteParser::to_bytes_with). The
//! per-generation layouts stay private. This module does not read the CPU
//! that is compiling or running the process.

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder};

use crate::Generation;

pub use crate::error::TcbError;

/// Security version numbers of the SNP trusted computing base.
///
/// Build one with [`ByteParser::from_bytes_with`](sev_core::parser::ByteParser::from_bytes_with).
/// The accessors return the same component on every product. A component the
/// product does not encode is [`None`].
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::{Generation, TcbVersion};
///
/// let bytes = [0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x03, 0x04];
/// let tcb = TcbVersion::from_bytes_with(&bytes, Generation::Milan).unwrap();
/// assert_eq!(tcb.bootloader(), Some(0x01));
/// assert_eq!(tcb.snp(), 0x03);
/// assert_eq!(tcb.to_bytes_with(Generation::Milan).unwrap(), bytes);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TcbVersion {
    generation: Generation,
    components: Components,
}

/// Layout selected by [`Generation::cc_generation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Components {
    /// ABI 1.59 Table 5. Milan, and Genoa with Bergamo and Siena.
    Legacy {
        bootloader: u8,
        tee: u8,
        snp: u8,
        microcode: u8,
    },
    /// ABI 1.59 Table 4. Turin and Sorano.
    Turin {
        fmc: u8,
        bootloader: u8,
        tee: u8,
        snp: u8,
        microcode: u8,
    },
    /// ABI 1.59 Table 3. Venice SP7.
    Venice { fmc: u8, tee: u8, snp: u8 },
}

impl TcbVersion {
    /// Product these bytes were parsed as.
    ///
    /// This is the value passed to
    /// [`from_bytes_with`](sev_core::parser::ByteParser::from_bytes_with),
    /// including a product that shares its layout with a CC root.
    pub fn generation(self) -> Generation {
        self.generation
    }

    /// SNP firmware security version number.
    pub fn snp(self) -> u8 {
        match self.components {
            Components::Legacy { snp, .. }
            | Components::Turin { snp, .. }
            | Components::Venice { snp, .. } => snp,
        }
    }

    /// ASP operating system security version number.
    pub fn tee(self) -> u8 {
        match self.components {
            Components::Legacy { tee, .. }
            | Components::Turin { tee, .. }
            | Components::Venice { tee, .. } => tee,
        }
    }

    /// ASP bootloader security version number.
    ///
    /// [`None`] for Venice, which removed the ASP bootloader.
    pub fn bootloader(self) -> Option<u8> {
        match self.components {
            Components::Legacy { bootloader, .. } | Components::Turin { bootloader, .. } => {
                Some(bootloader)
            }
            Components::Venice { .. } => None,
        }
    }

    /// Lowest microcode patch level of all cores.
    ///
    /// [`None`] for Venice. Venice records the microcode patch in the extended
    /// TCB instead.
    pub fn microcode(self) -> Option<u8> {
        match self.components {
            Components::Legacy { microcode, .. } | Components::Turin { microcode, .. } => {
                Some(microcode)
            }
            Components::Venice { .. } => None,
        }
    }

    /// ASP FMC firmware security version number.
    ///
    /// [`None`] for Milan and Genoa.
    pub fn fmc(self) -> Option<u8> {
        match self.components {
            Components::Turin { fmc, .. } | Components::Venice { fmc, .. } => Some(fmc),
            Components::Legacy { .. } => None,
        }
    }
}

impl Decoder<Generation> for TcbVersion {
    type Error = TcbError;

    const LEN: Option<usize> = Some(8);

    /// Read the layout selected by [`Generation::cc_generation`].
    ///
    /// Milan and Genoa use ABI 1.59 Table 5. Turin uses Table 4. Venice SP7
    /// uses Table 3. Bergamo and Siena use the Genoa layout. Sorano uses the
    /// Turin layout. A non-zero reserved byte is an error.
    fn decode(input: &mut Cursor<'_>, generation: Generation) -> Result<Self, Self::Error> {
        let components = match generation.cc_generation() {
            Generation::Milan | Generation::Genoa => Components::decode_legacy(input)?,
            Generation::Turin => Components::decode_turin(input)?,
            Generation::VeniceSp7 => Components::decode_venice(input)?,
            Generation::Bergamo | Generation::Siena | Generation::Sorano => {
                unreachable!("cc_generation maps these to a root")
            }
        };
        Ok(Self {
            generation,
            components,
        })
    }
}

impl Encoder<Generation> for TcbVersion {
    type Error = TcbError;

    /// Append the 8-byte layout of the product stored in this value.
    ///
    /// `generation` must use that same layout. A product that shares a CC root
    /// does: Bergamo and Siena encode as Genoa, and Sorano encodes as Turin.
    /// Reserved bytes are written as zero.
    fn encode(&self, output: &mut Vec<u8>, generation: Generation) -> Result<(), Self::Error> {
        if generation.cc_generation() != self.generation.cc_generation() {
            return Err(TcbError::LayoutMismatch {
                value: self.generation,
                requested: generation,
            });
        }
        match self.components {
            Components::Legacy {
                bootloader,
                tee,
                snp,
                microcode,
            } => {
                output.write_bytes(&bootloader, ())?;
                output.write_bytes(&tee, ())?;
                output.skip_bytes(4);
                output.write_bytes(&snp, ())?;
                output.write_bytes(&microcode, ())?;
            }
            Components::Turin {
                fmc,
                bootloader,
                tee,
                snp,
                microcode,
            } => {
                output.write_bytes(&fmc, ())?;
                output.write_bytes(&bootloader, ())?;
                output.write_bytes(&tee, ())?;
                output.write_bytes(&snp, ())?;
                output.skip_bytes(3);
                output.write_bytes(&microcode, ())?;
            }
            Components::Venice { fmc, tee, snp } => {
                output.write_bytes(&fmc, ())?;
                output.write_bytes(&tee, ())?;
                output.write_bytes(&snp, ())?;
                output.skip_bytes(5);
            }
        }
        Ok(())
    }
}

impl Components {
    fn decode_legacy(input: &mut Cursor<'_>) -> Result<Self, TcbError> {
        let bootloader = input.read_bytes()?;
        let tee = input.read_bytes()?;
        input.skip_bytes(4)?;
        let snp = input.read_bytes()?;
        let microcode = input.read_bytes()?;
        Ok(Self::Legacy {
            bootloader,
            tee,
            snp,
            microcode,
        })
    }

    fn decode_turin(input: &mut Cursor<'_>) -> Result<Self, TcbError> {
        let fmc = input.read_bytes()?;
        let bootloader = input.read_bytes()?;
        let tee = input.read_bytes()?;
        let snp = input.read_bytes()?;
        input.skip_bytes(3)?;
        let microcode = input.read_bytes()?;
        Ok(Self::Turin {
            fmc,
            bootloader,
            tee,
            snp,
            microcode,
        })
    }

    fn decode_venice(input: &mut Cursor<'_>) -> Result<Self, TcbError> {
        let fmc = input.read_bytes()?;
        let tee = input.read_bytes()?;
        let snp = input.read_bytes()?;
        input.skip_bytes(5)?;
        Ok(Self::Venice { fmc, tee, snp })
    }
}

#[cfg(test)]
mod tests {
    use sev_core::parser::{ByteParser, ParseError};

    use super::*;

    fn parse(bytes: &[u8; 8], generation: Generation) -> TcbVersion {
        TcbVersion::from_bytes_with(bytes, generation).unwrap()
    }

    #[test]
    fn milan_and_genoa_use_the_legacy_layout() {
        let bytes = [0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x03, 0x04];
        for generation in [Generation::Milan, Generation::Genoa] {
            let tcb = parse(&bytes, generation);
            assert_eq!(tcb.generation(), generation);
            assert_eq!(tcb.bootloader(), Some(0x01));
            assert_eq!(tcb.tee(), 0x02);
            assert_eq!(tcb.snp(), 0x03);
            assert_eq!(tcb.microcode(), Some(0x04));
            assert_eq!(tcb.fmc(), None);
            assert_eq!(tcb.to_bytes_with(generation).unwrap(), bytes);
        }
    }

    #[test]
    fn bergamo_and_siena_use_the_genoa_layout() {
        let bytes = [0x0A, 0x0B, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0D];
        for generation in [Generation::Bergamo, Generation::Siena] {
            let tcb = parse(&bytes, generation);
            assert_eq!(tcb.generation(), generation);
            assert_eq!(tcb.bootloader(), Some(0x0A));
            assert_eq!(tcb.fmc(), None);
            assert_eq!(tcb.to_bytes_with(Generation::Genoa).unwrap(), bytes);
        }
    }

    #[test]
    fn turin_and_sorano_use_the_turin_layout() {
        let bytes = [0x11, 0x12, 0x13, 0x14, 0x00, 0x00, 0x00, 0x15];
        for generation in [Generation::Turin, Generation::Sorano] {
            let tcb = parse(&bytes, generation);
            assert_eq!(tcb.generation(), generation);
            assert_eq!(tcb.fmc(), Some(0x11));
            assert_eq!(tcb.bootloader(), Some(0x12));
            assert_eq!(tcb.tee(), 0x13);
            assert_eq!(tcb.snp(), 0x14);
            assert_eq!(tcb.microcode(), Some(0x15));
            assert_eq!(tcb.to_bytes_with(Generation::Turin).unwrap(), bytes);
        }
    }

    #[test]
    fn venice_sp7_omits_bootloader_and_microcode() {
        let bytes = [0x21, 0x22, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00];
        let tcb = parse(&bytes, Generation::VeniceSp7);
        assert_eq!(tcb.fmc(), Some(0x21));
        assert_eq!(tcb.tee(), 0x22);
        assert_eq!(tcb.snp(), 0x23);
        assert_eq!(tcb.bootloader(), None);
        assert_eq!(tcb.microcode(), None);
        assert_eq!(tcb.to_bytes_with(Generation::VeniceSp7).unwrap(), bytes);
    }

    #[test]
    fn rejects_a_non_zero_reserved_byte() {
        let err = TcbVersion::from_bytes_with(
            &[0x01, 0x02, 0x7F, 0x00, 0x00, 0x00, 0x03, 0x04],
            Generation::Milan,
        )
        .unwrap_err();
        assert_eq!(
            err,
            TcbError::Parse(ParseError::NonZeroReserved { at: 2, len: 4 })
        );
        assert_eq!(
            TcbVersion::from_bytes_with(
                &[0x11, 0x12, 0x13, 0x14, 0x01, 0x00, 0x00, 0x15],
                Generation::Sorano,
            )
            .unwrap_err(),
            TcbError::Parse(ParseError::NonZeroReserved { at: 4, len: 3 })
        );
        assert_eq!(
            TcbVersion::from_bytes_with(
                &[0x21, 0x22, 0x23, 0x00, 0x00, 0x00, 0x00, 0x01],
                Generation::VeniceSp7,
            )
            .unwrap_err(),
            TcbError::Parse(ParseError::NonZeroReserved { at: 3, len: 5 })
        );
    }

    #[test]
    fn encode_rejects_a_different_layout() {
        let tcb = parse(
            &[0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x03, 0x04],
            Generation::Milan,
        );
        assert_eq!(
            tcb.to_bytes_with(Generation::Turin).unwrap_err(),
            TcbError::LayoutMismatch {
                value: Generation::Milan,
                requested: Generation::Turin,
            }
        );
    }

    #[test]
    fn decode_from_a_cursor() {
        let bytes = [0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x03, 0x04];
        let mut input = Cursor::new(&bytes);
        let decoded: TcbVersion = input.read_bytes_with(Generation::Genoa).unwrap();
        assert_eq!(decoded.generation(), Generation::Genoa);
        assert_eq!(decoded.snp(), 0x03);
        assert!(input.is_empty());
    }

    #[test]
    fn parser_rejects_a_short_buffer() {
        let err = TcbVersion::from_bytes_with(&[0x01, 0x02], Generation::Milan).unwrap_err();
        assert_eq!(
            err,
            TcbError::Parse(ParseError::LengthMismatch {
                expected: 8,
                actual: 2,
            })
        );

        let mut input = Cursor::new(&[0x01, 0x02]);
        let err = TcbVersion::decode(&mut input, Generation::Milan).unwrap_err();
        assert_eq!(
            err,
            TcbError::Parse(ParseError::UnexpectedEof { needed: 4 })
        );
        assert_eq!(input.position(), 2);
    }
}
