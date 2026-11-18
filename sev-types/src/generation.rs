// SPDX-License-Identifier: Apache-2.0

//! EPYC product line.
//!
//! [`Generation::from_fms`] uses family and model and returns the CC root
//! certificate generation. [`Generation::from_fms_pkg`] also takes the package
//! type and separates products that share a model range. This module does not
//! read the CPU that is compiling or running the process.

use std::{fmt, str::FromStr};

pub use crate::error::{GenerationError, UnknownGenerationName};

/// EPYC product line for an SNP processor.
///
/// [`Generation::cc_generation`] is the CC root certificate generation.
/// [`Generation::kds_name`] is the KDS path segment for that root.
/// [`Display`](fmt::Display) and [`FromStr`] use the literal product name.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Generation {
    /// Family 19h, models 00h–0Fh. Socket SP3. Root: Milan.
    Milan,
    /// Family 19h, models 10h–1Fh. Socket SP5. Root: Genoa.
    Genoa,
    /// Family 19h, models A0h–AFh, package type 4h. Socket SP5. Root: Genoa.
    Bergamo,
    /// Family 19h, models A0h–AFh, package type 8h. Socket SP6. Root: Genoa.
    Siena,
    /// Family 1Ah, models 00h–1Fh, package type 4h. Socket SP5. Root: Turin.
    Turin,
    /// Family 1Ah, models 00h–1Fh, package type 8h. Socket SP6. Root: Turin.
    Sorano,
    /// Family 1Ah, models 50h–5Fh and C0h–CFh, package type 2h. Socket SP7.
    /// Root: Venice SP7.
    VeniceSp7,
}

impl Generation {
    /// Map a CPUID family, model, and stepping to the CC root generation.
    ///
    /// `family` and `model` are the combined values stored in `CPUID_FAM_ID`
    /// and `CPUID_MOD_ID`. `stepping` is `CPUID_STEP` and does not select the
    /// generation.
    ///
    /// Family 19h models 00h–0Fh return [`Generation::Milan`]. Models 10h–1Fh
    /// and A0h–AFh return [`Generation::Genoa`]. Family 1Ah models 00h–1Fh
    /// return [`Generation::Turin`]. Models 50h–5Fh and C0h–CFh return
    /// [`Generation::VeniceSp7`].
    ///
    /// Venice SP8 has no known model range, so these models are reported as
    /// Venice SP7 until SP8 is identified. [`Generation::from_fms_pkg`] rejects
    /// any package type other than `2h` for Venice.
    ///
    /// # Examples
    ///
    /// ```
    /// use sev_types::Generation;
    ///
    /// let generation = Generation::from_fms(0x19, 0xA0, 0x01).unwrap();
    /// assert_eq!(generation, Generation::Genoa);
    /// ```
    pub fn from_fms(family: u8, model: u8, stepping: u8) -> Result<Self, GenerationError> {
        match (family, model) {
            (0x19, 0x00..=0x0F) => Ok(Self::Milan),
            (0x19, 0x10..=0x1F | 0xA0..=0xAF) => Ok(Self::Genoa),
            (0x1A, 0x00..=0x1F) => Ok(Self::Turin),
            (0x1A, 0x50..=0x5F | 0xC0..=0xCF) => Ok(Self::VeniceSp7),
            _ => Err(GenerationError::UnknownProduct {
                family,
                model,
                stepping,
            }),
        }
    }

    /// Map a CPUID family, model, stepping, and package type to a product.
    ///
    /// `pkg_type` is CPUID `8000_0001` EBX bits 31:28. On the shared model
    /// ranges, 4h selects the SP5 product and 8h selects the SP6 product.
    /// Venice SP7 requires `2h`. Milan and Genoa ignore the package type.
    /// Any other value on a range that needs one is an error.
    ///
    /// # Examples
    ///
    /// ```
    /// use sev_types::Generation;
    ///
    /// let generation = Generation::from_fms_pkg(0x19, 0xA0, 0x01, 0x4).unwrap();
    /// assert_eq!(generation, Generation::Bergamo);
    /// assert_eq!(generation.cc_generation(), Generation::Genoa);
    /// ```
    pub fn from_fms_pkg(
        family: u8,
        model: u8,
        stepping: u8,
        pkg_type: u8,
    ) -> Result<Self, GenerationError> {
        let product = match (family, model, pkg_type) {
            (0x19, 0x00..=0x0F, _) => Self::Milan,
            (0x19, 0x10..=0x1F, _) => Self::Genoa,
            (0x19, 0xA0..=0xAF, 0x4) => Self::Bergamo,
            (0x19, 0xA0..=0xAF, 0x8) => Self::Siena,
            (0x1A, 0x00..=0x1F, 0x4) => Self::Turin,
            (0x1A, 0x00..=0x1F, 0x8) => Self::Sorano,
            (0x1A, 0x50..=0x5F | 0xC0..=0xCF, 0x2) => Self::VeniceSp7,
            (0x19, 0xA0..=0xAF, _)
            | (0x1A, 0x00..=0x1F, _)
            | (0x1A, 0x50..=0x5F, _)
            | (0x1A, 0xC0..=0xCF, _) => {
                return Err(GenerationError::UnknownPkgType {
                    family,
                    model,
                    stepping,
                    pkg_type,
                })
            }
            _ => {
                return Err(GenerationError::UnknownProduct {
                    family,
                    model,
                    stepping,
                })
            }
        };
        Ok(product)
    }

    /// CC root certificate generation for this product.
    ///
    /// [`Bergamo`](Generation::Bergamo) and [`Siena`](Generation::Siena) use the
    /// Genoa root. [`Sorano`](Generation::Sorano) uses the Turin root.
    pub fn cc_generation(self) -> Self {
        match self {
            Self::Bergamo | Self::Siena => Self::Genoa,
            Self::Sorano => Self::Turin,
            other => other,
        }
    }

    /// KDS path segment for this product's CC root certificate.
    ///
    /// The KDS path for Venice SP7 is `"Venice"`. That has not been checked
    /// against the live service.
    pub fn kds_name(self) -> &'static str {
        match self.cc_generation() {
            Self::Milan => "Milan",
            Self::Genoa => "Genoa",
            Self::Turin => "Turin",
            Self::VeniceSp7 => "Venice",
            Self::Bergamo | Self::Siena | Self::Sorano => {
                unreachable!("cc_generation maps these to a root")
            }
        }
    }

    /// Parse a KDS path segment, ignoring ASCII case.
    ///
    /// Accepts the root names Milan, Genoa, Turin, and Venice. `"Venice"` is
    /// [`Generation::VeniceSp7`].
    pub fn from_kds_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "milan" => Some(Self::Milan),
            "genoa" => Some(Self::Genoa),
            "turin" => Some(Self::Turin),
            "venice" => Some(Self::VeniceSp7),
            _ => None,
        }
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Milan => "Milan",
            Self::Genoa => "Genoa",
            Self::Bergamo => "Bergamo",
            Self::Siena => "Siena",
            Self::Turin => "Turin",
            Self::Sorano => "Sorano",
            Self::VeniceSp7 => "Venice SP7",
        })
    }
}

impl FromStr for Generation {
    type Err = UnknownGenerationName;

    /// Parse the literal product name, ignoring ASCII case.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "milan" => Ok(Self::Milan),
            "genoa" => Ok(Self::Genoa),
            "bergamo" => Ok(Self::Bergamo),
            "siena" => Ok(Self::Siena),
            "turin" => Ok(Self::Turin),
            "sorano" => Ok(Self::Sorano),
            "venice sp7" => Ok(Self::VeniceSp7),
            _ => Err(UnknownGenerationName {
                name: s.to_string(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_fms_returns_the_cc_root_generation() {
        let cases: &[(u8, u8, Generation)] = &[
            (0x19, 0x00, Generation::Milan),
            (0x19, 0x0F, Generation::Milan),
            (0x19, 0x10, Generation::Genoa),
            (0x19, 0x1F, Generation::Genoa),
            (0x19, 0xA0, Generation::Genoa),
            (0x19, 0xAF, Generation::Genoa),
            (0x1A, 0x00, Generation::Turin),
            (0x1A, 0x1F, Generation::Turin),
            (0x1A, 0x50, Generation::VeniceSp7),
            (0x1A, 0x5F, Generation::VeniceSp7),
            (0x1A, 0xC0, Generation::VeniceSp7),
            (0x1A, 0xCF, Generation::VeniceSp7),
        ];
        for &(family, model, expected) in cases {
            assert_eq!(
                Generation::from_fms(family, model, 0x01).unwrap(),
                expected,
                "family {family:#x} model {model:#x}"
            );
        }
    }

    #[test]
    fn from_fms_pkg_splits_shared_model_ranges() {
        assert_eq!(
            Generation::from_fms_pkg(0x19, 0xA0, 0x01, 0x4).unwrap(),
            Generation::Bergamo
        );
        assert_eq!(
            Generation::from_fms_pkg(0x19, 0xAF, 0x01, 0x8).unwrap(),
            Generation::Siena
        );
        assert_eq!(
            Generation::from_fms_pkg(0x1A, 0x00, 0x01, 0x4).unwrap(),
            Generation::Turin
        );
        assert_eq!(
            Generation::from_fms_pkg(0x1A, 0x1F, 0x01, 0x8).unwrap(),
            Generation::Sorano
        );
        assert_eq!(
            Generation::from_fms_pkg(0x1A, 0x50, 0x01, 0x2).unwrap(),
            Generation::VeniceSp7
        );
        assert_eq!(
            Generation::from_fms_pkg(0x1A, 0xC0, 0x01, 0x2).unwrap(),
            Generation::VeniceSp7
        );
    }

    #[test]
    fn from_fms_pkg_ignores_pkg_type_for_milan_and_genoa() {
        assert_eq!(
            Generation::from_fms_pkg(0x19, 0x01, 0x01, 0x4).unwrap(),
            Generation::Milan
        );
        assert_eq!(
            Generation::from_fms_pkg(0x19, 0x11, 0x01, 0x8).unwrap(),
            Generation::Genoa
        );
    }

    #[test]
    fn from_fms_pkg_rejects_unknown_pkg_types() {
        let err = Generation::from_fms_pkg(0x19, 0xA0, 0x02, 0x1).unwrap_err();
        assert_eq!(
            err,
            GenerationError::UnknownPkgType {
                family: 0x19,
                model: 0xA0,
                stepping: 0x02,
                pkg_type: 0x1,
            }
        );
        assert!(matches!(
            Generation::from_fms_pkg(0x1A, 0x10, 0x01, 0x0),
            Err(GenerationError::UnknownPkgType { .. })
        ));
        assert!(matches!(
            Generation::from_fms_pkg(0x1A, 0x50, 0x01, 0x4),
            Err(GenerationError::UnknownPkgType { .. })
        ));
        assert!(matches!(
            Generation::from_fms_pkg(0x19, 0x20, 0x01, 0x4),
            Err(GenerationError::UnknownProduct { .. })
        ));
    }

    #[test]
    fn stepping_does_not_select_the_product_line() {
        assert_eq!(
            Generation::from_fms(0x1A, 0x50, 0x00).unwrap(),
            Generation::from_fms(0x1A, 0x50, 0x0F).unwrap()
        );
    }

    #[test]
    fn rejects_unknown_family_and_model() {
        let err = Generation::from_fms(0x17, 0x01, 0x02).unwrap_err();
        assert_eq!(
            err,
            GenerationError::UnknownProduct {
                family: 0x17,
                model: 0x01,
                stepping: 0x02,
            }
        );
        assert!(Generation::from_fms(0x19, 0x20, 0).is_err());
        assert!(Generation::from_fms(0x1A, 0x20, 0).is_err());
        assert!(Generation::from_fms(0x1A, 0x90, 0).is_err());
    }

    #[test]
    fn cc_generation_and_kds_name_collapse_to_the_root() {
        assert_eq!(Generation::Bergamo.cc_generation(), Generation::Genoa);
        assert_eq!(Generation::Siena.cc_generation(), Generation::Genoa);
        assert_eq!(Generation::Sorano.cc_generation(), Generation::Turin);
        assert_eq!(Generation::Turin.cc_generation(), Generation::Turin);
        assert_eq!(Generation::VeniceSp7.cc_generation(), Generation::VeniceSp7);
        assert_eq!(Generation::Bergamo.kds_name(), "Genoa");
        assert_eq!(Generation::Siena.kds_name(), "Genoa");
        assert_eq!(Generation::Sorano.kds_name(), "Turin");
        assert_eq!(Generation::VeniceSp7.kds_name(), "Venice");
    }

    #[test]
    fn from_kds_name_returns_the_root_generation() {
        assert_eq!(Generation::from_kds_name("Genoa"), Some(Generation::Genoa));
        assert_eq!(Generation::from_kds_name("genoa"), Some(Generation::Genoa));
        assert_eq!(Generation::from_kds_name("Turin"), Some(Generation::Turin));
        assert_eq!(Generation::from_kds_name("Milan"), Some(Generation::Milan));
        assert_eq!(
            Generation::from_kds_name("Venice"),
            Some(Generation::VeniceSp7)
        );
        assert_eq!(Generation::from_kds_name("Siena"), None);
        assert_eq!(Generation::from_kds_name("Bergamo"), None);
        assert_eq!(Generation::from_kds_name("Sorano"), None);
    }

    #[test]
    fn kds_round_trip_matches_the_cc_generation() {
        for generation in [
            Generation::Milan,
            Generation::Genoa,
            Generation::Bergamo,
            Generation::Siena,
            Generation::Turin,
            Generation::Sorano,
            Generation::VeniceSp7,
        ] {
            let parsed = Generation::from_kds_name(generation.kds_name()).unwrap();
            assert_eq!(parsed, generation.cc_generation());
        }
    }

    #[test]
    fn display_and_from_str_round_trip() {
        for generation in [
            Generation::Milan,
            Generation::Genoa,
            Generation::Bergamo,
            Generation::Siena,
            Generation::Turin,
            Generation::Sorano,
            Generation::VeniceSp7,
        ] {
            let name = generation.to_string();
            assert_eq!(name.parse::<Generation>().unwrap(), generation);
        }
    }

    #[test]
    fn from_str_ignores_case_and_rejects_unknown_names() {
        assert_eq!("BERGAMO".parse::<Generation>(), Ok(Generation::Bergamo));
        assert_eq!("siena".parse::<Generation>(), Ok(Generation::Siena));
        assert_eq!("sorano".parse::<Generation>(), Ok(Generation::Sorano));
        assert_eq!(
            "venice sp7".parse::<Generation>(),
            Ok(Generation::VeniceSp7)
        );
        assert_eq!(
            "Naples".parse::<Generation>(),
            Err(UnknownGenerationName {
                name: "Naples".to_string()
            })
        );
    }
}
