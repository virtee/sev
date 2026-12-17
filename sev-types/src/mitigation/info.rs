// SPDX-License-Identifier: Apache-2.0

//! Per-generation meaning of each mitigation vector bit.

use std::iter::FromIterator;

use sev_core::parser::ByteParser;

use super::MitigationVector;
use crate::{FirmwareVersion, Generation};

/// How deploying a mitigation affects a running host.
///
/// This is the table's `Impactful` column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MitigationImpact {
    /// Not impactful.
    NoImpact,
    /// Not impactful, but the host kernel must be updated.
    KernelUpdate,
    /// The RMP must be re-initialized.
    RmpReinit,
    /// A new BIOS is required.
    NewBios,
    /// Affects CXL.
    Cxl,
    /// Not yet determined.
    Tbd,
}

/// One mitigation vector bit on one EPYC generation.
///
/// # Examples
///
/// ```
/// use sev_types::{Generation, MitigationInfo, MitigationVector};
///
/// let vector = MitigationVector::new(1 << 12);
/// let set: Vec<_> = vector.mitigations(Generation::Milan).collect();
/// assert_eq!(set.len(), 1);
/// assert_eq!(set[0].bit(), 12);
/// assert_eq!(set[0].description(), "TLB flush problem with RMPUPDATE");
/// assert_eq!(MitigationInfo::get(Generation::Milan, 12), Some(set[0]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MitigationInfo {
    bit: u8,
    description: &'static str,
    cves: &'static [&'static str],
    public_bulletins: &'static [&'static str],
    firmware: Option<(u8, u8, u8)>,
    snp_spl: Option<u8>,
    impact: MitigationImpact,
    notes: &'static str,
}

impl MitigationInfo {
    /// Every assignment for `generation`, lowest bit first.
    pub fn all(generation: Generation) -> &'static [MitigationInfo] {
        match generation {
            Generation::Milan => MILAN,
            Generation::Genoa | Generation::Bergamo | Generation::Siena => GENOA,
            Generation::Turin | Generation::Sorano => TURIN,
            Generation::VeniceSp7 => VENICE,
        }
    }

    /// The assignment for `bit` on `generation`, if that bit is assigned.
    pub fn get(generation: Generation, bit: u32) -> Option<&'static MitigationInfo> {
        Self::all(generation)
            .iter()
            .find(|info| u32::from(info.bit) == bit)
    }

    /// Bit position in the vector.
    pub fn bit(&self) -> u8 {
        self.bit
    }

    /// A vector with only this bit set.
    pub fn mask(&self) -> MitigationVector {
        MitigationVector::new(1 << self.bit)
    }

    /// Short description of the bug.
    pub fn description(&self) -> &'static str {
        self.description
    }

    /// CVE identifiers. Empty when none are listed.
    pub fn cves(&self) -> &'static [&'static str] {
        self.cves
    }

    /// Public AMD security bulletins. Empty when none are published.
    pub fn public_bulletins(&self) -> &'static [&'static str] {
        self.public_bulletins
    }

    /// First SEV firmware version with the mitigation.
    ///
    /// `None` when the bit is not tied to a firmware release.
    pub fn firmware(&self) -> Option<FirmwareVersion> {
        let (major, minor, build) = self.firmware?;
        FirmwareVersion::from_bytes(&[build, minor, major]).ok()
    }

    /// SNP security patch level (SPL) that carries the mitigation.
    ///
    /// `None` when the bit is not tied to an SPL.
    pub fn snp_spl(&self) -> Option<u8> {
        self.snp_spl
    }

    /// How deploying the mitigation affects a running host.
    pub fn impact(&self) -> MitigationImpact {
        self.impact
    }

    /// Free-form notes from the assignment table.
    pub fn notes(&self) -> &'static str {
        self.notes
    }
}

impl From<&MitigationInfo> for MitigationVector {
    /// The vector with only the assignment's bit set.
    fn from(info: &MitigationInfo) -> Self {
        info.mask()
    }
}

impl<'a> FromIterator<&'a MitigationInfo> for MitigationVector {
    /// The union of the assignments' bits.
    fn from_iter<I: IntoIterator<Item = &'a MitigationInfo>>(iter: I) -> Self {
        Self::new(
            iter.into_iter()
                .fold(0, |bits, info| bits | info.mask().bits()),
        )
    }
}

impl MitigationVector {
    /// The assignment this vector names on `generation`.
    ///
    /// `None` unless exactly one bit is set and that bit is assigned. Use
    /// [`MitigationVector::mitigations`] for a vector with several bits.
    pub fn info(self, generation: Generation) -> Option<&'static MitigationInfo> {
        if !self.is_single_bit() {
            return None;
        }
        MitigationInfo::get(generation, self.bits().trailing_zeros())
    }

    /// The assignments on `generation` whose bits are set, lowest bit first.
    pub fn mitigations(
        self,
        generation: Generation,
    ) -> impl Iterator<Item = &'static MitigationInfo> {
        MitigationInfo::all(generation)
            .iter()
            .filter(move |info| self.contains(info.mask()))
    }

    /// Bits that are set but have no assignment on `generation`.
    ///
    /// A nonzero result means the platform reports a mitigation this table
    /// does not know about.
    pub fn unknown_bits(self, generation: Generation) -> MitigationVector {
        let known = MitigationInfo::all(generation)
            .iter()
            .fold(0u64, |mask, info| mask | info.mask().bits());
        MitigationVector::new(self.bits() & !known)
    }
}

const NOTE_TLB_FLUSH: &str = "RMPUPDATE flushed only ASID=0, leaving unencrypted guests with stale TLB translations to pages reassigned to an SNP guest.";
const NOTE_PSMASH: &str = "Cross-ASID RMP Metadata Corruption via PSMASH";
const NOTE_ROUND_UP: &str =
    "The ROUND_UP macro had a typo that causing results to be one less than they should be.";
const NOTE_C_BIT: &str =
    "Different encryption keys were used depending on whether the C-bit was set for GCTX_PADDR";
const NOTE_METADATA_UAF: &str =
    "Metadata pages could point to GCTX pages after they've been decommissioned";
const NOTE_CCM: &str = "Broadcast reads only return the first instance of a register, but will hide errors if they are all different.";
const NOTE_STATUS_OVERLAP: &str =
    "The status page overlap check was done with an address containing ASID bits.";
const NOTE_HYPERTRACER: &str =
    "Hypertracer was not properly locked down. An attacker can use this to corrupt the RMP.";
const NOTE_STATIC_AES: &str = "The bootloader used a static key for AES inline encryption. SNP firmware now uses regular AES encryption for guest context pages.";
const NOTE_IOMMU_LOG_SUBPAGE: &str = "SNP firmware validates that no IOMMU logs overlap with any other IOMMU logs. Note, this is table_start to table_end (which get set to FW_IOMMU) not MAX_LENGTH of a log buffer, which is HV_FIXED. The initial fix requires RMP re-init to resolve - regardless if the vulnerability is present. Future plans exist to address this requirement.";
const NOTE_IOMMU_HV_FIXED: &str = "SNP firmware validates that the HV has allocated pages for the max length for the IOMMU log buffers. The actual log pages will be set to FW_IOMMU and the rest of the pages will be set to HV_FIXED. Requires updated kernel (amdsos82+)!!";
const NOTE_TMR: &str = "Requires SMU that can write MSRs (PSPSMC_MSG_UpdateC001MSR) and the updated uCode for this fix to disable RMPUPDATE and writes to VM_HSAVE_PA during RMP initialization.";
const NOTE_CXL: &str = "SEV FW did not enforce CXL memory encryption. Per-CNLI check reads PspMiscMode bit 28 (set = encryption disabled) and fails with SEV_STATUS_INVALID_CONFIG.";

const MILAN: &[MitigationInfo] = &[
    MitigationInfo {
        bit: 0,
        description: "Ucode signature fix",
        cves: &["CVE-2024-36347"],
        public_bulletins: &["AMD-SB-7033"],
        firmware: Some((1, 0x37, 0x1D)),
        snp_spl: Some(0x18),
        impact: MitigationImpact::NewBios,
        notes: "AWS ONLY!! We did a special hack for AWS where new microcode puts a special hash in the S3 save area that SEV checks for (hardcoded).",
    },
    MitigationInfo {
        bit: 1,
        description: "SNP Init TMR fix",
        cves: &["CVE-2025-0033"],
        public_bulletins: &["AMD-SB-3020"],
        firmware: Some((1, 0x37, 0x20)),
        snp_spl: Some(0x1A),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_TMR,
    },
    MitigationInfo {
        bit: 2,
        description: "Mark IOMMU Buf HV_FIXED",
        cves: &["CVE-2023-20585"],
        public_bulletins: &["AMD-SB-3016"],
        firmware: Some((1, 0x37, 0x21)),
        snp_spl: Some(0x1B),
        impact: MitigationImpact::KernelUpdate,
        notes: NOTE_IOMMU_HV_FIXED,
    },
    MitigationInfo {
        bit: 3,
        description: "Correct subpage count for IOMMU Logs",
        cves: &["CVE-2025-0027"],
        public_bulletins: &["AMD-SB-3023", "AMD-SB-5008"],
        firmware: Some((1, 0x3A, 0x02)),
        snp_spl: Some(0x1E),
        impact: MitigationImpact::NoImpact,
        notes: NOTE_IOMMU_LOG_SUBPAGE,
    },
    MitigationInfo {
        bit: 4,
        description: "(Unused, fixed in BL)",
        cves: &["CVE-2024-36309", "CVE-2025-61971", "CVE-2025-54510"],
        public_bulletins: &["AMD-SB-3030", "AMD-SB-3034"],
        firmware: None,
        snp_spl: None,
        impact: MitigationImpact::NewBios,
        notes: "BL firmware locks the NBIO regions and validates that their BAR regions are in MMIO (not DRAM) space. Note, CVE-2025-61972 doesn't apply to Milan, so we were able to hotpatch that one. The initial thinking was that we would have a Verify Mitigation bit where we could verify the memory map in SEV firmware and make sure it was unaffected by the vulnerability and not 'require' users to take a new BIOS/ASP bootloader. But I believe all of our customers said they were ok taking a new BIOS so the SEV team ended up no longer needing to use the bit",
    },
    MitigationInfo {
        bit: 5,
        description: "Static AES inline encryption key",
        cves: &["CVE-2026-0003"],
        public_bulletins: &[],
        firmware: Some((1, 0x3A, 0x02)),
        snp_spl: Some(0x1E),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_STATIC_AES,
    },
    MitigationInfo {
        bit: 6,
        description: "Hypertracer",
        cves: &["CVE-2025-54501"],
        public_bulletins: &["AMD-SB-3054"],
        firmware: Some((1, 0x3A, 0x02)),
        snp_spl: Some(0x1E),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_HYPERTRACER,
    },
    MitigationInfo {
        bit: 7,
        description: "Status Page Overlap",
        cves: &["CVE-2025-62820"],
        public_bulletins: &["AMD-SB-3037"],
        firmware: Some((1, 0x3A, 0x02)),
        snp_spl: Some(0x1E),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_STATUS_OVERLAP,
    },
    MitigationInfo {
        bit: 8,
        description: "Read all CCMs for MMIO",
        cves: &["CVE-2026-0462"],
        public_bulletins: &["AMD-SB-3059"],
        firmware: Some((1, 0x3A, 0x03)),
        snp_spl: Some(0x1F),
        impact: MitigationImpact::NoImpact,
        notes: NOTE_CCM,
    },
    MitigationInfo {
        bit: 9,
        description: "Metadata pages Use After Free",
        cves: &["CVE-2025-48504"],
        public_bulletins: &["AMD-SB-3038"],
        firmware: Some((1, 0x3A, 0x02)),
        snp_spl: Some(0x1E),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_METADATA_UAF,
    },
    MitigationInfo {
        bit: 10,
        description: "C-bit aliasing",
        cves: &["CVE-2026-28247"],
        public_bulletins: &["AMD-SB-3038"],
        firmware: Some((1, 0x3A, 0x02)),
        snp_spl: Some(0x1E),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_C_BIT,
    },
    MitigationInfo {
        bit: 11,
        description: "ROUND_UP off-by-one",
        cves: &["CVE-2026-40869"],
        public_bulletins: &["AMD-SB-3038"],
        firmware: Some((1, 0x3A, 0x02)),
        snp_spl: Some(0x1E),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_ROUND_UP,
    },
    MitigationInfo {
        bit: 12,
        description: "TLB flush problem with RMPUPDATE",
        cves: &["CVE-2026-54921"],
        public_bulletins: &[],
        firmware: Some((1, 0x3B, 0x01)),
        snp_spl: Some(0x20),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_TLB_FLUSH,
    },
];

const GENOA: &[MitigationInfo] = &[
    MitigationInfo {
        bit: 0,
        description: "IOMMU PA size check",
        cves: &["CVE-2024-21953"],
        public_bulletins: &["AMD-SB-3023", "AMD-SB-5008"],
        firmware: Some((1, 0x37, 0x2B)),
        snp_spl: Some(0x19),
        impact: MitigationImpact::NoImpact,
        notes: "Requires HV to set IOMMU_PA_SIZE_W = 0x34",
    },
    MitigationInfo {
        bit: 1,
        description: "SNP Init TMR fix",
        cves: &["CVE-2025-0033"],
        public_bulletins: &["AMD-SB-3020"],
        firmware: Some((1, 0x37, 0x30)),
        snp_spl: Some(0x19),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_TMR,
    },
    MitigationInfo {
        bit: 2,
        description: "Mark IOMMU Buf HV_FIXED",
        cves: &["CVE-2023-20585"],
        public_bulletins: &["AMD-SB-3016"],
        firmware: Some((1, 0x37, 0x2B)),
        snp_spl: Some(0x19),
        impact: MitigationImpact::KernelUpdate,
        notes: NOTE_IOMMU_HV_FIXED,
    },
    MitigationInfo {
        bit: 3,
        description: "Correct subpage count for IOMMU Logs",
        cves: &["CVE-2025-0027"],
        public_bulletins: &["AMD-SB-3023", "AMD-SB-5008"],
        firmware: Some((1, 0x3A, 0x03)),
        snp_spl: Some(0x1D),
        impact: MitigationImpact::NoImpact,
        notes: NOTE_IOMMU_LOG_SUBPAGE,
    },
    MitigationInfo {
        bit: 4,
        description: "Static AES inline encryption key",
        cves: &["CVE-2026-0003"],
        public_bulletins: &[],
        firmware: Some((1, 0x3A, 0x03)),
        snp_spl: Some(0x1D),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_STATIC_AES,
    },
    MitigationInfo {
        bit: 5,
        description: "Status Page Overlap",
        cves: &["CVE-2025-62820"],
        public_bulletins: &["AMD-SB-3037"],
        firmware: Some((1, 0x3A, 0x03)),
        snp_spl: Some(0x1D),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_STATUS_OVERLAP,
    },
    MitigationInfo {
        bit: 6,
        description: "Read all CCMs for MMIO",
        cves: &["CVE-2026-0462"],
        public_bulletins: &["AMD-SB-3059"],
        firmware: Some((1, 0x3A, 0x04)),
        snp_spl: Some(0x1E),
        impact: MitigationImpact::NoImpact,
        notes: NOTE_CCM,
    },
    MitigationInfo {
        bit: 7,
        description: "Metadata pages Use After Free",
        cves: &["CVE-2025-48504"],
        public_bulletins: &["AMD-SB-3038"],
        firmware: Some((1, 0x3A, 0x03)),
        snp_spl: Some(0x1D),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_METADATA_UAF,
    },
    MitigationInfo {
        bit: 8,
        description: "C-bit aliasing",
        cves: &["CVE-2026-28247"],
        public_bulletins: &["AMD-SB-3038"],
        firmware: Some((1, 0x3A, 0x03)),
        snp_spl: Some(0x1D),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_C_BIT,
    },
    MitigationInfo {
        bit: 9,
        description: "ROUND_UP off-by-one",
        cves: &["CVE-2026-40869"],
        public_bulletins: &["AMD-SB-3038"],
        firmware: Some((1, 0x3A, 0x03)),
        snp_spl: Some(0x1D),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_ROUND_UP,
    },
    MitigationInfo {
        bit: 10,
        description: "Cross-ASID RMP Metadata Corruption via PSMASH",
        cves: &["CVE-2026-100330"],
        public_bulletins: &["AMD-SB-3038"],
        firmware: Some((1, 0x3B, 0x01)),
        snp_spl: Some(0x1F),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_PSMASH,
    },
    MitigationInfo {
        bit: 11,
        description: "TLB flush problem with RMPUPDATE",
        cves: &["CVE-2026-54921"],
        public_bulletins: &[],
        firmware: Some((1, 0x3B, 0x01)),
        snp_spl: Some(0x1F),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_TLB_FLUSH,
    },
    MitigationInfo {
        bit: 12,
        description: "CXL Encryption Disabled",
        cves: &["CVE-2026-124378"],
        public_bulletins: &[],
        firmware: Some((1, 0x3B, 0x02)),
        snp_spl: Some(0x20),
        impact: MitigationImpact::Tbd,
        notes: NOTE_CXL,
    },
];

const TURIN: &[MitigationInfo] = &[
    MitigationInfo {
        bit: 0,
        description: "SNP Init TMR fix",
        cves: &["CVE-2025-0033"],
        public_bulletins: &["AMD-SB-3020"],
        firmware: Some((1, 0x37, 0x40)),
        snp_spl: Some(0x4),
        impact: MitigationImpact::RmpReinit,
        notes: "Required the updated uCode for this fix to disable RMPUPDATE and writes to VM_HSAVE_PA during RMP initialization. (Turin was released with SMU that can write MSRs)",
    },
    MitigationInfo {
        bit: 1,
        description: "ASID fencing on RMP validated fault",
        cves: &["CVE-2025-0029"],
        public_bulletins: &["AMD-SB-3023", "AMD-SB-5008"],
        firmware: Some((1, 0x37, 0x3C)),
        snp_spl: Some(0x2),
        impact: MitigationImpact::RmpReinit,
        notes: "Requires SEV firmware to set L2BPSP_VMFaultDisable1 = 1000h in the IOMMU",
    },
    MitigationInfo {
        bit: 2,
        description: "Incomplete Flush of IOMMU CAM on DVM Invalidate",
        cves: &["CVE-2025-29946"],
        public_bulletins: &["AMD-SB-3023", "AMD-SB-5008"],
        firmware: Some((1, 0x37, 0x3F)),
        snp_spl: Some(0x4),
        impact: MitigationImpact::RmpReinit,
        notes: "Requires SEV firmware to set L1_MISC_CNTRL_2.REG_inv_all_phases_on_page_inv = 1 in the IOMMU",
    },
    MitigationInfo {
        bit: 3,
        description: "Correct subpage count for IOMMU Logs",
        cves: &["CVE-2025-0027"],
        public_bulletins: &["AMD-SB-3023", "AMD-SB-5008"],
        firmware: Some((1, 0x3A, 0x05)),
        snp_spl: Some(0x6),
        impact: MitigationImpact::NoImpact,
        notes: NOTE_IOMMU_LOG_SUBPAGE,
    },
    MitigationInfo {
        bit: 4,
        description: "Uninitialized page_size for DEFAULT page",
        cves: &["CVE-2025-29952"],
        public_bulletins: &["AMD-SB-3023", "AMD-SB-5008"],
        firmware: Some((1, 0x37, 0x3E)),
        snp_spl: Some(0x3),
        impact: MitigationImpact::RmpReinit,
        notes: "SNP firmware is fixing a broken check in check_page_range_firmware_writable() associated with DEFAULT pages",
    },
    MitigationInfo {
        bit: 5,
        description: "Wrong subpage count for segmented RMP",
        cves: &["CVE-2025-29948"],
        public_bulletins: &["AMD-SB-3023", "AMD-SB-5008"],
        firmware: Some((1, 0x37, 0x3E)),
        snp_spl: Some(0x3),
        impact: MitigationImpact::RmpReinit,
        notes: "SNP firmware was only initializing the subpage counts for the subpages and not the RMP itself",
    },
    MitigationInfo {
        bit: 6,
        description: "SNP_SWAP_OUT Seg RMP Checks",
        cves: &["CVE-2025-29940"],
        public_bulletins: &["AMD-SB-3037"],
        firmware: Some((1, 0x3A, 0x04)),
        snp_spl: Some(0x6),
        impact: MitigationImpact::RmpReinit,
        notes: "Enhanced RMP checking in SNP_SWAP_OUT when Segmented RMP enabled. RMP re-init is only needed if seg rmp=1.",
    },
    MitigationInfo {
        bit: 7,
        description: "Wrong subpage count for SDT",
        cves: &["CVE-2025-64503"],
        public_bulletins: &["AMD-SB-3037"],
        firmware: Some((1, 0x3A, 0x04)),
        snp_spl: Some(0x6),
        impact: MitigationImpact::RmpReinit,
        notes: "SNP firmware used wrong addresses when adjusting subpage count",
    },
    MitigationInfo {
        bit: 8,
        description: "Wrong subpage count when updating segmented RMP with PAGE_SET_STATE",
        cves: &["CVE-2025-62621"],
        public_bulletins: &["AMD-SB-3037"],
        firmware: Some((1, 0x3A, 0x04)),
        snp_spl: Some(0x6),
        impact: MitigationImpact::RmpReinit,
        notes: "The firmware used write_rmp_entry instead of update_rmp_entry. Unlike update_rmp_entry, write_rmp_entry doesn't handle the subpage count correctly.",
    },
    MitigationInfo {
        bit: 9,
        description: "Hypertracer",
        cves: &["CVE-2025-54501"],
        public_bulletins: &["AMD-SB-3054"],
        firmware: Some((1, 0x3A, 0x04)),
        snp_spl: Some(0x6),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_HYPERTRACER,
    },
    MitigationInfo {
        bit: 10,
        description: "Missing Immutable check for MMIO pages",
        cves: &["CVE-2025-64508"],
        public_bulletins: &["AMD-SB-3037"],
        firmware: Some((1, 0x3A, 0x04)),
        snp_spl: Some(0x6),
        impact: MitigationImpact::RmpReinit,
        notes: "The handler for TIO_MSG_MMIO_VALIDATE_REQ didn't check that the immutable bit is set.",
    },
    MitigationInfo {
        bit: 11,
        description: "Status Page Overlap",
        cves: &["CVE-2025-62820"],
        public_bulletins: &["AMD-SB-3037"],
        firmware: Some((1, 0x3A, 0x04)),
        snp_spl: Some(0x6),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_STATUS_OVERLAP,
    },
    MitigationInfo {
        bit: 12,
        description: "Read all CCMs for MMIO",
        cves: &["CVE-2026-0462"],
        public_bulletins: &["AMD-SB-3059"],
        firmware: Some((1, 0x3A, 0x0A)),
        snp_spl: Some(0x8),
        impact: MitigationImpact::NoImpact,
        notes: NOTE_CCM,
    },
    MitigationInfo {
        bit: 13,
        description: "Metadata pages Use After Free",
        cves: &["CVE-2025-48504"],
        public_bulletins: &["AMD-SB-3038"],
        firmware: Some((1, 0x3A, 0x04)),
        snp_spl: Some(0x7),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_METADATA_UAF,
    },
    MitigationInfo {
        bit: 14,
        description: "C-bit aliasing",
        cves: &["CVE-2026-28247"],
        public_bulletins: &["AMD-SB-3038"],
        firmware: Some((1, 0x3A, 0x04)),
        snp_spl: Some(0x7),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_C_BIT,
    },
    MitigationInfo {
        bit: 15,
        description: "Canary",
        cves: &["CVE-2026-28245", "CVE-2026-28246"],
        public_bulletins: &[],
        firmware: Some((1, 0x3A, 0x04)),
        snp_spl: Some(0x7),
        impact: MitigationImpact::NoImpact,
        notes: "Boot ROM bugs. Not impactful from the SEV side, at least.",
    },
    MitigationInfo {
        bit: 16,
        description: "INVLPGB",
        cves: &["CVE-2026-65734"],
        public_bulletins: &[],
        firmware: Some((1, 0x3B, 0x01)),
        snp_spl: Some(0xA),
        impact: MitigationImpact::RmpReinit,
        notes: "INVLPGB didn't flush all TLB entries under certain circumstances",
    },
    MitigationInfo {
        bit: 17,
        description: "TLB flush problem with RMPUPDATE",
        cves: &["CVE-2026-54921"],
        public_bulletins: &[],
        firmware: Some((1, 0x3B, 0x01)),
        snp_spl: Some(0xA),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_TLB_FLUSH,
    },
    MitigationInfo {
        bit: 18,
        description: "Cross-ASID RMP Metadata Corruption via PSMASH",
        cves: &["CVE-2026-100330"],
        public_bulletins: &["AMD-SB-3038"],
        firmware: Some((1, 0x3B, 0x01)),
        snp_spl: Some(0xA),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_PSMASH,
    },
    MitigationInfo {
        bit: 19,
        description: "CXL Encryption Disabled",
        cves: &["CVE-2026-124378"],
        public_bulletins: &[],
        firmware: Some((1, 0x3B, 0x02)),
        snp_spl: Some(0xB),
        impact: MitigationImpact::Cxl,
        notes: NOTE_CXL,
    },
];

const VENICE: &[MitigationInfo] = &[
    MitigationInfo {
        bit: 0,
        description: "INVLPGB",
        cves: &["CVE-2026-65734"],
        public_bulletins: &[],
        firmware: Some((1, 0x3B, 0x0A)),
        snp_spl: Some(0x3),
        impact: MitigationImpact::RmpReinit,
        notes: "INVLPGB didn't flush all TLB entries under certain circumstances",
    },
    MitigationInfo {
        bit: 1,
        description: "TLB flush problem with RMPUPDATE",
        cves: &["CVE-2026-54921"],
        public_bulletins: &[],
        firmware: Some((1, 0x3B, 0x0A)),
        snp_spl: Some(0x3),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_TLB_FLUSH,
    },
    MitigationInfo {
        bit: 2,
        description: "Cross-ASID RMP Metadata Corruption via PSMASH",
        cves: &["CVE-2026-100330"],
        public_bulletins: &["AMD-SB-3038"],
        firmware: Some((1, 0x3B, 0x0A)),
        snp_spl: Some(0x3),
        impact: MitigationImpact::RmpReinit,
        notes: NOTE_PSMASH,
    },
    MitigationInfo {
        bit: 3,
        description: "CXL Encryption Disabled",
        cves: &["CVE-2026-124378"],
        public_bulletins: &[],
        firmware: Some((1, 0x3B, 0x13)),
        snp_spl: Some(0x3),
        impact: MitigationImpact::Cxl,
        notes: NOTE_CXL,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    const ROOTS: [Generation; 4] = [
        Generation::Milan,
        Generation::Genoa,
        Generation::Turin,
        Generation::VeniceSp7,
    ];

    #[test]
    fn highest_assigned_bit_matches_the_reserved_range() {
        let highest = |generation| MitigationInfo::all(generation).last().unwrap().bit();
        assert_eq!(highest(Generation::Milan), 12);
        assert_eq!(highest(Generation::Genoa), 12);
        assert_eq!(highest(Generation::Turin), 19);
        assert_eq!(highest(Generation::VeniceSp7), 3);
    }

    #[test]
    fn bits_are_contiguous_from_zero_in_ascending_order() {
        for generation in ROOTS {
            for (index, info) in MitigationInfo::all(generation).iter().enumerate() {
                assert_eq!(usize::from(info.bit()), index, "{generation:?}");
            }
        }
    }

    #[test]
    fn products_share_their_root_table() {
        assert_eq!(
            MitigationInfo::all(Generation::Bergamo),
            MitigationInfo::all(Generation::Genoa)
        );
        assert_eq!(
            MitigationInfo::all(Generation::Siena),
            MitigationInfo::all(Generation::Genoa)
        );
        assert_eq!(
            MitigationInfo::all(Generation::Sorano),
            MitigationInfo::all(Generation::Turin)
        );
    }

    #[test]
    fn the_same_bug_has_a_different_bit_on_each_generation() {
        let bit = |generation| {
            MitigationInfo::all(generation)
                .iter()
                .find(|info| info.description() == "TLB flush problem with RMPUPDATE")
                .unwrap()
                .bit()
        };
        assert_eq!(bit(Generation::Milan), 12);
        assert_eq!(bit(Generation::Genoa), 11);
        assert_eq!(bit(Generation::Turin), 17);
        assert_eq!(bit(Generation::VeniceSp7), 1);
    }

    #[test]
    fn get_finds_assigned_bits_only() {
        let info = MitigationInfo::get(Generation::Turin, 19).unwrap();
        assert_eq!(info.description(), "CXL Encryption Disabled");
        assert_eq!(info.impact(), MitigationImpact::Cxl);
        assert_eq!(MitigationInfo::get(Generation::Turin, 20), None);
        assert_eq!(MitigationInfo::get(Generation::VeniceSp7, 4), None);
        assert_eq!(MitigationInfo::get(Generation::Milan, 64), None);
    }

    #[test]
    fn mask_is_one_bit() {
        let info = MitigationInfo::get(Generation::Genoa, 10).unwrap();
        assert_eq!(info.mask().bits(), 1 << 10);
        assert!(info.mask().is_single_bit());
    }

    #[test]
    fn firmware_is_major_minor_build_in_hex() {
        let info = MitigationInfo::get(Generation::Genoa, 12).unwrap();
        let firmware = info.firmware().unwrap();
        assert_eq!(firmware.major(), 1);
        assert_eq!(firmware.minor(), 0x3B);
        assert_eq!(firmware.build(), 0x02);
        assert_eq!(firmware.to_string(), "1.59.2");
        assert_eq!(info.snp_spl(), Some(0x20));
    }

    #[test]
    fn unused_milan_bit_has_no_firmware_or_spl() {
        let info = MitigationInfo::get(Generation::Milan, 4).unwrap();
        assert_eq!(info.firmware(), None);
        assert_eq!(info.snp_spl(), None);
        assert_eq!(info.cves().len(), 3);
        assert_eq!(info.public_bulletins(), ["AMD-SB-3030", "AMD-SB-3034"]);
    }

    #[test]
    fn mitigations_lists_the_set_bits() {
        let vector = MitigationVector::new((1 << 0) | (1 << 3) | (1 << 19));
        let bits: Vec<u8> = vector
            .mitigations(Generation::Turin)
            .map(MitigationInfo::bit)
            .collect();
        assert_eq!(bits, [0, 3, 19]);
        assert_eq!(
            MitigationVector::default()
                .mitigations(Generation::Milan)
                .count(),
            0
        );
    }

    #[test]
    fn unknown_bits_are_set_bits_without_an_assignment() {
        let vector = MitigationVector::new((1 << 3) | (1 << 4) | (1 << 40));
        let unknown = vector.unknown_bits(Generation::VeniceSp7);
        assert_eq!(unknown.bits(), (1 << 4) | (1 << 40));
        assert!(MitigationVector::new(0x1FFF)
            .unknown_bits(Generation::Milan)
            .is_empty());
    }

    #[test]
    fn info_resolves_a_single_bit_vector() {
        let info = MitigationVector::new(1 << 12)
            .info(Generation::Milan)
            .unwrap();
        assert_eq!(info.bit(), 12);
        assert_eq!(MitigationVector::from(info), info.mask());
    }

    #[test]
    fn info_rejects_empty_multi_bit_and_unassigned_vectors() {
        assert_eq!(MitigationVector::default().info(Generation::Milan), None);
        assert_eq!(MitigationVector::new(0b11).info(Generation::Milan), None);
        assert_eq!(MitigationVector::new(1 << 40).info(Generation::Milan), None);
        assert_eq!(
            MitigationVector::new(1 << 4).info(Generation::VeniceSp7),
            None
        );
    }

    #[test]
    fn infos_collect_into_a_vector() {
        let vector: MitigationVector = MitigationInfo::all(Generation::Turin).iter().collect();
        assert!(vector.unknown_bits(Generation::Turin).is_empty());
        assert_eq!(
            vector.mitigations(Generation::Turin).count(),
            MitigationInfo::all(Generation::Turin).len()
        );
    }
}
