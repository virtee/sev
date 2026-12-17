// SPDX-License-Identifier: Apache-2.0

//! Mitigation vectors and their per-generation bit assignments.
//!
//! The firmware tracks vulnerability mitigations as a 64-bit mask, one bit per
//! mitigation. A bit set in the guest attestation report means the
//! corresponding bug is mitigated on that platform. The same value appears in
//! the attestation report, the derived key request, and `SNP_VERIFY_MITIGATION`.
//!
//! - [`MitigationVector`] is the mask. It is generation-independent and every
//!   64-bit value is valid.
//! - [`MitigationInfo`] describes what one bit means on one [`Generation`]:
//!   description, CVEs, public bulletins, first firmware version and SPL, and
//!   notes. [`MitigationInfo::all`] lists every assignment for a generation, and
//!   [`MitigationVector::mitigations`] names the bits set in a vector.
//! - [`MitigationImpact`] is the table's `Impactful` column.
//!
//! The ABI does not assign names to the bits, and the assignments differ on each
//! generation. Bergamo and Siena use the Genoa table. Sorano uses the Turin
//! table. The reserved range is every bit above the highest assigned one: 63:13
//! for Milan and Genoa, 63:20 for Turin, and 63:4 for Venice.
//!
//! [`Generation`]: crate::Generation

mod info;
mod vector;

pub use info::{MitigationImpact, MitigationInfo};
pub use vector::MitigationVector;
