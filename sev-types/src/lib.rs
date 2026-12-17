// SPDX-License-Identifier: Apache-2.0

//! SNP firmware ABI values shared by the SEV-SNP crates.

#![deny(clippy::all)]
#![deny(missing_docs)]

pub mod cert_table;
pub mod cert_type;
pub mod etcb;
pub mod firmware;
pub mod generation;
pub mod guest_policy;
pub mod id;
pub mod id_block;
pub mod launch_digest;
pub mod mitigation;
pub mod sev_error;
pub mod signature;
pub mod signing_key;
pub mod tcb;

mod error;

pub use cert_table::{CertTable, CertTableEntry, CertTableError};
pub use cert_type::CertType;
pub use error::SignatureError;
pub use etcb::{EtcbError, EtcbVersion};
pub use firmware::FirmwareVersion;
pub use generation::{Generation, GenerationError, UnknownGenerationName};
pub use guest_policy::{GuestPolicy, GuestPolicyError};
pub use id::{FamilyId, ImageId, GUEST_ID_LEN};
pub use id_block::{
    AuthorKeyAuth, IdAuth, IdAuthError, IdBlock, IdBlockError, ID_AUTH_LEN, ID_BLOCK_LEN,
    ID_BLOCK_VERSION,
};
pub use launch_digest::{LaunchDigest, LAUNCH_DIGEST_LEN};
pub use mitigation::{MitigationImpact, MitigationInfo, MitigationVector};
pub use sev_error::SevError;
pub use signature::{EccCurve, EcdsaPublicKey, EcdsaSignature, SignatureAlgorithm};
pub use signing_key::{SigningKey, SigningKeyError};
pub use tcb::{TcbError, TcbVersion};
