// SPDX-License-Identifier: Apache-2.0

//! SNP firmware ABI values shared by the SEV-SNP crates.

#![deny(clippy::all)]
#![deny(missing_docs)]

pub mod etcb;
pub mod firmware;
pub mod generation;
pub mod guest_policy;
pub mod launch_digest;
pub mod tcb;

mod error;

pub use etcb::{EtcbError, EtcbVersion};
pub use firmware::FirmwareVersion;
pub use generation::{Generation, GenerationError, UnknownGenerationName};
pub use guest_policy::{GuestPolicy, GuestPolicyError};
pub use launch_digest::{LaunchDigest, LAUNCH_DIGEST_LEN};
pub use tcb::{TcbError, TcbVersion};
