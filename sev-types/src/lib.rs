// SPDX-License-Identifier: Apache-2.0

//! SNP firmware ABI values shared by the SEV-SNP crates.

#![deny(clippy::all)]
#![deny(missing_docs)]

pub mod etcb;
pub mod firmware;
pub mod generation;
pub mod tcb;

mod error;

pub use etcb::{EtcbError, EtcbVersion};
pub use firmware::FirmwareVersion;
pub use generation::{Generation, GenerationError, UnknownGenerationName};
pub use tcb::{TcbError, TcbVersion};
