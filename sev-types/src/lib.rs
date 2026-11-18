// SPDX-License-Identifier: Apache-2.0

//! SNP firmware ABI values shared by the SEV-SNP crates.

#![deny(clippy::all)]
#![deny(missing_docs)]

pub mod generation;

mod error;

pub use generation::{Generation, GenerationError, UnknownGenerationName};
