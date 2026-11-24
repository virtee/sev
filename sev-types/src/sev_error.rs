// SPDX-License-Identifier: Apache-2.0

//! Firmware status codes.
//!
//! The PSP returns a 32-bit status after a mailbox command or a guest message.
//! SEV-SNP Firmware ABI 1.59 lists the codes in Table 17 (added for SNP) and
//! Table 18 (carried over from SEV). Both tables share one number space, so one
//! [`SevError`] covers the host and the guest.

/// Declares [`SevError`] from one table of `Variant = code, "MNEMONIC", "message"`
/// rows, so the enum, the code mapping, and the messages cannot drift apart.
macro_rules! sev_errors {
    ($($variant:ident = $code:literal, $mnemonic:literal, $message:literal;)+) => {
        /// A firmware status code other than success.
        ///
        /// Each variant is documented with the ABI mnemonic and the code. Variant
        /// names follow the legacy `sev` crate. ABI 1.59 gives code `0x1F` two
        /// names: `RB_MODE_EXITED` in Table 18 and `EXIT_RING_BUFFER` in Table 17.
        /// Code `0x1E` is not assigned.
        ///
        /// # Examples
        ///
        /// ```
        /// use sev_types::SevError;
        ///
        /// assert_eq!(SevError::from_code(0x16), Some(SevError::InvalidParam));
        /// assert_eq!(SevError::InvalidParam.code(), 0x16);
        /// // Success is not an error.
        /// assert_eq!(SevError::from_code(0), None);
        /// ```
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
        #[non_exhaustive]
        pub enum SevError {
            $(
                #[doc = concat!($message, " ABI `", $mnemonic, "`, code `", stringify!($code), "`.")]
                #[error("firmware status {:#x}: {}", $code, $message)]
                $variant,
            )+
            /// A code this crate does not name, such as one added by a later ABI.
            ///
            /// [`SevError::from_code`] returns a named variant for every code it
            /// knows, so build this variant only from a code it did not name.
            #[error("unrecognized firmware status {0:#x}")]
            Other(u32),
        }

        impl SevError {
            /// The 32-bit status code.
            pub fn code(self) -> u32 {
                match self {
                    $(Self::$variant => $code,)+
                    Self::Other(code) => code,
                }
            }

            /// The error for a status code, or `None` when the code is success.
            ///
            /// A code that is not in ABI 1.59 becomes [`SevError::Other`] with the
            /// number kept.
            pub fn from_code(code: u32) -> Option<Self> {
                match code {
                    0 => None,
                    $($code => Some(Self::$variant),)+
                    other => Some(Self::Other(other)),
                }
            }
        }
    };
}

sev_errors! {
    InvalidPlatformState = 0x01, "INVALID_PLATFORM_STATE", "The platform state is invalid for this command.";
    InvalidGuestState = 0x02, "INVALID_GUEST_STATE", "The guest state is invalid for this command.";
    InvalidConfig = 0x03, "INVALID_CONFIG", "The platform configuration is invalid.";
    InvalidLen = 0x04, "INVALID_LENGTH", "A memory buffer is too small.";
    AlreadyOwned = 0x05, "ALREADY_OWNED", "The platform is already owned.";
    InvalidCertificate = 0x06, "INVALID_CERTIFICATE", "The certificate is invalid.";
    PolicyFailure = 0x07, "POLICY_FAILURE", "The request is not allowed by guest policy.";
    Inactive = 0x08, "INACTIVE", "The guest is inactive.";
    InvalidAddress = 0x09, "INVALID_ADDRESS", "The address provided is invalid.";
    BadSignature = 0x0A, "BAD_SIGNATURE", "The provided signature is invalid.";
    BadMeasurement = 0x0B, "BAD_MEASUREMENT", "The provided measurement is invalid.";
    AsidOwned = 0x0C, "ASID_OWNED", "The ASID is already owned.";
    InvalidAsid = 0x0D, "INVALID_ASID", "The ASID is invalid.";
    WbinvdRequired = 0x0E, "WBINVD_REQUIRED", "The WBINVD instruction is required.";
    DfFlushRequired = 0x0F, "DF_FLUSH_REQUIRED", "A DF_FLUSH invocation is required.";
    InvalidGuest = 0x10, "INVALID_GUEST", "The guest handle is invalid.";
    InvalidCommand = 0x11, "INVALID_COMMAND", "The command issued is invalid.";
    Active = 0x12, "ACTIVE", "The guest is active.";
    HardwarePlatform = 0x13, "HWERROR_PLATFORM", "A hardware condition has occurred affecting the platform. It is safe to re-allocate parameter buffers.";
    HardwareUnsafe = 0x14, "HWERROR_UNSAFE", "A hardware condition has occurred affecting the platform. Re-allocating parameter buffers is not safe.";
    Unsupported = 0x15, "UNSUPPORTED", "The feature is unsupported.";
    InvalidParam = 0x16, "INVALID_PARAM", "A parameter is invalid.";
    ResourceLimit = 0x17, "RESOURCE_LIMIT", "The SEV firmware has run out of a resource needed to complete the command.";
    SecureDataInvalid = 0x18, "SECURE_DATA_INVALID", "The part-specific SEV data failed integrity checks.";
    InvalidPageSize = 0x19, "INVALID_PAGE_SIZE", "The RMP page size is incorrect.";
    InvalidPageState = 0x1A, "INVALID_PAGE_STATE", "The RMP page state is incorrect.";
    InvalidMdataEntry = 0x1B, "INVALID_MDATA_ENTRY", "The metadata entry is invalid.";
    InvalidPageOwner = 0x1C, "INVALID_PAGE_OWNER", "The page ownership is incorrect.";
    AEADOFlow = 0x1D, "AEAD_OFLOW", "The AEAD algorithm would have overflowed.";
    RbModeExited = 0x1F, "RB_MODE_EXITED", "A mailbox command was sent while the firmware was in ring buffer mode. Ring buffer mode has been exited and the command was ignored. Retry is recommended.";
    RMPInitRequired = 0x20, "RMP_INIT_REQUIRED", "The RMP must be reinitialized.";
    BadSvn = 0x21, "BAD_SVN", "The SVN of the provided image is lower than the committed SVN.";
    BadVersion = 0x22, "BAD_VERSION", "Firmware version anti-rollback.";
    ShutdownRequired = 0x23, "SHUTDOWN_REQUIRED", "An invocation of SNP_SHUTDOWN is required to complete this action.";
    UpdateFailed = 0x24, "UPDATE_FAILED", "Update of the firmware internal state or a guest context page has failed.";
    RestoreRequired = 0x25, "RESTORE_REQUIRED", "Installation of the committed firmware image is required.";
    RMPInitFailed = 0x26, "RMP_INIT_FAILED", "The RMP initialization failed.";
    InvalidKey = 0x27, "INVALID_KEY", "The key requested is invalid, not present, or not allowed.";
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ABI 1.59 Tables 17 and 18, written out independently of the enum.
    const ABI: [(u32, SevError); 38] = [
        (0x01, SevError::InvalidPlatformState),
        (0x02, SevError::InvalidGuestState),
        (0x03, SevError::InvalidConfig),
        (0x04, SevError::InvalidLen),
        (0x05, SevError::AlreadyOwned),
        (0x06, SevError::InvalidCertificate),
        (0x07, SevError::PolicyFailure),
        (0x08, SevError::Inactive),
        (0x09, SevError::InvalidAddress),
        (0x0A, SevError::BadSignature),
        (0x0B, SevError::BadMeasurement),
        (0x0C, SevError::AsidOwned),
        (0x0D, SevError::InvalidAsid),
        (0x0E, SevError::WbinvdRequired),
        (0x0F, SevError::DfFlushRequired),
        (0x10, SevError::InvalidGuest),
        (0x11, SevError::InvalidCommand),
        (0x12, SevError::Active),
        (0x13, SevError::HardwarePlatform),
        (0x14, SevError::HardwareUnsafe),
        (0x15, SevError::Unsupported),
        (0x16, SevError::InvalidParam),
        (0x17, SevError::ResourceLimit),
        (0x18, SevError::SecureDataInvalid),
        (0x19, SevError::InvalidPageSize),
        (0x1A, SevError::InvalidPageState),
        (0x1B, SevError::InvalidMdataEntry),
        (0x1C, SevError::InvalidPageOwner),
        (0x1D, SevError::AEADOFlow),
        (0x1F, SevError::RbModeExited),
        (0x20, SevError::RMPInitRequired),
        (0x21, SevError::BadSvn),
        (0x22, SevError::BadVersion),
        (0x23, SevError::ShutdownRequired),
        (0x24, SevError::UpdateFailed),
        (0x25, SevError::RestoreRequired),
        (0x26, SevError::RMPInitFailed),
        (0x27, SevError::InvalidKey),
    ];

    #[test]
    fn every_abi_code_maps_both_ways() {
        for (code, error) in ABI {
            assert_eq!(SevError::from_code(code), Some(error), "code {code:#x}");
            assert_eq!(error.code(), code, "{error:?}");
        }
    }

    #[test]
    fn success_is_not_an_error() {
        assert_eq!(SevError::from_code(0), None);
    }

    #[test]
    fn unassigned_and_future_codes_keep_their_number() {
        for code in [0x1E, 0x28, 0xFFFF_FFFF] {
            let error = SevError::from_code(code).unwrap();
            assert_eq!(error, SevError::Other(code));
            assert_eq!(error.code(), code);
        }
    }

    #[test]
    fn display_names_the_code() {
        assert_eq!(
            SevError::InvalidKey.to_string(),
            "firmware status 0x27: The key requested is invalid, not present, or not allowed."
        );
        assert_eq!(
            SevError::Other(0x28).to_string(),
            "unrecognized firmware status 0x28"
        );
    }
}
