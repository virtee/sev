// SPDX-License-Identifier: Apache-2.0

//! Guest ID block and ID authentication information structure.
//!
//! ABI 1.59 Table 79 defines the 96-byte `ID_BLOCK`, and Table 80 defines the
//! 4096-byte `ID_AUTH_INFO`. Together they bind a guest's expected launch
//! digest, identifiers, SVN, and policy to the guest owner's ID key (and
//! optionally an author key) during `SNP_LAUNCH_FINISH`.

use sev_core::parser::{ByteWrite, Cursor, Decoder, Encoder};

pub use crate::error::{IdAuthError, IdBlockError};
use crate::{
    EcdsaPublicKey, EcdsaSignature, FamilyId, GuestPolicy, ImageId, LaunchDigest,
    SignatureAlgorithm,
};

/// Length of an encoded [`IdBlock`], in bytes (`0x60`).
pub const ID_BLOCK_LEN: usize = 96;

/// Length of an encoded [`IdAuth`], in bytes (`0x1000`).
pub const ID_AUTH_LEN: usize = 0x1000;

/// The only `ID_BLOCK` format version defined by ABI 1.59.
pub const ID_BLOCK_VERSION: u32 = 1;

const ID_AUTH_RESERVED1_LEN: usize = 0x040 - 0x008;
const ID_AUTH_RESERVED2_LEN: usize = 0x680 - 0x644;
const ID_AUTH_RESERVED3_LEN: usize = 0x1000 - 0xC84;
const AUTHOR_KEY_SLOTS_LEN: usize = 0x200 + 0x404;

/// SEV-SNP `ID_BLOCK` (ABI 1.59 Table 79).
///
/// The layout is 96 bytes: `LD` (`0x00..0x30`), `FAMILY_ID` (`0x30..0x40`),
/// `IMAGE_ID` (`0x40..0x50`), `VERSION` (`0x50..0x54`, must be `1`),
/// `GUEST_SVN` (`0x54..0x58`), and `POLICY` (`0x58..0x60`).
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::{FamilyId, GuestPolicy, IdBlock, ImageId, LaunchDigest};
///
/// let block = IdBlock::new(
///     LaunchDigest::new([0x11; 48]),
///     FamilyId::new([0x22; 16]),
///     ImageId::new([0x33; 16]),
///     1,
///     GuestPolicy::new(0, 0).with_smt(true),
/// );
/// let bytes = block.to_bytes().unwrap();
/// assert_eq!(bytes.len(), 96);
/// assert_eq!(IdBlock::from_bytes(&bytes).unwrap(), block);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IdBlock {
    launch_digest: LaunchDigest,
    family_id: FamilyId,
    image_id: ImageId,
    version: u32,
    guest_svn: u32,
    policy: GuestPolicy,
}

impl IdBlock {
    /// Build a version-1 ID block.
    pub fn new(
        launch_digest: LaunchDigest,
        family_id: FamilyId,
        image_id: ImageId,
        guest_svn: u32,
        policy: GuestPolicy,
    ) -> Self {
        Self {
            launch_digest,
            family_id,
            image_id,
            version: ID_BLOCK_VERSION,
            guest_svn,
            policy,
        }
    }

    /// Expected launch digest of the guest.
    pub fn launch_digest(&self) -> LaunchDigest {
        self.launch_digest
    }

    /// Guest family identifier.
    pub fn family_id(&self) -> FamilyId {
        self.family_id
    }

    /// Guest image identifier.
    pub fn image_id(&self) -> ImageId {
        self.image_id
    }

    /// Format version of the ID block.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Guest security version number.
    pub fn guest_svn(&self) -> u32 {
        self.guest_svn
    }

    /// Guest policy.
    pub fn policy(&self) -> GuestPolicy {
        self.policy
    }
}

impl Decoder<()> for IdBlock {
    type Error = IdBlockError;

    const LEN: Option<usize> = Some(ID_BLOCK_LEN);

    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        let launch_digest = LaunchDigest::decode(input, ())?;
        let family_id = FamilyId::decode(input, ())?;
        let image_id = ImageId::decode(input, ())?;
        let version: u32 = input.read_bytes()?;
        if version != ID_BLOCK_VERSION {
            return Err(IdBlockError::UnsupportedVersion { value: version });
        }
        let guest_svn = input.read_bytes()?;
        let policy = GuestPolicy::decode(input, ())?;
        Ok(Self {
            launch_digest,
            family_id,
            image_id,
            version,
            guest_svn,
            policy,
        })
    }
}

impl Encoder<()> for IdBlock {
    type Error = IdBlockError;

    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        self.launch_digest.encode(output, ())?;
        self.family_id.encode(output, ())?;
        self.image_id.encode(output, ())?;
        output.write_bytes(&self.version, ())?;
        output.write_bytes(&self.guest_svn, ())?;
        self.policy.encode(output, ())?;
        Ok(())
    }
}

/// Optional author-key portion of [`IdAuth`].
///
/// Present when `AUTHOR_KEY_ALGO` is non-zero in the `ID_AUTH_INFO` structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AuthorKeyAuth {
    algo: SignatureAlgorithm,
    id_key_sig: EcdsaSignature,
    pub_key: EcdsaPublicKey,
}

impl AuthorKeyAuth {
    /// Build an author-key authentication section.
    pub fn new(
        algo: SignatureAlgorithm,
        id_key_sig: EcdsaSignature,
        pub_key: EcdsaPublicKey,
    ) -> Self {
        Self {
            algo,
            id_key_sig,
            pub_key,
        }
    }

    /// Signing algorithm of the author key.
    pub fn algo(&self) -> SignatureAlgorithm {
        self.algo
    }

    /// Signature of the ID public key under the author key.
    pub fn id_key_sig(&self) -> &EcdsaSignature {
        &self.id_key_sig
    }

    /// Public component of the author key.
    pub fn pub_key(&self) -> &EcdsaPublicKey {
        &self.pub_key
    }
}

/// SEV-SNP `ID_AUTH_INFO` (ABI 1.59 Table 80).
///
/// The layout is 4096 bytes (`0x1000`). When `author` is `None`,
/// `AUTHOR_KEY_ALGO` and the author signature and public key slots are all
/// zero. All reserved regions are zero-checked on decode and zero-filled on
/// encode.
///
/// # Examples
///
/// ```
/// use sev_core::parser::ByteParser;
/// use sev_types::{
///     EccCurve, EcdsaPublicKey, EcdsaSignature, IdAuth, SignatureAlgorithm,
/// };
///
/// let auth = IdAuth::new(
///     SignatureAlgorithm::EcdsaP384Sha384,
///     EcdsaSignature::new([1; 72], [2; 72]),
///     EcdsaPublicKey::new(EccCurve::P384, [3; 72], [4; 72]),
///     None,
/// );
/// let bytes = auth.to_bytes().unwrap();
/// assert_eq!(bytes.len(), 4096);
/// assert_eq!(IdAuth::from_bytes(&bytes).unwrap(), auth);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IdAuth {
    id_key_algo: SignatureAlgorithm,
    id_block_sig: EcdsaSignature,
    id_pubkey: EcdsaPublicKey,
    author: Option<AuthorKeyAuth>,
}

impl IdAuth {
    /// Build an ID authentication block.
    pub fn new(
        id_key_algo: SignatureAlgorithm,
        id_block_sig: EcdsaSignature,
        id_pubkey: EcdsaPublicKey,
        author: Option<AuthorKeyAuth>,
    ) -> Self {
        Self {
            id_key_algo,
            id_block_sig,
            id_pubkey,
            author,
        }
    }

    /// Signing algorithm of the ID key.
    pub fn id_key_algo(&self) -> SignatureAlgorithm {
        self.id_key_algo
    }

    /// Signature over the 96-byte [`IdBlock`].
    pub fn id_block_sig(&self) -> &EcdsaSignature {
        &self.id_block_sig
    }

    /// Public component of the ID key.
    pub fn id_pubkey(&self) -> &EcdsaPublicKey {
        &self.id_pubkey
    }

    /// Author-key authentication section, if an author key was used.
    pub fn author(&self) -> Option<&AuthorKeyAuth> {
        self.author.as_ref()
    }
}

impl Decoder<()> for IdAuth {
    type Error = IdAuthError;

    const LEN: Option<usize> = Some(ID_AUTH_LEN);

    fn decode(input: &mut Cursor<'_>, _params: ()) -> Result<Self, Self::Error> {
        let id_key_algo = SignatureAlgorithm::decode(input, ())?;
        let author_key_algo_code: u32 = input.read_bytes()?;
        let author_key_algo = if author_key_algo_code == 0 {
            None
        } else {
            Some(SignatureAlgorithm::from_code(author_key_algo_code)?)
        };
        input.skip_bytes(ID_AUTH_RESERVED1_LEN)?;
        let id_block_sig = EcdsaSignature::decode(input, ())?;
        let id_pubkey = EcdsaPublicKey::decode(input, ())?;
        input.skip_bytes(ID_AUTH_RESERVED2_LEN)?;

        let author = match author_key_algo {
            Some(algo) => {
                let id_key_sig = EcdsaSignature::decode(input, ())?;
                let pub_key = EcdsaPublicKey::decode(input, ())?;
                Some(AuthorKeyAuth::new(algo, id_key_sig, pub_key))
            }
            None => {
                input.skip_bytes(AUTHOR_KEY_SLOTS_LEN)?;
                None
            }
        };

        input.skip_bytes(ID_AUTH_RESERVED3_LEN)?;

        Ok(Self {
            id_key_algo,
            id_block_sig,
            id_pubkey,
            author,
        })
    }
}

impl Encoder<()> for IdAuth {
    type Error = IdAuthError;

    fn encode(&self, output: &mut Vec<u8>, _params: ()) -> Result<(), Self::Error> {
        self.id_key_algo.encode(output, ())?;
        let author_algo_code = self.author.map_or(0u32, |a| a.algo.code());
        output.write_bytes(&author_algo_code, ())?;
        output.skip_bytes(ID_AUTH_RESERVED1_LEN);
        self.id_block_sig.encode(output, ())?;
        self.id_pubkey.encode(output, ())?;
        output.skip_bytes(ID_AUTH_RESERVED2_LEN);

        match &self.author {
            Some(author) => {
                author.id_key_sig.encode(output, ())?;
                author.pub_key.encode(output, ())?;
            }
            None => {
                output.skip_bytes(AUTHOR_KEY_SLOTS_LEN);
            }
        }

        output.skip_bytes(ID_AUTH_RESERVED3_LEN);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EccCurve, SignatureError};
    use sev_core::parser::{ByteParser, ParseError};

    fn sample_block() -> IdBlock {
        IdBlock::new(
            LaunchDigest::new([0x11; 48]),
            FamilyId::new([0x22; 16]),
            ImageId::new([0x33; 16]),
            7,
            GuestPolicy::new(0, 0).with_smt(true),
        )
    }

    fn sample_sig(seed: u8) -> EcdsaSignature {
        EcdsaSignature::new([seed; 72], [seed.wrapping_add(1); 72])
    }

    fn sample_key(seed: u8) -> EcdsaPublicKey {
        EcdsaPublicKey::new(EccCurve::P384, [seed; 72], [seed.wrapping_add(1); 72])
    }

    #[test]
    fn id_block_round_trips_and_places_fields_at_abi_offsets() {
        let block = sample_block();
        let bytes = block.to_bytes().unwrap();
        assert_eq!(bytes.len(), ID_BLOCK_LEN);
        assert_eq!(&bytes[0x00..0x30], &[0x11; 48]);
        assert_eq!(&bytes[0x30..0x40], &[0x22; 16]);
        assert_eq!(&bytes[0x40..0x50], &[0x33; 16]);
        assert_eq!(&bytes[0x50..0x54], &1u32.to_le_bytes());
        assert_eq!(&bytes[0x54..0x58], &7u32.to_le_bytes());
        assert_eq!(&bytes[0x58..0x60], &0x30000u64.to_le_bytes());
        assert_eq!(IdBlock::from_bytes(&bytes).unwrap(), block);
    }

    #[test]
    fn id_block_rejects_unsupported_version() {
        let mut bytes = sample_block().to_bytes().unwrap();
        bytes[0x50..0x54].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            IdBlock::from_bytes(&bytes),
            Err(IdBlockError::UnsupportedVersion { value: 2 })
        );
    }

    #[test]
    fn id_block_rejects_wrong_length() {
        assert_eq!(
            IdBlock::from_bytes(&[0u8; 95]),
            Err(IdBlockError::Parse(ParseError::LengthMismatch {
                expected: ID_BLOCK_LEN,
                actual: 95,
            }))
        );
    }

    #[test]
    fn id_auth_without_author_key_round_trips() {
        let auth = IdAuth::new(
            SignatureAlgorithm::EcdsaP384Sha384,
            sample_sig(0x10),
            sample_key(0x20),
            None,
        );
        let bytes = auth.to_bytes().unwrap();
        assert_eq!(bytes.len(), ID_AUTH_LEN);
        assert_eq!(&bytes[0x000..0x004], &1u32.to_le_bytes());
        assert_eq!(&bytes[0x004..0x008], &0u32.to_le_bytes());
        assert!(bytes[0x680..0xC84].iter().all(|&b| b == 0));
        assert_eq!(IdAuth::from_bytes(&bytes).unwrap(), auth);
    }

    #[test]
    fn id_auth_with_author_key_round_trips() {
        let author = AuthorKeyAuth::new(
            SignatureAlgorithm::EcdsaP384Sha384,
            sample_sig(0x30),
            sample_key(0x40),
        );
        let auth = IdAuth::new(
            SignatureAlgorithm::EcdsaP384Sha384,
            sample_sig(0x10),
            sample_key(0x20),
            Some(author),
        );
        let bytes = auth.to_bytes().unwrap();
        assert_eq!(bytes.len(), ID_AUTH_LEN);
        assert_eq!(&bytes[0x004..0x008], &1u32.to_le_bytes());
        assert_eq!(IdAuth::from_bytes(&bytes).unwrap(), auth);
    }

    #[test]
    fn id_auth_rejects_nonzero_reserved_and_unused_author_bytes() {
        let base = IdAuth::new(
            SignatureAlgorithm::EcdsaP384Sha384,
            sample_sig(0x10),
            sample_key(0x20),
            None,
        )
        .to_bytes()
        .unwrap();

        for offset in [0x008, 0x644, 0x680, 0x880, 0xC84, 0xFFF] {
            let mut bytes = base.clone();
            bytes[offset] = 1;
            assert!(
                matches!(
                    IdAuth::from_bytes(&bytes),
                    Err(IdAuthError::Parse(ParseError::NonZeroReserved { .. }))
                ),
                "expected NonZeroReserved at offset {:#x}",
                offset
            );
        }
    }

    #[test]
    fn id_auth_rejects_unknown_author_algorithm() {
        let mut bytes = IdAuth::new(
            SignatureAlgorithm::EcdsaP384Sha384,
            sample_sig(0x10),
            sample_key(0x20),
            None,
        )
        .to_bytes()
        .unwrap();
        bytes[0x004..0x008].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(
            IdAuth::from_bytes(&bytes),
            Err(IdAuthError::Signature(SignatureError::UnknownAlgorithm {
                value: 9
            }))
        );
    }
}
