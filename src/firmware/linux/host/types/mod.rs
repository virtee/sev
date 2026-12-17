// SPDX-License-Identifier: Apache-2.0

#[cfg(feature = "sev")]
mod sev;

#[cfg(feature = "snp")]
mod snp;

#[cfg(feature = "sev")]
pub use self::sev::*;

#[cfg(feature = "snp")]
pub use self::snp::*;

#[cfg(any(feature = "sev", feature = "snp"))]
#[cfg(target_os = "linux")]
use std::{convert::TryFrom, marker::PhantomData};

/// Size of the buffer that receives the CPU's unique ID.
#[cfg(target_os = "linux")]
#[cfg(any(feature = "sev", feature = "snp"))]
const GET_ID_CAPACITY: usize = 64;

/// Get the CPU's unique ID that can be used for getting
/// a certificate for the CEK public key.
#[cfg(target_os = "linux")]
#[cfg(any(feature = "sev", feature = "snp"))]
#[repr(C, packed)]
pub struct GetId<'a> {
    id_addr: u64,
    id_len: u32,
    _phantom: PhantomData<&'a ()>,
}

#[cfg(any(feature = "sev", feature = "snp"))]
#[cfg(target_os = "linux")]
impl<'a> GetId<'a> {
    pub fn new(id: &'a mut [u8; GET_ID_CAPACITY]) -> Self {
        Self {
            id_addr: id.as_mut_ptr() as _,
            id_len: id.len() as _,
            _phantom: PhantomData,
        }
    }

    /// This method is only meaningful if called *after* the GET_ID2 ioctl is called because the
    /// kernel will write the length of the unique CPU ID to `GetId.id_len`.
    ///
    /// Returns `None` if the kernel reports a length larger than the `GET_ID_CAPACITY`-byte
    /// buffer passed to [`GetId::new`].
    pub fn as_slice(&self) -> Option<&[u8]> {
        let len = usize::try_from(self.id_len)
            .ok()
            .filter(|&len| len <= GET_ID_CAPACITY)?;
        // SAFETY: id_addr points to the initialized GET_ID_CAPACITY-byte array borrowed for 'a in
        // new(), and len is at most GET_ID_CAPACITY.
        Some(unsafe { std::slice::from_raw_parts(self.id_addr as *const u8, len) })
    }
}

/// Reset the platform's persistent state.
///
/// (Chapter 5.5)
#[cfg(feature = "sev")]
#[cfg(target_os = "linux")]
pub struct PlatformReset;

#[cfg(target_os = "linux")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_id_new() {
        let mut id = [0u8; 64];
        let get_id = GetId::new(&mut id);

        assert_eq!(
            unsafe { std::ptr::addr_of!(get_id.id_len).read_unaligned() },
            64
        );
        assert_eq!(get_id.id_addr as *const u8, id.as_ptr());
    }

    #[test]
    fn test_get_id_slice() {
        let mut id = [42u8; 64];
        let get_id = GetId::new(&mut id);

        assert_eq!(get_id.as_slice(), Some(&[42u8; 64][..]));
    }

    #[test]
    fn test_get_id_slice_rejects_oversized_kernel_length() {
        let mut id = [42u8; 64];
        let mut get_id = GetId::new(&mut id);
        get_id.id_len = 4096;

        assert_eq!(get_id.as_slice(), None);
    }

    #[test]
    fn test_get_id_slice_uses_shorter_kernel_length() {
        let mut id = [42u8; 64];
        let mut get_id = GetId::new(&mut id);
        get_id.id_len = 8;

        assert_eq!(get_id.as_slice(), Some(&[42u8; 8][..]));
    }

    #[test]
    fn test_get_id_phantom() {
        let mut id = [0u8; 64];
        let get_id = GetId::new(&mut id);

        // Verify PhantomData is working as expected
        assert_eq!(std::mem::size_of_val(&get_id._phantom), 0);
    }
}
