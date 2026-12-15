// SPDX-License-Identifier: Apache-2.0

//! Helpful primitives for developing the crate.

// pub mod array;
pub mod cached_chain;
pub(crate) mod hexline;
mod impl_const_id;
pub mod parser_helper;

use std::{
    io::{Read, Result, Write},
    mem::{size_of, MaybeUninit},
    slice::{from_raw_parts, from_raw_parts_mut},
};

pub trait TypeLoad: Read {
    fn load<T: Sized + Copy>(&mut self) -> Result<T> {
        let mut t = MaybeUninit::<T>::zeroed();
        // SAFETY: `t` is fully zero-initialized, making its `size_of::<T>()`
        // bytes a valid mutable byte slice for `read_exact`.
        let s = unsafe { from_raw_parts_mut(t.as_mut_ptr().cast::<u8>(), size_of::<T>()) };
        self.read_exact(s)?;
        // SAFETY: `util` is crate-private and every caller loads a plain-data
        // type for which any initialized bit pattern is valid.
        Ok(unsafe { t.assume_init() })
    }
}

pub trait TypeSave: Write {
    fn save<T: Sized + Copy>(&mut self, value: &T) -> Result<()> {
        let p = value as *const T as *const u8;
        let s = unsafe { from_raw_parts(p, size_of::<T>()) };
        self.write_all(s)
    }
}

impl<T: Read> TypeLoad for T {}
impl<T: Write> TypeSave for T {}

#[cfg(test)]
mod mod_tests;
