// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn test_load_reads_value() {
    let mut reader: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];
    let value: [u32; 2] = reader.load().unwrap();
    assert_eq!(
        value,
        [
            u32::from_ne_bytes([1, 2, 3, 4]),
            u32::from_ne_bytes([5, 6, 7, 8]),
        ]
    );
}

#[test]
fn test_load_short_input() {
    let mut reader: &[u8] = &[1, 2, 3];
    let err = reader.load::<u32>().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}
