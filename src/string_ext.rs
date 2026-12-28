//! Extracts UTF-16 strings from buffers returned by Windows and grows
//! the buffer as needed when querying Windows for a UTF-16 string.

use std::{ffi::OsString, os::windows::ffi::OsStringExt};

use anyhow::{Context, Result, bail, ensure};
use windows::Win32::Foundation::UNICODE_STRING;

/// Copies the UTF-16 string described by `descriptor` from `buffer` into an owned `OsString`.
///
/// Returns an error if the byte lengths are invalid or a nonempty string
/// falls outside `buffer`. The pointer in `descriptor` is used only to find
/// the offset, never to read memory directly.
pub fn extract_utf16(buffer: &[u8], descriptor: UNICODE_STRING) -> Result<OsString> {
    let byte_len = usize::from(descriptor.Length);
    let capacity_bytes = usize::from(descriptor.MaximumLength);
    ensure!(
        byte_len.is_multiple_of(2) && capacity_bytes.is_multiple_of(2),
        "Invalid UTF-16 byte length"
    );
    ensure!(
        byte_len <= capacity_bytes,
        "String exceeds its declared capacity"
    );
    if byte_len == 0 {
        return Ok(OsString::new());
    }

    let start = (descriptor.Buffer.as_ptr() as usize)
        .checked_sub(buffer.as_ptr() as usize)
        .context("String pointer precedes its owning buffer")?;
    let end = start
        .checked_add(byte_len)
        .context("String range overflow")?;
    let bytes = buffer
        .get(start..end)
        .context("String extends outside its owning buffer")?;

    let (pairs, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().copied().map(u16::from_ne_bytes).collect();
    Ok(OsString::from_wide(&units))
}

/// Query a UTF-16 string, growing on `None` (insufficient space).
/// Lengths exclude the terminator; never expose a truncated successful result.
pub fn query_utf16(mut fill: impl FnMut(&mut [u16]) -> Result<Option<usize>>) -> Result<Vec<u16>> {
    const MAX_UNITS: usize = 32_768;
    let mut buffer = vec![0; 260];
    loop {
        if let Some(units_written) = fill(&mut buffer)? {
            if units_written >= buffer.len() {
                bail!("String query returned an invalid length");
            }
            buffer.truncate(units_written);
            return Ok(buffer);
        }
        if buffer.len() == MAX_UNITS {
            bail!("String query exceeds the supported Windows path length");
        }
        buffer.resize((buffer.len() * 2).min(MAX_UNITS), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PWSTR;

    #[test]
    fn copies_only_bounded_bytes_without_loss() {
        let units = [b'A' as u16, 0xd800, 0x4e2d];
        let buffer: Vec<_> = units.iter().flat_map(|unit| unit.to_ne_bytes()).collect();
        let descriptor = UNICODE_STRING {
            Length: buffer.len() as u16,
            MaximumLength: buffer.len() as u16,
            Buffer: PWSTR(buffer.as_ptr() as *mut u16),
        };
        assert_eq!(
            extract_utf16(&buffer, descriptor)
                .unwrap()
                .encode_wide()
                .collect::<Vec<_>>(),
            units
        );
        assert!(
            extract_utf16(
                &buffer,
                UNICODE_STRING {
                    Length: 3,
                    ..descriptor
                }
            )
            .is_err()
        );
        assert!(
            extract_utf16(
                &buffer,
                UNICODE_STRING {
                    MaximumLength: 2,
                    ..descriptor
                }
            )
            .is_err()
        );
        assert!(extract_utf16(&buffer[..2], descriptor).is_err());
        assert!(
            extract_utf16(
                &buffer,
                UNICODE_STRING {
                    Buffer: PWSTR::null(),
                    ..descriptor
                }
            )
            .is_err()
        );
        assert!(
            extract_utf16(
                &buffer,
                UNICODE_STRING {
                    Buffer: PWSTR(buffer.as_ptr().wrapping_add(buffer.len()) as *mut u16),
                    ..descriptor
                }
            )
            .is_err()
        );
    }

    #[test]
    fn retries_until_the_entire_path_fits() {
        let expected: Vec<_> = format!("C:\\{}\\模块.dll", "目录".repeat(900))
            .encode_utf16()
            .collect();
        let mut attempts = 0;
        let actual = query_utf16(|buffer| {
            attempts += 1;
            if expected.len() >= buffer.len() {
                buffer.copy_from_slice(&expected[..buffer.len()]);
                return Ok(None);
            }
            buffer[..expected.len()].copy_from_slice(&expected);
            Ok(Some(expected.len()))
        })
        .unwrap();
        assert_eq!(actual, expected);
        assert!(attempts > 2);
    }

    #[test]
    fn excessive_growth_and_invalid_lengths_are_errors() {
        assert!(query_utf16(|_| Ok(None)).is_err());
        assert!(query_utf16(|buffer| Ok(Some(buffer.len() + 1))).is_err());
        assert!(query_utf16(|_| anyhow::bail!("query failed")).is_err());
    }
}
