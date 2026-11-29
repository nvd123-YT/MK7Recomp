//! BCWAV sample data ranges, used for silencing effects without changing
//! the file's INFO metadata, sizes or loop points.

const DATA: u16 = 0x7001;
const HEADER_BYTES: usize = 0x14 + 16 * 12;

/// the sample bytes in the DATA block, relative to the start of this file.
pub fn silent_ranges(data: &[u8]) -> Option<Vec<(u64, u64)>> {
    if data.get(..4)? != b"CWAV" {
        return None;
    }
    let little = match data.get(4..6)? {
        [0xFF, 0xFE] => true,
        [0xFE, 0xFF] => false,
        _ => return None,
    };
    let u16_at = |at: usize| -> Option<u16> {
        let bytes: [u8; 2] = data.get(at..at + 2)?.try_into().ok()?;
        Some(if little { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let bytes: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
        Some(if little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
    };

    let declared = u32_at(0x0C)? as u64;
    let size = if declared == 0 { data.len() as u64 } else { declared.min(data.len() as u64) };
    let blocks = u16_at(0x10)? as usize;
    let header = &data[..data.len().min(HEADER_BYTES)];
    let _ = header;
    let mut ranges = Vec::new();
    for block in 0..blocks.min(16) {
        let at = 0x14 + block * 12;
        let kind = u16_at(at)?;
        if kind != DATA {
            continue;
        }
        let offset = u32_at(at + 4)? as u64;
        let length = u32_at(at + 8)? as u64;
        if length < 8 {
            continue;
        }
        let start = offset.saturating_add(8).min(size);
        let end = offset.saturating_add(length).min(size);
        if start < end {
            ranges.push((start, end));
        }
    }
    (!ranges.is_empty()).then_some(ranges)
}

/// whether a file is a wave asset by its extension.
pub fn is_wave(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".bcwav")
}

/// silences the DATA payload without changing any block headers. whether it
/// found a well-formed sample block to mute.
pub fn silence(data: &mut [u8]) -> bool {
    let Some(ranges) = silent_ranges(data) else { return false };
    for (start, end) in ranges {
        data[start as usize..end as usize].fill(0);
    }
    true
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A tiny little-endian wave with an INFO block and a DATA block.
    pub(crate) fn wave() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"CWAV");
        out.extend_from_slice(&0xFFFEu16.to_le_bytes());
        out.extend_from_slice(&0x2Cu16.to_le_bytes());
        out.extend_from_slice(&0x0100_0000u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        for (kind, offset, size) in [(0x7000u16, 0x2Cu32, 0x18u32), (DATA, 0x44, 0x20)] {
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
        }
        out.extend_from_slice(b"INFO");
        out.extend_from_slice(&0x18u32.to_le_bytes());
        out.resize(0x44, 0x33);
        out.extend_from_slice(b"DATA");
        out.extend_from_slice(&0x20u32.to_le_bytes());
        out.resize(0x64, 0x55);
        let size = out.len() as u32;
        out[0x0C..0x10].copy_from_slice(&size.to_le_bytes());
        out
    }

    #[test]
    fn silence_keeps_header_and_info_but_zeros_samples() {
        let mut data = wave();
        let original = data.clone();
        let ranges = silent_ranges(&data).unwrap();
        assert_eq!(ranges, vec![(0x4C, 0x64)]);
        assert!(silence(&mut data));
        assert_eq!(&data[..0x4C], &original[..0x4C]);
        assert!(data[0x4C..].iter().all(|&byte| byte == 0));
        assert_eq!(data.len(), original.len());
    }

    #[test]
    fn unknown_or_truncated_wave_files_are_not_modified() {
        let mut other = b"not a wave file".to_vec();
        let original = other.clone();
        assert!(!silence(&mut other));
        assert_eq!(other, original);

        let mut truncated = wave();
        truncated.truncate(0x4A);
        let original = truncated.clone();
        assert!(!silence(&mut truncated));
        assert_eq!(truncated, original);
    }

    #[test]
    fn file_extension_is_case_insensitive() {
        assert!(is_wave("sounds/engine.BCWAV"));
        assert!(!is_wave("music.bcstm"));
    }
}
