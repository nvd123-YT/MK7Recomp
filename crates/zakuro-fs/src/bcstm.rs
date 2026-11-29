//! BCSTM, the streamed sound a game plays its music from. muting a game's
//! music keeps each stream as it is, its header, its length and its loop,
//! and only zeroes the samples, so the game plays it as always and hears
//! nothing. sound effects live in the sound archive, not in streams, so
//! they stay.

/// the block of a stream's seek table, the history of each channel at the
/// start of every block of samples, which a decoder starts from on a seek.
const SEEK: u16 = 0x4001;
/// the block of a stream's samples.
const DATA: u16 = 0x4002;
/// a block's own header, its magic and size, which stays.
const BLOCK_HEADER: u64 = 8;

/// whether name is a stream's, by its extension.
pub fn is_stream(name: &str) -> bool {
    name.len() > 6 && name.to_ascii_lowercase().ends_with(".bcstm")
}

/// the stretches of a stream to zero to silence it, from its header, as
/// (start, end) from the start of the file. None when header isn't a
/// stream's. header needs only the file's first bytes, its header and the
/// references to its blocks, and size is the whole file's.
pub fn silent_ranges(header: &[u8], size: u64) -> Option<Vec<(u64, u64)>> {
    if header.get(..4)? != b"CSTM" {
        return None;
    }
    let little = match header.get(4..6)? {
        [0xFF, 0xFE] => true,
        [0xFE, 0xFF] => false,
        _ => return None,
    };
    let u16_at = |at: usize| -> Option<u16> {
        let bytes: [u8; 2] = header.get(at..at + 2)?.try_into().ok()?;
        Some(if little { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let bytes: [u8; 4] = header.get(at..at + 4)?.try_into().ok()?;
        Some(if little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
    };
    let blocks = u16_at(0x10)? as usize;
    let mut ranges = Vec::new();
    for block in 0..blocks.min(16) {
        // each block's reference: its type, padding, offset and size
        let at = 0x14 + block * 12;
        let kind = u16_at(at)?;
        if kind != SEEK && kind != DATA {
            continue;
        }
        let offset = u32_at(at + 4)? as u64;
        let length = u32_at(at + 8)? as u64;
        let start = (offset + BLOCK_HEADER).min(size);
        let end = offset.saturating_add(length).min(size);
        if start < end {
            ranges.push((start, end));
        }
    }
    (!ranges.is_empty()).then_some(ranges)
}

/// how many of a stream's first bytes silent_ranges looks at.
pub const HEADER_BYTES: usize = 0x14 + 16 * 12;

/// silences a whole stream in place. whether it was one.
pub fn silence(data: &mut [u8]) -> bool {
    let header = &data[..data.len().min(HEADER_BYTES)];
    let Some(ranges) = silent_ranges(header, data.len() as u64) else {
        return false;
    };
    for (start, end) in ranges {
        data[start as usize..end as usize].fill(0);
    }
    true
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// a little-endian stream of three blocks, INFO, SEEK and DATA, the
    /// samples all 0x55 and the seek history all 0x66.
    pub(crate) fn stream() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"CSTM");
        out.extend_from_slice(&[0xFF, 0xFE]);
        out.extend_from_slice(&0x40u16.to_le_bytes()); // header size
        out.extend_from_slice(&0x0204_0000u32.to_le_bytes()); // version
        out.extend_from_slice(&0u32.to_le_bytes()); // file size, below
        out.extend_from_slice(&3u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        let blocks = [(0x4000u16, 0x40u32, 0x40u32), (SEEK, 0x80, 0x20), (DATA, 0xA0, 0x60)];
        for (kind, offset, size) in blocks {
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
        }
        out.resize(0x40, 0);
        out.extend_from_slice(b"INFO");
        out.extend_from_slice(&0x40u32.to_le_bytes());
        out.resize(0x80, 0x44);
        out.extend_from_slice(b"SEEK");
        out.extend_from_slice(&0x20u32.to_le_bytes());
        out.resize(0xA0, 0x66);
        out.extend_from_slice(b"DATA");
        out.extend_from_slice(&0x60u32.to_le_bytes());
        out.resize(0x100, 0x55);
        let size = out.len() as u32;
        out[0x0C..0x10].copy_from_slice(&size.to_le_bytes());
        out
    }

    #[test]
    fn silencing_zeroes_samples_and_seek_history_and_keeps_the_rest() {
        let original = stream();
        let mut data = original.clone();
        assert!(silence(&mut data));
        assert_eq!(data.len(), original.len());
        // the header, the INFO block and each block's own header stay
        assert_eq!(&data[..0x88], &original[..0x88]);
        assert_eq!(&data[0xA0..0xA8], b"DATA\x60\0\0\0");
        assert!(data[0x88..0xA0].iter().all(|&byte| byte == 0));
        assert!(data[0xA8..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn what_is_not_a_stream_is_left_alone() {
        let mut data = b"RIFF and some more bytes than a header".to_vec();
        let original = data.clone();
        assert!(!silence(&mut data));
        assert_eq!(data, original);
        assert!(silent_ranges(b"CS", 2).is_none());
    }

    #[test]
    fn a_block_past_the_end_is_cut_short() {
        let mut data = stream();
        data.truncate(0xC0);
        let ranges = silent_ranges(&data, data.len() as u64).unwrap();
        assert_eq!(ranges, vec![(0x88, 0xA0), (0xA8, 0xC0)]);
    }

    #[test]
    fn streams_are_known_by_their_extension() {
        assert!(is_stream("STRM_C_MARIO.bcstm"));
        assert!(is_stream("loud.BCSTM"));
        assert!(!is_stream("ctr_dash.bcsar"));
        assert!(!is_stream(".bcstm"));
    }
}
