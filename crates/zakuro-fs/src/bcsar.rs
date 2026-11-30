//! Sound samples embedded in NintendoWare BCSAR, BCGRP and BCWAR archives.
//!
//! The archive tables are followed only for internal file entries and the
//! CWAR INFO/FILE tables. Unknown entries and formats are left untouched.

const BCSAR_INFO: u16 = 0x2001;
const BCSAR_FILE: u16 = 0x2002;
const BCSAR_FILE_TABLE: u16 = 0x2106;
const BCSAR_FILE_REF: u16 = 0x220A;
const BCSAR_INTERNAL_FILE: u16 = 0x220C;
const BCWAR_INFO: u16 = 0x6800;
const BCWAR_FILE: u16 = 0x6801;
const BCWAR_WAVE_REF: u16 = 0x1F00;
const BCGRP_INFO: u16 = 0x7800;
const BCGRP_FILE: u16 = 0x7801;
const BCGRP_FILE_TABLE: u16 = 0x7900;
const BCGRP_FILE_REF: u16 = 0x1F00;

/// endian-aware readers that never read outside the archive.
fn u16_at(data: &[u8], at: usize, little: bool) -> Option<u16> {
    let bytes: [u8; 2] = data.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(if little { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
}

fn u32_at(data: &[u8], at: usize, little: bool) -> Option<u32> {
    let bytes: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(if little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
}

fn endian(data: &[u8]) -> Option<bool> {
    match data.get(4..6)? {
        [0xFF, 0xFE] => Some(true),
        [0xFE, 0xFF] => Some(false),
        _ => None,
    }
}

/// the locations of embedded BCWAV sample data, relative to the archive.
/// Streams and sequence files are deliberately not touched.
pub fn silent_ranges(data: &[u8]) -> Option<Vec<(u64, u64)>> {
    let magic = data.get(..4)?;
    let ranges = if magic == b"CSAR" {
        bcsar_ranges(data)?
    } else if magic == b"CWAR" {
        wave_archive_ranges(data)?
    } else if magic == b"CGRP" {
        group_ranges(data)?
    } else {
        return None;
    };
    (!ranges.is_empty()).then_some(ranges)
}

/// silences the embedded wave payloads, leaving their containers and
/// headers at their original sizes. whether any wave data was found.
pub fn silence(data: &mut [u8]) -> bool {
    let Some(ranges) = silent_ranges(data) else { return false };
    for (start, end) in ranges {
        data[start as usize..end as usize].fill(0);
    }
    true
}

/// Whether a sound archive, group or wave archive has a supported extension.
pub fn is_archive(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with(".bcsar") || name.ends_with(".bcwar") || name.ends_with(".bcgrp")
}

fn bcsar_ranges(data: &[u8]) -> Option<Vec<(u64, u64)>> {
    let little = endian(data)?;
    let declared = u32_at(data, 0x0C, little)? as usize;
    let archive = data.get(..if declared == 0 { data.len() } else { declared.min(data.len()) })?;
    let sections = (u16_at(archive, 0x10, little)? as usize).min(16);

    let (mut info, mut file) = (None, None);
    for index in 0..sections {
        let at = 0x14usize.checked_add(index.checked_mul(12)?)?;
        let kind = u16_at(archive, at, little)?;
        let offset = u32_at(archive, at + 4, little)? as usize;
        let size = u32_at(archive, at + 8, little)? as usize;
        let end = offset.checked_add(size)?;
        if end > archive.len() {
            continue;
        }
        match kind {
            BCSAR_INFO => info = Some(offset),
            BCSAR_FILE => file = Some(offset),
            _ => {}
        }
    }
    let info = info?;
    let file = file?;
    if archive.get(info..info.checked_add(4)?)? != b"INFO"
        || archive.get(file..file.checked_add(4)?)? != b"FILE"
    {
        return None;
    }
    let info_size = u32_at(archive, info + 4, little)? as usize;
    let info_end = info.checked_add(info_size)?;
    if info_size < 8 + 8 * 8 || info_end > archive.len() {
        return None;
    }

    // The INFO header has eight table references. The FILE table reference
    // points relative to the byte immediately after the INFO header.
    let mut file_table_offset = None;
    for index in 0..8 {
        let at = info + 8 + index * 8;
        if u16_at(archive, at, little)? == BCSAR_FILE_TABLE {
            file_table_offset = Some(u32_at(archive, at + 4, little)? as usize);
            break;
        }
    }
    let table = info.checked_add(8)?.checked_add(file_table_offset?)?;
    let count = u32_at(archive, table, little)? as usize;
    if count > 100_000 {
        return None;
    }
    let references_end = table.checked_add(4)?.checked_add(count.checked_mul(8)?)?;
    if references_end > info_end {
        return None;
    }

    let file_base = file.checked_add(8)?;
    let mut ranges = Vec::new();
    for index in 0..count {
        let reference = table + 4 + index * 8;
        if u16_at(archive, reference, little)? != BCSAR_FILE_REF {
            continue;
        }
        let offset = u32_at(archive, reference + 4, little)? as usize;
        let entry = table.checked_add(offset)?;
        if u16_at(archive, entry, little)? != BCSAR_INTERNAL_FILE {
            continue;
        }
        // Internal file records have a second 12-byte reference after the
        // 0x220C node header. External paths (and absent entries) are skipped.
        let reference = entry.checked_add(12)?;
        let reference_type = u16_at(archive, reference, little)?;
        if reference_type == 0xFFFF {
            continue;
        }
        let file_offset = u32_at(archive, reference + 4, little)? as usize;
        let file_size = u32_at(archive, reference + 8, little)? as usize;
        let start = file_base.checked_add(file_offset)?;
        let end = start.checked_add(file_size)?;
        let subfile = archive.get(start..end)?;
        let magic = subfile.get(..4)?;
        if magic == b"CWAV" {
            if let Some(inner) = crate::bcwav::silent_ranges(subfile) {
                ranges.extend(inner.into_iter().map(|(a, b)| (start as u64 + a, start as u64 + b)));
            }
        } else if magic == b"CWAR" {
            if let Some(inner) = wave_archive_ranges(subfile) {
                ranges.extend(inner.into_iter().map(|(a, b)| (start as u64 + a, start as u64 + b)));
            }
        } else if magic == b"CGRP" {
            if let Some(inner) = group_ranges(subfile) {
                ranges.extend(inner.into_iter().map(|(a, b)| (start as u64 + a, start as u64 + b)));
            }
        }
    }
    Some(ranges)
}

/// follows a BCGRP INFO file-reference table into its FILE section and
/// mutes any contained CWAV or CWAR wave payloads. Sequence/stream files are
/// left untouched.
fn group_ranges(data: &[u8]) -> Option<Vec<(u64, u64)>> {
    let little = endian(data)?;
    let declared = u32_at(data, 0x0C, little)? as usize;
    let archive = data.get(..if declared == 0 { data.len() } else { declared.min(data.len()) })?;
    let sections = (u32_at(archive, 0x10, little)? as usize).min(16);
    let (mut info, mut file) = (None, None);
    for index in 0..sections {
        let at = 0x14usize.checked_add(index.checked_mul(12)?)?;
        let kind = u16_at(archive, at, little)?;
        let offset = u32_at(archive, at + 4, little)? as usize;
        let size = u32_at(archive, at + 8, little)? as usize;
        if offset.checked_add(size)? > archive.len() {
            continue;
        }
        match kind {
            BCGRP_INFO => info = Some((offset, size)),
            BCGRP_FILE => file = Some(offset),
            _ => {}
        }
    }
    let (info, info_size) = info?;
    let file = file?;
    if archive.get(info..info.checked_add(4)?)? != b"INFO"
        || archive.get(file..file.checked_add(4)?)? != b"FILE"
    {
        return None;
    }
    let info_end = info.checked_add(info_size)?;
    let base = info.checked_add(8)?;
    let count = u32_at(archive, base, little)? as usize;
    if count > 100_000 || base.checked_add(4)?.checked_add(count.checked_mul(8)?)? > info_end {
        return None;
    }
    let file_base = file.checked_add(8)?;
    let mut ranges = Vec::new();
    for index in 0..count {
        let reference = base + 4 + index * 8;
        if u16_at(archive, reference, little)? != BCGRP_FILE_TABLE {
            continue;
        }
        let offset = u32_at(archive, reference + 4, little)? as usize;
        let record = base.checked_add(offset)?.checked_add(4)?;
        if record.checked_add(16)? > info_end || u16_at(archive, record, little)? != BCGRP_FILE_REF {
            continue;
        }
        let position = u32_at(archive, record + 4, little)? as usize;
        let size = u32_at(archive, record + 8, little)? as usize;
        let start = file_base.checked_add(position)?;
        let end = start.checked_add(size)?;
        let subfile = archive.get(start..end)?;
        let magic = subfile.get(..4)?;
        let inner = if magic == b"CWAV" {
            crate::bcwav::silent_ranges(subfile)
        } else if magic == b"CWAR" {
            wave_archive_ranges(subfile)
        } else {
            None
        };
        if let Some(inner) = inner {
            ranges.extend(inner.into_iter().map(|(a, b)| (start as u64 + a, start as u64 + b)));
        }
    }
    Some(ranges)
}

fn wave_archive_ranges(data: &[u8]) -> Option<Vec<(u64, u64)>> {
    let little = endian(data)?;
    let sections = (u32_at(data, 0x10, little)? as usize).min(16);
    let declared = u32_at(data, 0x0C, little)? as usize;
    let archive = data.get(..if declared == 0 { data.len() } else { declared.min(data.len()) })?;
    let (mut info, mut file) = (None, None);
    for index in 0..sections {
        let at = 0x14usize.checked_add(index.checked_mul(12)?)?;
        let kind = u16_at(archive, at, little)?;
        let offset = u32_at(archive, at + 4, little)? as usize;
        let size = u32_at(archive, at + 8, little)? as usize;
        if offset.checked_add(size)? > archive.len() {
            continue;
        }
        match kind {
            BCWAR_INFO => info = Some(offset),
            BCWAR_FILE => file = Some(offset),
            _ => {}
        }
    }
    let info = info?;
    let file = file?;
    if archive.get(info..info.checked_add(4)?)? != b"INFO"
        || archive.get(file..file.checked_add(4)?)? != b"FILE"
    {
        return None;
    }
    let info_size = u32_at(archive, info + 4, little)? as usize;
    let info_end = info.checked_add(info_size)?;
    if info_size < 12 || info_end > archive.len() {
        return None;
    }
    let base = info.checked_add(8)?;
    let count = u32_at(archive, base, little)? as usize;
    if count > 100_000 || base.checked_add(4)?.checked_add(count.checked_mul(12)?)? > info_end {
        return None;
    }
    let file_base = file.checked_add(8)?;
    let mut ranges = Vec::new();
    for index in 0..count {
        let reference = base + 4 + index * 12;
        if u16_at(archive, reference, little)? != BCWAR_WAVE_REF {
            continue;
        }
        let offset = u32_at(archive, reference + 4, little)? as usize;
        let size = u32_at(archive, reference + 8, little)? as usize;
        let start = file_base.checked_add(offset)?;
        let end = start.checked_add(size)?;
        let wave = archive.get(start..end)?;
        if wave.get(..4)? != b"CWAV" {
            continue;
        }
        if let Some(inner) = crate::bcwav::silent_ranges(wave) {
            ranges.extend(inner.into_iter().map(|(a, b)| (start as u64 + a, start as u64 + b)));
        }
    }
    Some(ranges)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn wave_archive() -> (Vec<u8>, usize) {
        let wave = crate::bcwav::tests::wave();
        let header_size = 0x34usize;
        let info_start = header_size;
        let info_size = 24usize;
        let file_start = info_start + info_size;
        let file_base = file_start + 8;
        let wave_offset = 0x10usize;
        let wave_start = file_base + wave_offset;
        let mut out = vec![0; wave_start + wave.len()];

        out[0..4].copy_from_slice(b"CWAR");
        out[4..6].copy_from_slice(&0xFEFFu16.to_le_bytes());
        out[6..8].copy_from_slice(&(header_size as u16).to_le_bytes());
        out[8..12].copy_from_slice(&0x0100_0000u32.to_le_bytes());
        let archive_len = out.len() as u32;
        out[12..16].copy_from_slice(&archive_len.to_le_bytes());
        out[16..20].copy_from_slice(&2u32.to_le_bytes());
        for (index, (kind, offset, size)) in [
            (BCWAR_INFO, info_start as u32, info_size as u32),
            (BCWAR_FILE, file_start as u32, (out.len() - file_start) as u32),
        ].into_iter().enumerate() {
            let at = 0x14 + index * 12;
            out[at..at + 2].copy_from_slice(&kind.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&offset.to_le_bytes());
            out[at + 8..at + 12].copy_from_slice(&size.to_le_bytes());
        }

        out[info_start..info_start + 4].copy_from_slice(b"INFO");
        out[info_start + 4..info_start + 8].copy_from_slice(&(info_size as u32).to_le_bytes());
        out[info_start + 8..info_start + 12].copy_from_slice(&1u32.to_le_bytes());
        out[info_start + 12..info_start + 14].copy_from_slice(&BCWAR_WAVE_REF.to_le_bytes());
        out[info_start + 16..info_start + 20].copy_from_slice(&(wave_offset as u32).to_le_bytes());
        out[info_start + 20..info_start + 24].copy_from_slice(&(wave.len() as u32).to_le_bytes());

        out[file_start..file_start + 4].copy_from_slice(b"FILE");
        let file_section_len = (out.len() - file_start) as u32;
        out[file_start + 4..file_start + 8].copy_from_slice(&file_section_len.to_le_bytes());
        out[wave_start..wave_start + wave.len()].copy_from_slice(&wave);
        (out, wave_start)
    }

    /// A BCSAR with one internal CWAR file and a single CWAV entry.
    pub(crate) fn archive() -> Vec<u8> {
        let (wave_archive, _) = wave_archive();
        let header_size = 0x38usize;
        let info_start = header_size;
        let info_header_size = 8 + 8 * 8;
        let file_table_start = info_start + info_header_size;
        let record_start = file_table_start + 12;
        let file_start = record_start + 24;
        let file_base = file_start + 8;
        let file_offset = 0x10usize;
        let wave_archive_start = file_base + file_offset;
        let file_size = 8 + file_offset + wave_archive.len();
        let info_size = info_header_size + 4 + 8 + 24;
        let total_size = file_start + file_size;
        let mut out = vec![0u8; total_size];

        out[0..4].copy_from_slice(b"CSAR");
        out[4..6].copy_from_slice(&0xFEFFu16.to_le_bytes());
        out[6..8].copy_from_slice(&(header_size as u16).to_le_bytes());
        out[8..12].copy_from_slice(&0x0100_0000u32.to_le_bytes());
        out[12..16].copy_from_slice(&(total_size as u32).to_le_bytes());
        out[16..18].copy_from_slice(&3u16.to_le_bytes());
        for (index, (kind, offset, size)) in [
            (0x2000u16, 0u32, 0u32),
            (BCSAR_INFO, info_start as u32, info_size as u32),
            (BCSAR_FILE, file_start as u32, file_size as u32),
        ].into_iter().enumerate() {
            let at = 0x14 + index * 12;
            out[at..at + 2].copy_from_slice(&kind.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&offset.to_le_bytes());
            out[at + 8..at + 12].copy_from_slice(&size.to_le_bytes());
        }

        out[info_start..info_start + 4].copy_from_slice(b"INFO");
        out[info_start + 4..info_start + 8].copy_from_slice(&(info_size as u32).to_le_bytes());
        let info_tables = [
            (0x2100u16, 0u32), (0x2101, 0), (0x2102, 0), (0x2103, 0),
            (0x2104, 0), (0x2105, 0),
            (BCSAR_FILE_TABLE, (file_table_start - (info_start + 8)) as u32),
            (0x220B, 0),
        ];
        for (index, (kind, offset)) in info_tables.into_iter().enumerate() {
            let at = info_start + 8 + index * 8;
            out[at..at + 2].copy_from_slice(&kind.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&offset.to_le_bytes());
        }

        out[file_table_start..file_table_start + 4].copy_from_slice(&1u32.to_le_bytes());
        out[file_table_start + 4..file_table_start + 6].copy_from_slice(&BCSAR_FILE_REF.to_le_bytes());
        out[file_table_start + 8..file_table_start + 12].copy_from_slice(&12u32.to_le_bytes());
        out[record_start..record_start + 2].copy_from_slice(&BCSAR_INTERNAL_FILE.to_le_bytes());
        out[record_start + 12..record_start + 14].copy_from_slice(&0x1F00u16.to_le_bytes());
        out[record_start + 16..record_start + 20].copy_from_slice(&(file_offset as u32).to_le_bytes());
        out[record_start + 20..record_start + 24].copy_from_slice(&(wave_archive.len() as u32).to_le_bytes());

        out[file_start..file_start + 4].copy_from_slice(b"FILE");
        out[file_start + 4..file_start + 8].copy_from_slice(&(file_size as u32).to_le_bytes());
        out[wave_archive_start..wave_archive_start + wave_archive.len()].copy_from_slice(&wave_archive);
        out
    }

    /// A BCGRP with one CWAR file entry referencing an embedded wave.
    pub(crate) fn group_archive() -> (Vec<u8>, usize) {
        let (wave_archive, _) = wave_archive();
        let header_size = 0x2Cusize;
        let info_start = header_size;
        let info_size = 40usize;
        let file_start = info_start + info_size;
        let file_base = file_start + 8;
        let file_offset = 0x10usize;
        let wave_archive_start = file_base + file_offset;
        let total_size = wave_archive_start + wave_archive.len();
        let mut out = vec![0u8; total_size];

        out[0..4].copy_from_slice(b"CGRP");
        out[4..6].copy_from_slice(&0xFEFFu16.to_le_bytes());
        out[6..8].copy_from_slice(&(header_size as u16).to_le_bytes());
        out[8..12].copy_from_slice(&0x0100_0000u32.to_le_bytes());
        out[12..16].copy_from_slice(&(total_size as u32).to_le_bytes());
        out[16..20].copy_from_slice(&2u32.to_le_bytes());
        for (index, (kind, offset, size)) in [
            (BCGRP_INFO, info_start as u32, info_size as u32),
            (BCGRP_FILE, file_start as u32, (total_size - file_start) as u32),
        ].into_iter().enumerate() {
            let at = 0x14 + index * 12;
            out[at..at + 2].copy_from_slice(&kind.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&offset.to_le_bytes());
            out[at + 8..at + 12].copy_from_slice(&size.to_le_bytes());
        }

        out[info_start..info_start + 4].copy_from_slice(b"INFO");
        out[info_start + 4..info_start + 8].copy_from_slice(&(info_size as u32).to_le_bytes());
        let base = info_start + 8;
        out[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
        out[base + 4..base + 6].copy_from_slice(&BCGRP_FILE_TABLE.to_le_bytes());
        out[base + 8..base + 12].copy_from_slice(&12u32.to_le_bytes());
        let record = base + 16;
        out[record..record + 2].copy_from_slice(&BCGRP_FILE_REF.to_le_bytes());
        out[record + 4..record + 8].copy_from_slice(&(file_offset as u32).to_le_bytes());
        out[record + 8..record + 12].copy_from_slice(&(wave_archive.len() as u32).to_le_bytes());
        out[file_start..file_start + 4].copy_from_slice(b"FILE");
        out[file_start + 4..file_start + 8].copy_from_slice(&((total_size - file_start) as u32).to_le_bytes());
        out[wave_archive_start..wave_archive_start + wave_archive.len()].copy_from_slice(&wave_archive);
        (out, wave_archive_start)
    }

    #[test]
    fn sound_archive_locates_wave_samples_but_not_streamed_music() {
        let mut archive = archive();
        let original = archive.clone();
        let ranges = silent_ranges(&archive).expect("BCSAR has wave data");
        assert_eq!(ranges.len(), 1);
        assert!(ranges[0].0 > 0x38);
        assert!(silence(&mut archive));
        for (start, end) in ranges {
            assert_eq!(&archive[start as usize..end as usize], vec![0; (end - start) as usize]);
        }
        assert_eq!(&archive[..0x38], &original[..0x38]);
        assert_eq!(archive.len(), original.len());
    }

    #[test]
    fn standalone_wave_archive_can_be_silenced() {
        let (mut archive, wave_start) = wave_archive();
        assert!(silence(&mut archive));
        let wave = crate::bcwav::tests::wave();
        // Preserve the DATA section header (through 0x4B); only its sample
        // payload beginning at 0x4C is zeroed.
        assert_eq!(&archive[wave_start..wave_start + 0x4C], &wave[..0x4C]);
        assert!(archive[wave_start + 0x4C..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn group_archive_mutes_embedded_wave_samples() {
        let (mut group, wave_start) = group_archive();
        let original = group.clone();
        let ranges = silent_ranges(&group).expect("group archive has wave data");
        assert_eq!(ranges.len(), 1);
        assert!(silence(&mut group));
        for (start, end) in ranges {
            assert!(group[start as usize..end as usize].iter().all(|&byte| byte == 0));
        }
        assert_eq!(&group[..wave_start + 0x4C], &original[..wave_start + 0x4C]);
        assert!(is_archive("sound effects.BCGRP"));
    }

    #[test]
    fn unknown_and_malformed_archives_are_left_alone() {
        let mut bytes = b"not an archive".to_vec();
        let original = bytes.clone();
        assert!(!silence(&mut bytes));
        assert_eq!(bytes, original);

        let mut truncated = archive();
        truncated.truncate(0x50);
        let original = truncated.clone();
        assert!(!silence(&mut truncated));
        assert_eq!(truncated, original);
    }
}
