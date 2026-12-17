//! CTRNAND decryption (supplied XORpad or user-supplied Boot9) and FAT16
//! extraction for a user's own NAND backup.
//!
//! The owner can include the CTRNAND XORpad generated on the same console,
//! or a Boot9 dump for an Old 3DS console. The OTP record is read from that
//! console's NAND essentials and is never stored or redistributed.

use std::io::{self, Read, Seek, SeekFrom, Write};

mod crypto;
pub use crypto::{crtnand_ctr_counter, derive_ctrnand_key, verify_lfcs_seed};

const O3DS_FAT16_OFFSET: u64 = 0x0B95_CA00;
const N3DS_FAT16_OFFSET: u64 = 0x0B95_AE00;
const O3DS_XORPAD_SIZE: u64 = 0x2F3E_3600;
const N3DS_XORPAD_SIZE: u64 = 0x41D2_D200;
const IO_CHUNK: usize = 1024 * 1024;
const MAX_DIRECTORY_CLUSTERS: usize = 65_536;
const MAX_SYSTEM_SAVE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrNandLayout {
    pub nand_offset: u64,
    pub xorpad_offset: u64,
    pub size: u64,
}

/// Classify fixed-offset and legacy "unfixed" Decrypt9 CTRNAND pads.
/// Fixed pads begin at the FAT16 volume. Unfixed pads cover the whole CTRNAND
/// partition, including its MBR, which the FAT16 reader uses to find the volume.
pub fn ctrnand_layout(is_new_3ds: bool, xorpad_size: u64) -> Result<CtrNandLayout, String> {
    let (fixed_offset, fixed_size, unfixed_size, pad_max, fixed_max) = if is_new_3ds {
        (N3DS_FAT16_OFFSET, N3DS_XORPAD_SIZE, 0x41ED_0000, 0x4240_0000, 0x41E0_0000)
    } else {
        (O3DS_FAT16_OFFSET, O3DS_XORPAD_SIZE, 0x2F5D_0000, 0x2F80_0000, 0x2F40_0000)
    };
    if (fixed_size..=fixed_max).contains(&xorpad_size) {
        // Fixed-offset padgen output starts at the FAT16 volume itself.
        Ok(CtrNandLayout {
            nand_offset: fixed_offset,
            xorpad_offset: 0,
            size: fixed_size,
        })
    } else if (unfixed_size..=pad_max).contains(&xorpad_size) {
        // Legacy/unfixed padgen output covers the complete CTRNAND partition,
        // including its MBR. Keep that header so Fat16 can locate the volume.
        Ok(CtrNandLayout {
            nand_offset: 0x0B93_0000,
            xorpad_offset: 0,
            size: unfixed_size,
        })
    } else {
        Err(format!("the CTRNAND XORpad has an unsupported size of {xorpad_size} bytes"))
    }
}

/// XOR-decrypt the region described by a CTRNAND pad layout. Fixed pads begin
/// at the FAT16 volume; legacy pads begin at the CTRNAND partition and retain
/// its MBR so the FAT16 reader can locate the volume.
pub fn decrypt_ctrnand<RN: Read, RX: Read, WO: Write>(
    nand: &mut RN,
    xorpad: &mut RX,
    output: &mut WO,
    layout: CtrNandLayout,
) -> Result<(), String> {
    let mut skip = layout.nand_offset;
    let mut discard = [0u8; 64 * 1024];
    while skip > 0 {
        let count = usize::try_from(skip.min(discard.len() as u64)).unwrap();
        nand.read_exact(&mut discard[..count])
            .map_err(|error| format!("NAND image ended before the CTRNAND partition: {error}"))?;
        skip -= count as u64;
    }

    let mut pad_skip = layout.xorpad_offset;
    while pad_skip > 0 {
        let count = usize::try_from(pad_skip.min(discard.len() as u64)).unwrap();
        xorpad.read_exact(&mut discard[..count])
            .map_err(|error| format!("CTRNAND XORpad ended before its selected region: {error}"))?;
        pad_skip -= count as u64;
    }

    let mut encrypted = vec![0u8; IO_CHUNK];
    let mut pad = vec![0u8; IO_CHUNK];
    let mut remaining = layout.size;
    while remaining > 0 {
        let count = usize::try_from(remaining.min(IO_CHUNK as u64)).unwrap();
        nand.read_exact(&mut encrypted[..count])
            .map_err(|error| format!("NAND image is truncated inside CTRNAND: {error}"))?;
        xorpad.read_exact(&mut pad[..count])
            .map_err(|error| format!("CTRNAND XORpad is truncated: {error}"))?;
        for (byte, key) in encrypted[..count].iter_mut().zip(&pad[..count]) {
            *byte ^= *key;
        }
        output.write_all(&encrypted[..count])
            .map_err(|error| format!("could not write the decrypted CTRNAND image: {error}"))?;
        remaining -= count as u64;
    }
    output.flush()
        .map_err(|error| format!("could not flush the decrypted CTRNAND image: {error}"))
}

/// Decrypt the fixed-offset FAT16 region directly with an Old 3DS CTRNAND
/// normal key derived from the user's Boot9 and NAND OTP record.
pub fn ctrnand_boot9_layout(is_new_3ds: bool) -> Result<CtrNandLayout, String> {
    if is_new_3ds {
        return Err("Boot9 CTRNAND decryption is not available for New 3DS consoles; include the matching nand.fat16.xorpad".to_owned());
    }
    Ok(CtrNandLayout {
        nand_offset: O3DS_FAT16_OFFSET,
        xorpad_offset: 0,
        size: O3DS_XORPAD_SIZE,
    })
}

pub fn decrypt_ctrnand_with_boot9<RN: Read, WO: Write>(
    nand: &mut RN,
    output: &mut WO,
    layout: CtrNandLayout,
    key: &[u8; 16],
    nand_cid: &[u8],
) -> Result<(), String> {
    let mut skip = layout.nand_offset;
    let mut discard = vec![0u8; 64 * 1024];
    while skip > 0 {
        let count = usize::try_from(skip.min(discard.len() as u64)).unwrap();
        nand.read_exact(&mut discard[..count])
            .map_err(|error| format!("NAND image ended before the CTRNAND partition: {error}"))?;
        skip -= count as u64;
    }
    let mut counter = crtnand_ctr_counter(nand_cid, layout.nand_offset)?;
    let mut buffer = vec![0u8; IO_CHUNK];
    let mut remaining = layout.size;
    while remaining > 0 {
        let count = usize::try_from(remaining.min(IO_CHUNK as u64)).unwrap();
        nand.read_exact(&mut buffer[..count])
            .map_err(|error| format!("NAND image is truncated inside CTRNAND: {error}"))?;
        crypto::aes128_ctr_xor(key, &mut counter, &mut buffer[..count]);
        output.write_all(&buffer[..count])
            .map_err(|error| format!("could not write the decrypted CTRNAND image: {error}"))?;
        remaining -= count as u64;
    }
    output.flush()
        .map_err(|error| format!("could not flush the decrypted CTRNAND image: {error}"))
}

#[derive(Debug, Clone, Copy)]
struct FatGeometry {
    bytes_per_sector: u64,
    reserved_sectors: u64,
    root_start: u64,
    root_bytes: u64,
    data_start: u64,
    cluster_bytes: u64,
    cluster_count: u64,
}

#[derive(Debug, Clone)]
struct FatEntry {
    name: String,
    attributes: u8,
    first_cluster: u16,
    size: u32,
}

struct Fat16<R> {
    image: R,
    volume_start: u64,
    volume_size: u64,
    bytes_per_sector: u64,
    reserved_sectors: u64,
    root_start: u64,
    root_bytes: u64,
    data_start: u64,
    cluster_bytes: u64,
    cluster_count: u64,
}

impl<R: Read + Seek> Fat16<R> {
    fn new(mut image: R) -> Result<Self, String> {
        let image_size = image.seek(SeekFrom::End(0)).map_err(io_error("measure decrypted CTRNAND image"))?;
        if image_size < 512 {
            return Err("the decrypted CTRNAND image is shorter than one sector".to_owned());
        }
        let mut first_sector = [0u8; 512];
        image.seek(SeekFrom::Start(0)).map_err(io_error("seek to CTRNAND header"))?;
        image.read_exact(&mut first_sector).map_err(io_error("read CTRNAND header"))?;

        // Fixed-offset pads start at a FAT16 VBR. Older/unfixed Decrypt9 pads
        // cover the whole CTRNAND partition, whose first sector is an MBR.
        let direct = Self::geometry(&first_sector, image_size)
            .ok()
            .map(|geometry| (0, image_size, geometry));
        let mut located = direct;
        let direct_error = Self::geometry(&first_sector, image_size).err();

        if located.is_none() && first_sector[510..512] == [0x55, 0xAA] {
            // Do not rely on the MBR partition-type byte. A few valid 3DS
            // dumps use a type value that is not in the short FAT16 list;
            // the BPB and the bounded partition range are the real checks.
            for index in 0..4 {
                let entry = &first_sector[446 + index * 16..462 + index * 16];
                if entry[4] == 0 {
                    continue;
                }
                let start_sector = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as u64;
                let sector_count = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as u64;
                if start_sector == 0 || sector_count == 0 {
                    continue;
                }
                let start = start_sector.checked_mul(512)
                    .ok_or_else(|| "MBR FAT16 partition offset overflow".to_owned())?;
                let size = sector_count.checked_mul(512)
                    .ok_or_else(|| "MBR FAT16 partition size overflow".to_owned())?;
                let end = start.checked_add(size)
                    .ok_or_else(|| "MBR FAT16 partition range overflow".to_owned())?;
                if start < 512 || size < 512 || end > image_size {
                    continue;
                }

                let mut boot = [0u8; 512];
                image.seek(SeekFrom::Start(start)).map_err(io_error("seek to MBR partition"))?;
                image.read_exact(&mut boot).map_err(io_error("read MBR partition boot sector"))?;
                if let Ok(geometry) = Self::geometry(&boot, size) {
                    located = Some((start, size, geometry));
                    break;
                }
            }
        }

        if located.is_none() {
            // The 3DS CTRNAND layout documents the FAT16 volume at +0x2CA00
            // on Old 3DS-family systems and +0x2AE00 on New 3DS-family
            // systems. These are safe fallbacks when a dump's MBR type byte
            // or partition entry is unusual; the BPB must still validate.
            for start in [0x2CA00u64, 0x2AE00u64] {
                let Some(size) = image_size.checked_sub(start) else { continue };
                if size < 512 {
                    continue;
                }
                let mut boot = [0u8; 512];
                image.seek(SeekFrom::Start(start)).map_err(io_error("seek to known CTRNAND FAT16 offset"))?;
                image.read_exact(&mut boot).map_err(io_error("read known CTRNAND FAT16 boot sector"))?;
                if let Ok(geometry) = Self::geometry(&boot, size) {
                    located = Some((start, size, geometry));
                    break;
                }
            }
        }

        let (volume_start, volume_size, geometry) = located.ok_or_else(|| format!(
            "the decrypted CTRNAND image has no supported FAT16 volume (direct volume: {}; no valid MBR candidate or documented 3DS FAT16 offset passed BPB validation)",
            direct_error.unwrap_or_else(|| "not a FAT16 boot sector".to_owned())
        ))?;

        Ok(Self {
            image,
            volume_start,
            volume_size,
            bytes_per_sector: geometry.bytes_per_sector,
            reserved_sectors: geometry.reserved_sectors,
            root_start: geometry.root_start,
            root_bytes: geometry.root_bytes,
            data_start: geometry.data_start,
            cluster_bytes: geometry.cluster_bytes,
            cluster_count: geometry.cluster_count,
        })
    }

    /// Validate a FAT16 BPB and compute all offsets relative to its volume.
    fn geometry(boot: &[u8; 512], volume_size: u64) -> Result<FatGeometry, String> {
        if boot[510..512] != [0x55, 0xAA] {
            return Err("the FAT16 boot sector has no valid signature".to_owned());
        }
        let bytes_per_sector = u16::from_le_bytes([boot[11], boot[12]]) as u64;
        let sectors_per_cluster = boot[13] as u64;
        let reserved_sectors = u16::from_le_bytes([boot[14], boot[15]]) as u64;
        let fat_count = boot[16] as u64;
        let root_entries = u16::from_le_bytes([boot[17], boot[18]]) as u64;
        let total_sectors_16 = u16::from_le_bytes([boot[19], boot[20]]) as u64;
        let sectors_per_fat_16 = u16::from_le_bytes([boot[22], boot[23]]) as u64;
        let total_sectors_32 = u32::from_le_bytes(boot[32..36].try_into().unwrap()) as u64;
        let total_sectors = if total_sectors_16 != 0 { total_sectors_16 } else { total_sectors_32 };

        if bytes_per_sector != 512
            || sectors_per_cluster == 0
            || !sectors_per_cluster.is_power_of_two()
            || reserved_sectors == 0
            || fat_count == 0
            || sectors_per_fat_16 == 0
            || root_entries == 0
            || total_sectors == 0
        {
            return Err("the decrypted CTRNAND boot sector is not a supported FAT16 volume".to_owned());
        }

        let volume_bytes = total_sectors.checked_mul(bytes_per_sector)
            .ok_or_else(|| "FAT16 volume size overflow".to_owned())?;
        if volume_bytes > volume_size {
            return Err("the FAT16 BPB describes data beyond its containing partition".to_owned());
        }
        let root_start_sector = reserved_sectors
            .checked_add(fat_count.checked_mul(sectors_per_fat_16)
                .ok_or_else(|| "FAT16 root-directory offset overflow".to_owned())?)
            .ok_or_else(|| "FAT16 root-directory offset overflow".to_owned())?;
        let root_bytes = root_entries.checked_mul(32)
            .ok_or_else(|| "FAT16 root-directory size overflow".to_owned())?;
        let root_sectors = root_bytes.checked_add(bytes_per_sector - 1)
            .ok_or_else(|| "FAT16 root-directory size overflow".to_owned())? / bytes_per_sector;
        let data_start_sector = root_start_sector
            .checked_add(root_sectors)
            .ok_or_else(|| "FAT16 data-region offset overflow".to_owned())?;
        if data_start_sector >= total_sectors {
            return Err("the FAT16 root directory extends beyond the volume".to_owned());
        }
        let cluster_count = (total_sectors - data_start_sector) / sectors_per_cluster;
        let fat_entries = sectors_per_fat_16.checked_mul(bytes_per_sector)
            .ok_or_else(|| "FAT16 table size overflow".to_owned())? / 2;
        if cluster_count < 4 || cluster_count >= 65_525 || fat_entries < cluster_count + 2 {
            return Err("the decrypted CTRNAND volume does not have a valid FAT16 cluster count".to_owned());
        }

        Ok(FatGeometry {
            bytes_per_sector,
            reserved_sectors,
            root_start: root_start_sector * bytes_per_sector,
            root_bytes,
            data_start: data_start_sector * bytes_per_sector,
            cluster_bytes: sectors_per_cluster * bytes_per_sector,
            cluster_count,
        })
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<(), String> {
        let end = offset.checked_add(output.len() as u64)
            .ok_or_else(|| "FAT16 read range overflow".to_owned())?;
        if end > self.volume_size {
            return Err("FAT16 read extends beyond its volume".to_owned());
        }
        let absolute = self.volume_start.checked_add(offset)
            .ok_or_else(|| "FAT16 absolute read offset overflow".to_owned())?;
        self.image.seek(SeekFrom::Start(absolute)).map_err(io_error("seek in FAT16 volume"))?;
        self.image.read_exact(output).map_err(io_error("read FAT16 volume"))
    }

    fn root_entries(&mut self) -> Result<Vec<FatEntry>, String> {
        let mut bytes = vec![0u8; self.root_bytes as usize];
        self.read_at(self.root_start, &mut bytes)?;
        Ok(parse_directory(&bytes))
    }

    fn read_cluster(&mut self, cluster: u16) -> Result<Vec<u8>, String> {
        let cluster = cluster as u64;
        if cluster < 2 || cluster >= self.cluster_count + 2 {
            return Err("FAT16 directory or file references an out-of-range cluster".to_owned());
        }
        let offset = self.data_start + (cluster - 2) * self.cluster_bytes;
        let mut bytes = vec![0u8; self.cluster_bytes as usize];
        self.read_at(offset, &mut bytes)?;
        Ok(bytes)
    }

    fn next_cluster(&mut self, cluster: u16) -> Result<Option<u16>, String> {
        let fat_offset = self.reserved_sectors * self.bytes_per_sector + cluster as u64 * 2;
        let mut raw = [0u8; 2];
        self.read_at(fat_offset, &mut raw)?;
        let next = u16::from_le_bytes(raw);
        match next {
            0x0000 | 0x0001 | 0xFFF0..=0xFFF7 => {
                Err("FAT16 cluster chain contains a free or reserved cluster".to_owned())
            }
            0xFFF8..=0xFFFF => Ok(None),
            _ if next < 2 || next as u64 >= self.cluster_count + 2 => {
                Err("FAT16 cluster chain points outside the volume".to_owned())
            }
            _ => Ok(Some(next)),
        }
    }

    fn directory_entries(&mut self, first_cluster: u16) -> Result<Vec<FatEntry>, String> {
        let mut result = Vec::new();
        let mut cluster = Some(first_cluster);
        let mut visited = std::collections::HashSet::new();
        while let Some(current) = cluster {
            if !visited.insert(current) || visited.len() > MAX_DIRECTORY_CLUSTERS {
                return Err("FAT16 directory contains a cyclic or excessive cluster chain".to_owned());
            }
            let bytes = self.read_cluster(current)?;
            result.extend(parse_directory(&bytes));
            cluster = self.next_cluster(current)?;
        }
        Ok(result)
    }

    fn read_file(&mut self, entry: FatEntry) -> Result<Vec<u8>, String> {
        if entry.size as u64 > MAX_SYSTEM_SAVE_BYTES {
            return Err("the FAT16 file is larger than the supported 64 MiB limit".to_owned());
        }
        if entry.size == 0 {
            return Ok(Vec::new());
        }
        let mut output = Vec::with_capacity(entry.size as usize);
        let mut cluster = Some(entry.first_cluster);
        let mut visited = std::collections::HashSet::new();
        while let Some(current) = cluster {
            if !visited.insert(current) || visited.len() > MAX_DIRECTORY_CLUSTERS {
                return Err("FAT16 file contains a cyclic or excessive cluster chain".to_owned());
            }
            let bytes = self.read_cluster(current)?;
            let remaining = entry.size as usize - output.len();
            output.extend_from_slice(&bytes[..remaining.min(bytes.len())]);
            if output.len() == entry.size as usize {
                break;
            }
            cluster = self.next_cluster(current)?;
        }
        if output.len() != entry.size as usize {
            return Err("FAT16 file cluster chain ended before the declared file size".to_owned());
        }
        Ok(output)
    }
}

/// Locate and extract the Friends system-save DISA file at
/// /data/<ID0>/sysdata/00010032/00000000. The ID0 directory name is
/// console-specific, so it is discovered rather than hard-coded.
pub fn extract_friends_disa<R: Read + Seek>(image: R) -> Result<Vec<u8>, String> {
    let mut fat = Fat16::new(image)?;
    let root = fat.root_entries()?;
    let data_dir = root.into_iter()
        .find(|entry| entry.attributes & 0x10 != 0 && short_name_matches(&entry.name, "data"))
        .ok_or_else(|| "CTRNAND has no /data directory".to_owned())?;

    let mut sysdata_cluster = None;
    for id0 in fat.directory_entries(data_dir.first_cluster)? {
        if id0.attributes & 0x10 == 0 {
            continue;
        }
        for child in fat.directory_entries(id0.first_cluster)? {
            if child.attributes & 0x10 != 0 && short_name_matches(&child.name, "sysdata") {
                sysdata_cluster = Some(child.first_cluster);
                break;
            }
        }
        if sysdata_cluster.is_some() {
            break;
        }
    }
    let sysdata_cluster = sysdata_cluster
        .ok_or_else(|| "CTRNAND has no /data/<ID0>/sysdata directory".to_owned())?;

    let save_dir = fat.directory_entries(sysdata_cluster)?
        .into_iter()
        .find(|entry| entry.attributes & 0x10 != 0 && short_name_matches(&entry.name, "00010032"))
        .ok_or_else(|| "the Friends system save (00010032) is missing from CTRNAND".to_owned())?;
    let save_file = fat.directory_entries(save_dir.first_cluster)?
        .into_iter()
        .find(|entry| entry.attributes & 0x10 == 0 && short_name_matches(&entry.name, "00000000"))
        .ok_or_else(|| "the Friends system-save image (00000000) is missing".to_owned())?;

    let bytes = fat.read_file(save_file)?;
    if bytes.len() < 0x200 || &bytes[0x100..0x104] != b"DISA" {
        return Err("the Friends system-save file is not a valid DISA archive".to_owned());
    }
    Ok(bytes)
}

/// Locate and extract the shared Mii component NCCH at
/// /title/0004009b/00010202/content/00000000.app. The FAT16 volume is the
/// decrypted CTRNAND image already used for Friends-save extraction.
pub fn extract_mii_archive<R: Read + Seek>(image: R) -> Result<Vec<u8>, String> {
    let mut fat = Fat16::new(image)?;
    let root = fat.root_entries()?;
    let title = root.into_iter()
        .find(|entry| entry.attributes & 0x10 != 0 && short_name_matches(&entry.name, "title"))
        .ok_or_else(|| "CTRNAND has no /title directory".to_owned())?;

    let mut parent = title.first_cluster;
    let mut path = String::from("/title");
    for name in ["0004009b", "00010202", "content"] {
        path.push('/');
        path.push_str(name);
        let next = fat.directory_entries(parent)?
            .into_iter()
            .find(|entry| {
                entry.attributes & 0x10 != 0 && short_name_matches(&entry.name, name)
            })
            .ok_or_else(|| format!("CTRNAND has no {path} directory"))?;
        parent = next.first_cluster;
    }

    let archive = fat.directory_entries(parent)?
        .into_iter()
        .find(|entry| {
            entry.attributes & 0x10 == 0 && short_name_matches(&entry.name, "00000000.app")
        })
        .ok_or_else(|| format!("CTRNAND has no {path}/00000000.app archive"))?;
    let bytes = fat.read_file(archive)?;
    if bytes.len() <= 0x104 || &bytes[0x100..0x104] != b"NCCH" {
        return Err("the shared Mii title 00000000.app is not an NCCH archive".to_owned());
    }
    Ok(bytes)
}

/// Locate and extract the shared-extdata Mii database at
/// /data/<ID0>/extdata/00048000/f000000b/user/CFL_DB.dat. The ID0 folder is
/// discovered so the same extraction works for every console.
pub fn extract_mii_database<R: Read + Seek>(image: R) -> Result<Vec<u8>, String> {
    let mut fat = Fat16::new(image)?;
    let root = fat.root_entries()?;
    let data_dir = root.into_iter()
        .find(|entry| entry.attributes & 0x10 != 0 && short_name_matches(&entry.name, "data"))
        .ok_or_else(|| "CTRNAND has no /data directory".to_owned())?;

    for id0 in fat.directory_entries(data_dir.first_cluster)? {
        if id0.attributes & 0x10 == 0 {
            continue;
        }
        let Ok(children) = fat.directory_entries(id0.first_cluster) else { continue };
        let Some(extdata) = children.into_iter().find(|entry| {
            entry.attributes & 0x10 != 0 && short_name_matches(&entry.name, "extdata")
        }) else { continue };
        let Ok(children) = fat.directory_entries(extdata.first_cluster) else { continue };
        let Some(shared) = children.into_iter().find(|entry| {
            entry.attributes & 0x10 != 0 && short_name_matches(&entry.name, "00048000")
        }) else { continue };
        let Ok(children) = fat.directory_entries(shared.first_cluster) else { continue };
        let Some(title) = children.into_iter().find(|entry| {
            entry.attributes & 0x10 != 0 && short_name_matches(&entry.name, "f000000b")
        }) else { continue };
        let Ok(children) = fat.directory_entries(title.first_cluster) else { continue };
        let Some(user) = children.into_iter().find(|entry| {
            entry.attributes & 0x10 != 0 && short_name_matches(&entry.name, "user")
        }) else { continue };
        let Ok(children) = fat.directory_entries(user.first_cluster) else { continue };
        let Some(file) = children.into_iter().find(|entry| {
            entry.attributes & 0x10 == 0 && short_name_matches(&entry.name, "CFL_DB.dat")
        }) else { continue };
        return fat.read_file(file);
    }
    Err("CTRNAND has no shared-extdata Mii database (f000000b/user/CFL_DB.dat)".to_owned())
}

fn parse_directory(bytes: &[u8]) -> Vec<FatEntry> {
    let mut entries = Vec::new();
    for raw in bytes.chunks_exact(32) {
        let first = raw[0];
        if first == 0x00 {
            break;
        }
        if first == 0xE5 || raw[11] == 0x0F || raw[11] & 0x08 != 0 {
            continue;
        }
        let first_cluster = u16::from_le_bytes([raw[26], raw[27]]);
        let size = u32::from_le_bytes(raw[28..32].try_into().unwrap());
        let base = String::from_utf8_lossy(&raw[..8]).trim_end().to_owned();
        // FAT subdirectories contain "." and ".." navigation entries. Their
        // cluster numbers are not child directories (and ".." may be zero
        // for the root), so never treat them as Friends-save path components.
        if base == "." || base == ".." {
            continue;
        }
        let extension = String::from_utf8_lossy(&raw[8..11]).trim_end().to_owned();
        let name = if extension.is_empty() { base } else { format!("{base}.{extension}") };
        entries.push(FatEntry {
            name,
            attributes: raw[11],
            first_cluster,
            size,
        });
    }
    entries
}

fn short_name_matches(name: &str, expected: &str) -> bool {
    name.eq_ignore_ascii_case(expected)
}

fn io_error(context: &'static str) -> impl FnOnce(io::Error) -> String {
    move |error| format!("{context}: {error}")
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn ctrnand_xor_uses_console_pad_and_fixed_partition_offset() {
        let layout = CtrNandLayout { nand_offset: 4, xorpad_offset: 0, size: 4 };
        let mut nand = Cursor::new(vec![0, 0, 0, 0, 1, 2, 3, 4]);
        let mut pad = Cursor::new(vec![5, 6, 7, 8]);
        let mut output = Vec::new();
        decrypt_ctrnand(&mut nand, &mut pad, &mut output, layout).unwrap();
        assert_eq!(output, [4, 4, 4, 12]);
        assert_eq!(ctrnand_layout(false, O3DS_XORPAD_SIZE).unwrap().xorpad_offset, 0);
        assert_eq!(
            ctrnand_layout(false, 0x2F5D_0000).unwrap(),
            CtrNandLayout { nand_offset: 0x0B93_0000, xorpad_offset: 0, size: 0x2F5D_0000 }
        );
    }

    fn directory_entry(name: &str, extension: &str, attributes: u8, cluster: u16, size: u32) -> [u8; 32] {
        let mut entry = [b' '; 32];
        entry[..name.len()].copy_from_slice(name.as_bytes());
        entry[8..8 + extension.len()].copy_from_slice(extension.as_bytes());
        entry[11] = attributes;
        entry[26..28].copy_from_slice(&cluster.to_le_bytes());
        entry[28..32].copy_from_slice(&size.to_le_bytes());
        entry
    }

    fn synthetic_friends_fat16() -> Vec<u8> {
        const SECTOR: usize = 512;
        const SECTORS: usize = 8192;
        const ROOT_START: usize = 65 * SECTOR;
        const DATA_START: usize = 97 * SECTOR;
        let mut image = vec![0u8; SECTORS * SECTOR];
        image[11..13].copy_from_slice(&(512u16).to_le_bytes());
        image[13] = 1;
        image[14..16].copy_from_slice(&(1u16).to_le_bytes());
        image[16] = 2;
        image[17..19].copy_from_slice(&(512u16).to_le_bytes());
        image[19..21].copy_from_slice(&(SECTORS as u16).to_le_bytes());
        image[22..24].copy_from_slice(&(32u16).to_le_bytes());
        image[510..512].copy_from_slice(&[0x55, 0xAA]);

        // Mark all directory and file clusters end-of-chain in both FATs.
        for fat_start in [SECTOR, 33 * SECTOR] {
            for cluster in 2u16..=16 {
                let offset = fat_start + cluster as usize * 2;
                image[offset..offset + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
            }
        }

        image[ROOT_START..ROOT_START + 32]
            .copy_from_slice(&directory_entry("DATA", "", 0x10, 2, 0));
        image[ROOT_START + 32..ROOT_START + 64]
            .copy_from_slice(&directory_entry("TITLE", "", 0x10, 7, 0));
        image[DATA_START..DATA_START + 32]
            .copy_from_slice(&directory_entry(".", "", 0x10, 2, 0));
        image[DATA_START + 32..DATA_START + 64]
            .copy_from_slice(&directory_entry("..", "", 0x10, 0, 0));
        image[DATA_START + 64..DATA_START + 96]
            .copy_from_slice(&directory_entry("A1B2C3D4", "", 0x10, 3, 0));
        image[DATA_START + SECTOR..DATA_START + SECTOR + 32]
            .copy_from_slice(&directory_entry("SYSDATA", "", 0x10, 4, 0));
        image[DATA_START + SECTOR + 32..DATA_START + SECTOR + 64]
            .copy_from_slice(&directory_entry("EXTDATA", "", 0x10, 12, 0));
        image[DATA_START + 2 * SECTOR..DATA_START + 2 * SECTOR + 32]
            .copy_from_slice(&directory_entry("00010032", "", 0x10, 5, 0));
        image[DATA_START + 3 * SECTOR..DATA_START + 3 * SECTOR + 32]
            .copy_from_slice(&directory_entry("00000000", "", 0x20, 6, 0x200));
        image[DATA_START + 4 * SECTOR + 0x100..DATA_START + 4 * SECTOR + 0x104]
            .copy_from_slice(b"DISA");

        // Shared Mii component title /title/0004009b/00010202/content/00000000.app.
        image[DATA_START + 5 * SECTOR..DATA_START + 5 * SECTOR + 32]
            .copy_from_slice(&directory_entry("0004009B", "", 0x10, 8, 0));
        image[DATA_START + 6 * SECTOR..DATA_START + 6 * SECTOR + 32]
            .copy_from_slice(&directory_entry("00010202", "", 0x10, 9, 0));
        image[DATA_START + 7 * SECTOR..DATA_START + 7 * SECTOR + 32]
            .copy_from_slice(&directory_entry("CONTENT", "", 0x10, 10, 0));
        image[DATA_START + 8 * SECTOR..DATA_START + 8 * SECTOR + 32]
            .copy_from_slice(&directory_entry("00000000", "APP", 0x20, 11, 0x200));
        image[DATA_START + 9 * SECTOR + 0x100..DATA_START + 9 * SECTOR + 0x104]
            .copy_from_slice(b"NCCH");

        // Shared extdata Mii database /data/<ID0>/extdata/00048000/f000000b/user/CFL_DB.dat.
        image[DATA_START + 10 * SECTOR..DATA_START + 10 * SECTOR + 32]
            .copy_from_slice(&directory_entry("00048000", "", 0x10, 13, 0));
        image[DATA_START + 11 * SECTOR..DATA_START + 11 * SECTOR + 32]
            .copy_from_slice(&directory_entry("F000000B", "", 0x10, 14, 0));
        image[DATA_START + 12 * SECTOR..DATA_START + 12 * SECTOR + 32]
            .copy_from_slice(&directory_entry("USER", "", 0x10, 15, 0));
        image[DATA_START + 13 * SECTOR..DATA_START + 13 * SECTOR + 32]
            .copy_from_slice(&directory_entry("CFL_DB", "DAT", 0x20, 16, 16));
        image[DATA_START + 14 * SECTOR..DATA_START + 14 * SECTOR + 16]
            .copy_from_slice(b"MII-DB-TEST-DATA");

        image
    }

    #[test]
    fn finds_friends_disa_without_hard_coding_console_id0() {
        let disa = extract_friends_disa(Cursor::new(synthetic_friends_fat16())).unwrap();
        assert_eq!(&disa[0x100..0x104], b"DISA");
    }

    #[test]
    fn finds_shared_mii_archive_at_the_documented_title_path() {
        let archive = extract_mii_archive(Cursor::new(synthetic_friends_fat16())).unwrap();
        assert_eq!(archive.len(), 0x200);
        assert_eq!(&archive[0x100..0x104], b"NCCH");
    }

    #[test]
    fn finds_shared_mii_database_at_the_documented_extdata_path() {
        let database = extract_mii_database(Cursor::new(synthetic_friends_fat16())).unwrap();
        assert_eq!(database, b"MII-DB-TEST-DATA");
    }

    #[test]
    fn finds_friends_disa_inside_a_primary_mbr_fat16_partition() {
        const SECTOR: usize = 512;
        const PARTITION_START: usize = 128 * SECTOR;
        let volume = synthetic_friends_fat16();
        let sectors = (volume.len() / SECTOR) as u32;
        let mut image = vec![0u8; PARTITION_START + volume.len()];

        // An Old 2DS CTRNAND image starts with an MBR. The FAT16 boot sector
        // is in the primary partition, not at byte zero of the XOR-decrypted
        // CTRNAND region.
        image[446 + 4] = 0x06;
        image[446 + 8..446 + 12].copy_from_slice(&(PARTITION_START as u32 / SECTOR as u32).to_le_bytes());
        image[446 + 12..446 + 16].copy_from_slice(&sectors.to_le_bytes());
        image[510..512].copy_from_slice(&[0x55, 0xAA]);
        image[PARTITION_START..].copy_from_slice(&volume);

        let disa = extract_friends_disa(Cursor::new(image)).unwrap();
        assert_eq!(&disa[0x100..0x104], b"DISA");
    }

    #[test]
    fn finds_friends_disa_when_mbr_uses_an_unlisted_partition_type() {
        const SECTOR: usize = 512;
        const PARTITION_START: usize = 128 * SECTOR;
        let volume = synthetic_friends_fat16();
        let sectors = (volume.len() / SECTOR) as u32;
        let mut image = vec![0u8; PARTITION_START + volume.len()];

        image[446 + 4] = 0x83;
        image[446 + 8..446 + 12].copy_from_slice(&(PARTITION_START as u32 / SECTOR as u32).to_le_bytes());
        image[446 + 12..446 + 16].copy_from_slice(&sectors.to_le_bytes());
        image[510..512].copy_from_slice(&[0x55, 0xAA]);
        image[PARTITION_START..].copy_from_slice(&volume);

        let disa = extract_friends_disa(Cursor::new(image)).unwrap();
        assert_eq!(&disa[0x100..0x104], b"DISA");
    }

    #[test]
    fn finds_friends_disa_at_documented_old_3ds_offset_without_a_usable_mbr_entry() {
        const FAT16_START: usize = 0x2CA00;
        let volume = synthetic_friends_fat16();
        let mut image = vec![0u8; FAT16_START + volume.len()];
        image[510..512].copy_from_slice(&[0x55, 0xAA]);
        image[FAT16_START..].copy_from_slice(&volume);

        let disa = extract_friends_disa(Cursor::new(image)).unwrap();
        assert_eq!(&disa[0x100..0x104], b"DISA");
    }
}
