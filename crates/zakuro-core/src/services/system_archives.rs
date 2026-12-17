//! stand-ins for the console's shared data archives.

use std::path::{Path, PathBuf};

use zakuro_fs::romfs_build::{self, BuildFile};
use zakuro_fs::{NcchHeader, RomFs};

/// regions the country archive is partitioned by, as their directory names.
const REGIONS: [&str; 6] = ["CN", "EU", "JP", "KR", "TW", "US"];

/// country ids we describe, with the region each belongs to and its name.
const COUNTRIES: [(&str, u8, &str); 6] = [
    ("CN", 160, "China"),
    ("EU", 110, "United Kingdom"),
    ("JP", 1, "Japan"),
    ("KR", 136, "Korea"),
    ("TW", 128, "Taiwan"),
    ("US", 49, "United States"),
];

/// number of localised name slots in every entry, 12 languages, then four
/// repeats of slot 1 that the format requires.
const NAME_SLOTS: usize = 16;
/// bytes per localised name.
const NAME_SIZE: usize = 0x80;

/// builds the region manifest archive (the country and region tables).
pub fn region_manifest() -> Vec<u8> {
    let mut files = Vec::new();

    for region in REGIONS {
        let countries: Vec<(u8, &str)> = COUNTRIES
            .iter()
            .filter(|(r, _, _)| *r == region)
            .map(|(_, id, name)| (*id, *name))
            .collect();

        files.push(BuildFile {
            path: format!("{region}/country_LZ.bin"),
            data: lz11_store(&country_list(&countries)),
        });

        for (id, name) in countries {
            files.push(BuildFile {
                path: format!("{region}/{id}_LZ.bin"),
                data: lz11_store(&division_list(id, name)),
            });
        }
    }

    romfs_build::build(&files)
}

/// builds the profanity filter archive, a version file and one word list
/// per language, which titles read as %d.txt. a missing list makes the
/// filter refuse every name, so each holds a single word nobody types, an
/// empty one could read as a pattern matching anything.
pub fn bad_word_list() -> Vec<u8> {
    let mut files = vec![BuildFile {
        path: "badwordlist_ver.txt".into(),
        data: vec![0u8; 8],
    }];
    let mut words = Vec::new();
    for unit in "\u{FEFF}qzxqzxqzxqzx\n".encode_utf16() {
        words.extend_from_slice(&unit.to_le_bytes());
    }
    for language in 0..16 {
        files.push(BuildFile {
            path: format!("{language}.txt"),
            data: words.clone(),
        });
    }
    romfs_build::build(&files)
}

/// where the Mii resources dumped from a console are looked for, relative
/// to the working directory and then to the user's data directory.
const MII_RESOURCE_PATHS: &[&str] = &[
    "sysdata/CFL_Res.dat",
    "sysdata/CFL_Res.data",
    "CFL_Res.dat",
    "CFL_Res.data",
];

/// decrypted Mii component archives accepted directly from the user. Both
/// Azahar/Citra `.app.romfs` overrides and native `00000000.app` NCCH files
/// are supported.
const MII_ARCHIVE_PATHS: &[&str] = &[
    "sysdata/mii.app",
    "sysdata/mii.app.romfs",
    "sysdata/CFL_Res.app",
    "sysdata/CFL_Res.app.romfs",
    "sysdata/00000000.app",
    "sysdata/00000000.app.romfs",
    "nand/00000000000000000000000000000000/title/0004009b/00010202/content/00000000.app",
    "nand/00000000000000000000000000000000/title/0004009b/00010202/content/00000000.app.romfs",
    "user/nand/00000000000000000000000000000000/title/0004009b/00010202/content/00000000.app",
    "user/nand/00000000000000000000000000000000/title/0004009b/00010202/content/00000000.app.romfs",
];
const MIN_CFL_RES_SIZE: usize = 0x1000;

/// Open-source replacement RomFS used by Azahar/Citra when the console's
/// Mii component archive is unavailable. It contains a real CFL_Res.dat
/// with replacement face, hair, eye, nose and other component data.
const MII_FALLBACK_ROMFS: &[u8] =
    include_bytes!("../../../../assets/mii/mii.app.romfs");

fn mii_candidate_paths(data_dir: Option<&Path>, relative: &[&str]) -> Vec<PathBuf> {
    relative
        .iter()
        .map(PathBuf::from)
        .chain(relative.iter().filter_map(|path| Some(data_dir?.join(path))))
        .collect()
}

fn cfl_resource_from_romfs(image: &[u8], romfs: &RomFs) -> Result<Option<Vec<u8>>, String> {
    for name in ["CFL_Res.dat", "CFL_Res.data"] {
        let Ok(entry) = romfs.lookup(name) else { continue };
        let start = usize::try_from(romfs.file_data_offset(&entry))
            .map_err(|_| format!("the RomFS offset of {name} is too large"))?;
        let size = usize::try_from(entry.data_size)
            .map_err(|_| format!("the RomFS size of {name} is too large"))?;
        let end = start
            .checked_add(size)
            .ok_or_else(|| format!("the RomFS range of {name} overflows"))?;
        let bytes = image
            .get(start..end)
            .ok_or_else(|| format!("{name} extends beyond its RomFS image"))?;
        if bytes.len() < MIN_CFL_RES_SIZE {
            return Err(format!(
                "the Mii resource {name} is incomplete ({} bytes, expected at least {MIN_CFL_RES_SIZE})",
                bytes.len()
            ));
        }
        return Ok(Some(bytes.to_vec()));
    }
    Ok(None)
}

/// Extracts `CFL_Res.dat` from a decrypted Mii title NCCH (`00000000.app`),
/// a full IVFC RomFS image, or a level-3 `.app.romfs` override archive.
pub fn extract_mii_resource(archive: &[u8]) -> Result<Vec<u8>, String> {
    if NcchHeader::detect(archive) {
        let ncch = NcchHeader::parse(archive)
            .map_err(|error| format!("invalid Mii NCCH header: {error}"))?;
        if !ncch.is_decrypted() && ncch.crypto_method() != 0 {
            return Err(format!(
                "the Mii NCCH is encrypted (crypto method 0x{:02X}); dump it decrypted",
                ncch.crypto_method()
            ));
        }
        if !ncch.has_romfs() {
            return Err("the Mii NCCH has no RomFS partition".to_owned());
        }
        let romfs_end = ncch.romfs_offset
            .checked_add(ncch.romfs_size)
            .ok_or_else(|| "the Mii NCCH RomFS range overflows".to_owned())?;
        if romfs_end > archive.len() as u64 {
            return Err("the Mii NCCH RomFS extends beyond the file".to_owned());
        }
        let romfs = RomFs::parse(archive, ncch.romfs_offset)
            .map_err(|error| format!("could not parse the Mii NCCH RomFS: {error}"))?;
        return cfl_resource_from_romfs(archive, &romfs)?
            .ok_or_else(|| "the Mii NCCH RomFS has no CFL_Res.dat or CFL_Res.data".to_owned());
    }

    let mut errors = Vec::new();
    match RomFs::parse_level3(archive, 0) {
        Ok(romfs) => match cfl_resource_from_romfs(archive, &romfs) {
            Ok(Some(resource)) => return Ok(resource),
            Ok(None) => errors.push("level-3 RomFS has no CFL_Res.dat or CFL_Res.data".to_owned()),
            Err(error) => return Err(error),
        },
        Err(error) => errors.push(format!("not a level-3 RomFS: {error}")),
    }
    match RomFs::parse(archive, 0) {
        Ok(romfs) => match cfl_resource_from_romfs(archive, &romfs) {
            Ok(Some(resource)) => return Ok(resource),
            Ok(None) => errors.push("IVFC RomFS has no CFL_Res.dat or CFL_Res.data".to_owned()),
            Err(error) => return Err(error),
        },
        Err(error) => errors.push(format!("not an IVFC RomFS: {error}")),
    }
    Err(format!("not a usable Mii archive ({})", errors.join("; ")))
}

/// serves the Mii component archive. A user's own extracted CFL_Res.dat or
/// decrypted `.app`/`.app.romfs` takes priority; otherwise the bundled
/// open-source archive ensures Miis still have drawable heads without a
/// NAND/system-title installation.
pub fn mii_data(data_dir: Option<&std::path::Path>) -> Vec<u8> {
    let dumped = mii_candidate_paths(data_dir, MII_RESOURCE_PATHS)
        .into_iter()
        .find_map(|path| match std::fs::read(&path) {
            Ok(data) if data.len() >= MIN_CFL_RES_SIZE => Some(data),
            Ok(data) if !data.is_empty() => {
                log::warn!(
                    "ignoring incomplete Mii resource dump at {} ({} bytes); trying the next source",
                    path.display(),
                    data.len()
                );
                None
            }
            _ => None,
        })
        .or_else(|| {
            mii_candidate_paths(data_dir, MII_ARCHIVE_PATHS)
                .into_iter()
                .find_map(|path| {
                    let bytes = match std::fs::read(&path) {
                        Ok(bytes) if !bytes.is_empty() => bytes,
                        Ok(_) => {
                            log::warn!("ignoring empty Mii archive at {}", path.display());
                            return None;
                        }
                        Err(_) => return None,
                    };
                    match extract_mii_resource(&bytes) {
                        Ok(resource) => {
                            log::info!(
                                "using the user's Mii archive at {} ({} KiB CFL_Res)",
                                path.display(),
                                resource.len() / 1024
                            );
                            Some(resource)
                        }
                        Err(error) => {
                            log::warn!("ignoring unusable Mii archive at {}: {error}", path.display());
                            None
                        }
                    }
                })
        });

    match dumped {
        Some(data) => {
            log::info!("using the user's dumped Mii resources ({} KiB)", data.len() / 1024);
            romfs_build::build(&[BuildFile { path: "CFL_Res.dat".into(), data }])
        }
        None => {
            log::info!(
                "no dumped Mii resources found; using bundled open-source Mii archive ({} KiB)",
                MII_FALLBACK_ROMFS.len() / 1024
            );
            MII_FALLBACK_ROMFS.to_vec()
        }
    }
}

/// where a decrypted NAND dump's shared TLS-root-certificate RomFS is
/// found. This archive is title 0004009B00010602; it is separate from the
/// ClCertA client certificate/key pair used for mutual TLS.
const TLS_ROOT_ARCHIVE_PATHS: &[&str] = &[
    "sysdata/TLSRootCerts.romfs",
    "sysdata/tls-root-certificates.romfs",
    "nand/00000000000000000000000000000000/title/0004009b/00010602/content/00000000.app.romfs",
    "user/nand/00000000000000000000000000000000/title/0004009b/00010602/content/00000000.app.romfs",
];

/// reads the user's own 3DS TLS trust-store archive. No Nintendo certificate
/// database is bundled; the game can still boot when the archive is absent,
/// but HTTPS HLE must report that trust roots are unavailable.
pub fn tls_root_certificates(data_dir: Option<&std::path::Path>) -> Vec<u8> {
    let candidates = TLS_ROOT_ARCHIVE_PATHS
        .iter()
        .map(std::path::PathBuf::from)
        .chain(TLS_ROOT_ARCHIVE_PATHS.iter().filter_map(|path| Some(data_dir?.join(path))));
    for path in candidates {
        match std::fs::read(&path) {
            Ok(bytes) if !bytes.is_empty() => {
                log::info!("using the dumped 3DS TLS root certificate archive from {} ({} KiB)", path.display(), bytes.len() / 1024);
                return bytes;
            }
            Ok(_) => log::warn!("the dumped TLS root certificate archive at {} is empty", path.display()),
            Err(_) => {}
        }
    }
    log::warn!("no 3DS TLS root certificate archive found; HTTPS requests will not have the console's trust store");
    Vec::new()
}

/// the per-region table of countries, two sections (the second patches the
/// first), then a copy of each section-0 entry's sort order, then a bitmap
/// of which countries are eShop-locked.
fn country_list(countries: &[(u8, &str)]) -> Vec<u8> {
    let mut out = Vec::new();

    for _section in 0..2 {
        out.extend_from_slice(&(countries.len() as u32).to_le_bytes());
        for (index, (id, name)) in countries.iter().enumerate() {
            out.extend_from_slice(&[0, 0, 0, *id]);
            out.extend_from_slice(&1u32.to_le_bytes()); // one division
            out.extend_from_slice(&0u32.to_le_bytes());
            write_names(&mut out, name);
            write_sort(&mut out, index as u8);
            out.extend_from_slice(&[0u8; 0x20]);
        }
    }

    for (index, _) in countries.iter().enumerate() {
        write_sort(&mut out, index as u8);
    }
    write_lock_bitmap(&mut out, countries.len());
    out
}

/// the per-country table of divisions (states, prefectures and the like).
fn division_list(country: u8, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let divisions = 1usize;

    for section in 0..2 {
        // the first section stores one less than it holds, the reader adds
        // it back. The second stores its real length.
        let stored = if section == 0 {
            divisions as u32 - 1
        } else {
            divisions as u32
        };
        out.extend_from_slice(&stored.to_le_bytes());
        for division in 0..divisions {
            out.extend_from_slice(&[0, 0, division as u8, country]);
            write_names(&mut out, name);
            write_sort(&mut out, division as u8);
            out.extend_from_slice(&0u16.to_le_bytes()); // latitude
            out.extend_from_slice(&0u16.to_le_bytes()); // longitude
        }
    }

    for division in 0..divisions {
        write_sort(&mut out, division as u8);
    }
    write_lock_bitmap(&mut out, divisions);
    out
}

/// writes the 16 name slots.
fn write_names(out: &mut Vec<u8>, name: &str) {
    let mut encoded = Vec::with_capacity(NAME_SIZE);
    for unit in name.encode_utf16() {
        encoded.extend_from_slice(&unit.to_le_bytes());
    }
    encoded.resize(NAME_SIZE, 0);

    for _ in 0..NAME_SLOTS {
        out.extend_from_slice(&encoded);
    }
}

/// writes the 16 sort-order slots, where the last four repeat slot 0.
fn write_sort(out: &mut Vec<u8>, index: u8) {
    out.extend_from_slice(&[index; NAME_SLOTS]);
}

/// writes the trailing bitmap of eShop-locked entries, one bit each, all
/// clear, nothing here is locked.
fn write_lock_bitmap(out: &mut Vec<u8>, entries: usize) {
    for _ in 0..(entries / 32 + 1) {
        out.extend_from_slice(&0u32.to_le_bytes());
    }
}

/// wraps data in an LZ11 container without actually compressing it, every byte
/// is emitted as a literal.
fn lz11_store(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 8 + 8);
    out.push(0x11);
    let size = data.len() as u32;
    out.extend_from_slice(&size.to_le_bytes()[..3]);

    for chunk in data.chunks(8) {
        out.push(0); // eight literals, no back-references
        out.extend_from_slice(chunk);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use zakuro_fs::romfs::RomFs;

    /// decompresses an LZ11 stream, so a test can check what a title would
    /// actually read rather than the container around it.
    fn lz11_decompress(data: &[u8]) -> Vec<u8> {
        assert_eq!(data[0], 0x11, "not an LZ11 stream");
        let size = u32::from_le_bytes([data[1], data[2], data[3], 0]) as usize;
        let mut out = Vec::with_capacity(size);
        let mut cursor = 4;
        while out.len() < size {
            let flags = data[cursor];
            cursor += 1;
            for bit in 0..8 {
                if out.len() >= size {
                    break;
                }
                assert_eq!(flags >> (7 - bit) & 1, 0, "unexpected back-reference");
                out.push(data[cursor]);
                cursor += 1;
            }
        }
        out
    }

    /// A user-provided CFL_Res.dat wins, but a valid open-source component
    /// archive is supplied when no NAND/system resource dump is available.
    #[test]
    fn the_mii_data_archive_prefers_user_resources_and_has_a_real_fallback() {
        let dir = std::env::temp_dir().join(format!("zakuro-mii-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sysdata")).unwrap();
        let dumped: Vec<u8> = (0..0x2000u32).map(|i| (i * 7) as u8).collect();
        std::fs::write(dir.join("sysdata/CFL_Res.dat"), &dumped).unwrap();
        let resource = |image: Vec<u8>| {
            let romfs = RomFs::parse_level3(&image, 0).expect("the archive should be a RomFS");
            let entry = romfs.lookup("CFL_Res.dat").expect("the resource file should exist");
            let start = romfs.file_data_offset(&entry) as usize;
            image[start..start + entry.data_size as usize].to_vec()
        };

        assert_eq!(resource(mii_data(Some(&dir))), dumped);
        std::fs::remove_dir_all(&dir).unwrap();

        let fallback_image = mii_data(Some(&dir));
        assert_eq!(
            fallback_image.as_slice(),
            include_bytes!("../../../../assets/mii/mii.app.romfs")
        );
        let fallback_resource = resource(fallback_image);
        assert!(fallback_resource.len() > MIN_CFL_RES_SIZE);
        assert!(fallback_resource.iter().any(|byte| *byte != 0));
    }

    #[test]
    fn a_truncated_mii_resource_dump_does_not_mask_the_bundled_fallback() {
        let dir = std::env::temp_dir().join(format!("zakuro-mii-truncated-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sysdata")).unwrap();
        std::fs::write(dir.join("sysdata/CFL_Res.dat"), [0x11u8; 128]).unwrap();

        let image = mii_data(Some(&dir));
        let romfs = RomFs::parse_level3(&image, 0).expect("the fallback archive should parse");
        let entry = romfs.lookup("CFL_Res.dat").expect("the fallback resource should exist");
        assert!(entry.data_size as usize > MIN_CFL_RES_SIZE);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn extracts_cfl_res_from_ncch_and_romfs_archives() {
        let resource: Vec<u8> = (0..0x2000u32).map(|i| ((i * 13) % 251) as u8).collect();
        let app = zakuro_fs::testing::ncch(
            0x0004_009B_0001_0202,
            None,
            &[("CFL_Res.dat", &resource)],
        );
        assert_eq!(extract_mii_resource(&app).unwrap(), resource);

        let level3 = romfs_build::build(&[BuildFile {
            path: "CFL_Res.dat".into(),
            data: resource.clone(),
        }]);
        assert_eq!(extract_mii_resource(&level3).unwrap(), resource);

        let mut full_ivfc = vec![0u8; 0x60];
        full_ivfc[..4].copy_from_slice(b"IVFC");
        full_ivfc[4..8].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        full_ivfc[0x4C] = 4;
        full_ivfc.extend_from_slice(&level3);
        assert_eq!(extract_mii_resource(&full_ivfc).unwrap(), resource);
    }

    #[test]
    fn mii_data_uses_a_user_ncch_archive_and_rejects_an_encrypted_archive() {
        let dir = std::env::temp_dir().join(format!("zakuro-mii-archive-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let resource: Vec<u8> = (0..0x2000u32).map(|i| ((i * 17) % 253) as u8).collect();
        let app = zakuro_fs::testing::ncch(
            0x0004_009B_0001_0202,
            None,
            &[("CFL_Res.dat", &resource)],
        );
        let archive_path = dir.join(
            "nand/00000000000000000000000000000000/title/0004009b/00010202/content/00000000.app",
        );
        std::fs::create_dir_all(archive_path.parent().unwrap()).unwrap();
        std::fs::write(&archive_path, &app).unwrap();

        let image = mii_data(Some(&dir));
        let romfs = RomFs::parse_level3(&image, 0).expect("the extracted archive should parse");
        let entry = romfs.lookup("CFL_Res.dat").expect("CFL_Res.dat should exist");
        let start = romfs.file_data_offset(&entry) as usize;
        assert_eq!(&image[start..start + entry.data_size as usize], resource.as_slice());

        std::fs::remove_file(&archive_path).unwrap();
        std::fs::create_dir_all(dir.join("sysdata")).unwrap();
        let mut encrypted = app;
        encrypted[0x18B] = 1;
        encrypted[0x18F] = 0;
        std::fs::write(dir.join("sysdata/mii.app"), &encrypted).unwrap();
        assert_eq!(
            mii_data(Some(&dir)).as_slice(),
            include_bytes!("../../../../assets/mii/mii.app.romfs")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// the TLS trust store is loaded from the user's own decrypted NAND
    /// dump, and the project does not ship Nintendo's certificates.
    #[test]
    fn the_tls_root_archive_uses_user_supplied_system_data() {
        let dir = std::env::temp_dir().join(format!("zakuro-tls-roots-{}", std::process::id()));
        let relative = std::path::Path::new(TLS_ROOT_ARCHIVE_PATHS[0]);
        let path = dir.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let dumped = b"test certificate archive".to_vec();
        std::fs::write(&path, &dumped).unwrap();
        assert_eq!(tls_root_certificates(Some(&dir)), dumped);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(tls_root_certificates(Some(&dir)).is_empty());
    }

    #[test]
    fn the_region_manifest_is_a_readable_archive() {
        let image = region_manifest();
        let romfs = RomFs::parse_level3(&image, 0).expect("the manifest should be a RomFS");

        let entry = romfs
            .lookup("US/country_LZ.bin")
            .expect("the US country table should exist");
        let start = romfs.file_data_offset(&entry) as usize;
        let raw = &image[start..start + entry.data_size as usize];
        let decompressed = lz11_decompress(raw);

        // one country in the US region, and it is the United States.
        assert_eq!(u32::from_le_bytes(decompressed[0..4].try_into().unwrap()), 1);
        assert_eq!(decompressed[4..8], [0, 0, 0, 49]);

        romfs
            .lookup("US/49_LZ.bin")
            .expect("the US division table should exist");
    }

    /// every entry is a fixed size, and a reader walks them by that size, so
    /// a single byte of drift makes the whole table unreadable.
    #[test]
    fn entries_are_the_documented_size() {
        let countries = [(49u8, "United States")];
        let list = country_list(&countries);
        // two sections of (count + one 0x83C entry), then one sort copy of
        // 16 bytes, then one word of lock bits.
        assert_eq!(list.len(), 2 * (4 + 0x83C) + 16 + 4);

        let divisions = division_list(49, "United States");
        assert_eq!(divisions.len(), 2 * (4 + 0x818) + 16 + 4);
    }

    #[test]
    fn the_bad_word_list_is_a_readable_archive() {
        let image = bad_word_list();
        RomFs::parse_level3(&image, 0).expect("the word list should be a RomFS");
    }
}
