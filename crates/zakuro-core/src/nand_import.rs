//! Safe inspection and import of a user's own 3DS NAND backup.
//!
//! The embedded essential.exefs provides the signed device identity. Complete
//! Friends-account import additionally requires the matching console's
//! CTRNAND XORpad in the same ZIP, or for an Old 3DS a user-supplied Boot9
//! dump from which the CTRNAND key is derived using that console's own OTP
//! and NAND CID records.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const SECTOR_SIZE: u64 = 0x200;
const ESSENTIAL_OFFSET: usize = 0x200;
const EXEFS_HEADER_SIZE: usize = 0x200;
const ESSENTIAL_SIZE: usize = 0x2200;
const PREFIX_SIZE: usize = ESSENTIAL_OFFSET + ESSENTIAL_SIZE;
const MAX_IMAGE_SIZE: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NandBackupReport {
    /// File within a ZIP, or the input file name for a raw image.
    pub image_name: String,
    pub image_size: u64,
    pub console_model: &'static str,
    pub region: &'static str,
    /// Device serial is shown only in the local import result, never logged.
    pub serial_number: String,
    /// True only when CTRNAND was decrypted and the Friends FPAC/FPMD
    /// records were extracted and validated.
    pub friends_save_imported: bool,
    /// True when CTRNAND was decrypted and its shared Mii title supplied a
    /// usable CFL_Res.dat component resource.
    pub mii_resources_imported: bool,
    /// True when the console's shared-extdata CFL_DB.dat supplied a valid
    /// personal Mii database and it is installed (or already installed).
    pub mii_database_imported: bool,
    /// True when CTRNAND was decrypted with the user's Boot9 dump instead
    /// of a separately supplied CTRNAND XORpad.
    pub boot9_decryption_used: bool,
    /// True when LocalFriendCodeSeed_B passed Nintendo's RSA-2048
    /// PKCS#1 v1.5 SHA-256 signature check.
    pub friend_code_seed_signature_valid: bool,
}

#[derive(Default)]
struct SystemDataExtraction {
    friend_records: Option<crate::nand_disa::FriendRecords>,
    mii_resource: Option<Vec<u8>>,
    mii_database: Option<Vec<u8>>,
    boot9_decryption_used: bool,
}

/// Inspect a raw NAND image or a ZIP containing exactly one recognized NAND
/// image. Only the first 0x2400 bytes are read; the multi-gigabyte image is
/// never expanded into memory.
pub fn inspect_nand_backup(path: &Path) -> Result<NandBackupReport, String> {
    let mut file = File::open(path)
        .map_err(|error| format!("could not open NAND backup: {error}"))?;
    let file_size = file.metadata()
        .map_err(|error| format!("could not inspect NAND backup: {error}"))?
        .len();
    if file_size < 4 {
        return Err("the selected file is too small to be a NAND backup".to_owned());
    }

    let mut signature = [0u8; 4];
    file.read_exact(&mut signature)
        .map_err(|error| format!("could not read backup header: {error}"))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|error| format!("could not seek in backup: {error}"))?;

    let (image_name, image_size, prefix) = if signature == *b"PK\x03\x04"
        || signature == *b"PK\x05\x06"
        || signature == *b"PK\x07\x08"
    {
        read_zip_image(file)?
    } else {
        if file_size > MAX_IMAGE_SIZE {
            return Err("the NAND image is larger than the supported 4 GiB limit".to_owned());
        }
        if file_size < PREFIX_SIZE as u64 {
            return Err("the NAND image is truncated; a GodMode9 backup with embedded essential.exefs is required".to_owned());
        }
        let mut prefix = vec![0u8; PREFIX_SIZE];
        file.read_exact(&mut prefix)
            .map_err(|error| format!("could not read NAND backup header: {error}"))?;
        overlay_sibling_essential(path, &mut prefix)?;
        (path.file_name().and_then(|name| name.to_str()).unwrap_or("NAND image").to_owned(), file_size, prefix)
    };

    parse_prefix(&image_name, image_size, &prefix)
}

fn read_zip_image(file: File) -> Result<(String, u64, Vec<u8>), String> {
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|error| format!("NAND.zip is not a readable ZIP archive: {error}"))?;
    if archive.len() == 0 || archive.len() > MAX_ZIP_ENTRIES {
        return Err(format!("the ZIP must contain between 1 and {MAX_ZIP_ENTRIES} entries"));
    }

    let mut candidates = Vec::new();
    for index in 0..archive.len() {
        let entry = archive.by_index(index)
            .map_err(|error| format!("could not inspect ZIP entry {index}: {error}"))?;
        if entry.is_dir() {
            continue;
        }
        let entry_name = entry.name()
            .map_err(|error| format!("ZIP entry {index} has an invalid name: {error}"))?;
        let basename = entry_name.rsplit('/').next().unwrap_or(entry_name.as_ref());
        let normalized = basename.to_ascii_lowercase();
        if matches!(normalized.as_str(), "nand.bin" | "sysnand.bin" | "emunand.bin" | "nandmin.bin") {
            candidates.push((index, entry_name.into_owned(), entry.size()));
        }
    }

    if candidates.is_empty() {
        return Err("NAND.zip does not contain NAND.bin, SysNAND.bin, EmuNAND.bin, or NANDmin.bin".to_owned());
    }
    if candidates.len() != 1 {
        return Err("NAND.zip contains more than one NAND image; keep only the backup you want to import".to_owned());
    }

    let (index, image_name, image_size) = candidates.remove(0);
    if image_size > MAX_IMAGE_SIZE {
        return Err("the NAND image inside the ZIP is larger than the supported 4 GiB limit".to_owned());
    }
    if image_size < PREFIX_SIZE as u64 {
        return Err("the NAND image inside the ZIP is truncated or does not contain an embedded essential backup".to_owned());
    }

    let mut entry = archive.by_index(index)
        .map_err(|error| format!("could not open {image_name} in NAND.zip: {error}"))?;
    let mut prefix = vec![0u8; PREFIX_SIZE];
    entry.read_exact(&mut prefix)
        .map_err(|error| format!("could not read the NAND header and embedded essential backup from {image_name}: {error}"))?;
    drop(entry);

    // GodMode9 can also export essential.exefs as a separate file. Accept it
    // inside the same ZIP and place it into the canonical sector-1 position
    // for validation. The backup remains a single user-selected archive.
    let mut essentials = Vec::new();
    for entry_index in 0..archive.len() {
        let entry = archive.by_index(entry_index)
            .map_err(|error| format!("could not inspect ZIP entry {entry_index}: {error}"))?;
        if entry.is_dir() {
            continue;
        }
        let entry_name = entry.name()
            .map_err(|error| format!("ZIP entry {entry_index} has an invalid name: {error}"))?;
        let basename = entry_name.rsplit('/').next().unwrap_or(entry_name.as_ref());
        if basename.eq_ignore_ascii_case("essential.exefs") {
            essentials.push((entry_index, entry.size()));
        }
    }
    if essentials.len() > 1 {
        return Err("NAND.zip contains more than one essential.exefs file".to_owned());
    }
    if let Some((essential_index, essential_size)) = essentials.first().copied() {
        if essential_size != ESSENTIAL_SIZE as u64 {
            return Err(format!("essential.exefs must be exactly 0x{ESSENTIAL_SIZE:X} bytes"));
        }
        let mut essential_entry = archive.by_index(essential_index)
            .map_err(|error| format!("could not open essential.exefs: {error}"))?;
        essential_entry.read_exact(&mut prefix[ESSENTIAL_OFFSET..PREFIX_SIZE])
            .map_err(|error| format!("could not read essential.exefs: {error}"))?;
    }

    Ok((image_name, image_size, prefix))
}

fn parse_prefix(image_name: &str, image_size: u64, prefix: &[u8]) -> Result<NandBackupReport, String> {
    if prefix.len() < PREFIX_SIZE {
        return Err("the NAND header is incomplete".to_owned());
    }
    let ncsd = &prefix[..0x200];
    if &ncsd[0x100..0x104] != b"NCSD" {
        return Err("the selected image does not have a Nintendo 3DS NAND NCSD header".to_owned());
    }

    // GodMode9 rejects cartridge NCSD images here: a NAND header has a zero
    // media ID and at least one FIRM partition.
    if ncsd[0x108..0x110].iter().any(|byte| *byte != 0) {
        return Err("the selected NCSD image has a cartridge media ID, not a NAND media ID".to_owned());
    }
    let declared_sectors = u32::from_le_bytes(ncsd[0x104..0x108].try_into().unwrap()) as u64;
    let declared_bytes = declared_sectors.checked_mul(SECTOR_SIZE)
        .ok_or_else(|| "NAND image size overflows".to_owned())?;
    // NCSD media_size describes the logical medium capacity, not necessarily
    // the length of a GodMode9 minsize/trimmed dump. Accept a shorter image
    // when every declared partition is actually present in the file.
    if declared_bytes < PREFIX_SIZE as u64 || declared_bytes > MAX_IMAGE_SIZE {
        return Err("the NAND image has an invalid NCSD media size".to_owned());
    }

    let available_sectors = image_size / SECTOR_SIZE;
    let mut last_end = 0u64;
    let mut partitions = 0usize;
    let mut firm_partitions = 0usize;
    for index in 0..8 {
        let fs_type = ncsd[0x110 + index];
        let offset = u32::from_le_bytes(ncsd[0x120 + index * 8..0x124 + index * 8].try_into().unwrap()) as u64;
        let size = u32::from_le_bytes(ncsd[0x124 + index * 8..0x128 + index * 8].try_into().unwrap()) as u64;
        if size == 0 {
            if fs_type != 0 {
                return Err("the NAND NCSD partition table contains an empty partition with a type".to_owned());
            }
            continue;
        }
        if fs_type == 0 || offset < last_end {
            return Err("the NAND NCSD partition table is malformed or overlapping".to_owned());
        }
        let end = offset.checked_add(size)
            .ok_or_else(|| "NAND partition size overflows".to_owned())?;
        if end > declared_sectors {
            return Err("a NAND partition extends beyond the declared image size".to_owned());
        }
        if end > available_sectors {
            return Err(format!(
                "NAND partition {index} extends beyond the supplied image; the dump is truncated"
            ));
        }
        last_end = end;
        partitions += 1;
        if fs_type == 3 {
            firm_partitions += 1;
        }
    }
    if partitions < 2 || firm_partitions == 0 {
        return Err("the image does not contain the expected NAND and FIRM partitions".to_owned());
    }

    let essential = &prefix[ESSENTIAL_OFFSET..ESSENTIAL_OFFSET + ESSENTIAL_SIZE];
    if &essential[EXEFS_HEADER_SIZE..EXEFS_HEADER_SIZE + 0x200] != ncsd {
        return Err("the embedded essential.exefs NAND header does not match the image header".to_owned());
    }
    validate_essential(essential)?;

    let secure = essential_file(essential, 1);
    // SecureInfo stores a fixed 0x0F-byte serial field at 0x102; it is not
    // NUL-terminated. Unused trailing bytes can be padding, so accept only
    // the leading ASCII alphanumeric serial text.
    let serial_bytes = &secure[0x102..0x111];
    let serial_len = serial_bytes.iter()
        .take_while(|byte| byte.is_ascii_alphanumeric())
        .count();
    if serial_len == 0 {
        return Err("SecureInfo does not contain an ASCII serial number".to_owned());
    }
    let serial_number = std::str::from_utf8(&serial_bytes[..serial_len])
        .map_err(|_| "SecureInfo contains a non-ASCII serial number".to_owned())?
        .to_owned();
    if serial_number.is_empty() {
        return Err("SecureInfo does not contain a serial number".to_owned());
    }
    let model = match serial_number.as_bytes()[0] {
        b'C' => "Old 3DS (CTR)",
        b'S' => "Old 3DS XL (SPR)",
        b'A' => "Old 2DS (FTR)",
        b'Y' => "New 3DS (KTR)",
        b'Q' => "New 3DS XL (RED)",
        b'N' => "New 2DS XL (JAN)",
        _ => return Err("SecureInfo contains an unrecognized 3DS model serial prefix".to_owned()),
    };
    let region = match secure[0x100] {
        0 => "Japan",
        1 => "USA",
        2 => "Europe",
        3 => "Australia",
        4 => "China",
        5 => "Korea",
        6 => "Taiwan",
        _ => "Unknown",
    };

    let seed = essential_file(essential, 3);
    let friend_code_seed_signature_valid = crate::nand_crypto::verify_lfcs_seed(seed).unwrap_or(false);
    if !friend_code_seed_signature_valid {
        log::warn!("NAND import: LocalFriendCodeSeed_B RSA signature could not be verified against Nintendo's public key; the identity will be marked unverified");
    }

    Ok(NandBackupReport {
        image_name: image_name.to_owned(),
        image_size,
        console_model: model,
        region,
        serial_number,
        friends_save_imported: false,
        mii_resources_imported: false,
        mii_database_imported: false,
        boot9_decryption_used: false,
        friend_code_seed_signature_valid,
    })
}

/// Extract the device records in GodMode9's essential backup and, when the
/// same ZIP also contains the matching console's CTRNAND XORpad, decrypt
/// CTRNAND and extract the Friends system-save records. The NAND image itself
/// is never copied, and no console data is uploaded.
pub fn import_nand_backup(path: &Path, data_dir: &Path) -> Result<NandBackupReport, String> {
    let mut report = inspect_nand_backup(path)?;
    let prefix = read_prefix_again(path, &report.image_name)?;
    // The CTRNAND XORpad is generated by the same console and may be included
    // in the selected ZIP. An Old 3DS Boot9 dump in the ZIP or beside a raw
    // NAND is also accepted as an alternative decryption source. Without
    // either, identity files can still be imported, but the Friends save
    // must remain explicitly incomplete.
    let extraction = extract_system_data_from_zip(path, &report, &prefix)?;
    let friend_records = extraction.friend_records;
    let mii_resource = extraction.mii_resource;
    let mii_database = extraction.mii_database;
    report.friends_save_imported = friend_records.is_some();
    report.mii_resources_imported = mii_resource.is_some();
    report.boot9_decryption_used = extraction.boot9_decryption_used;
    let essential = &prefix[ESSENTIAL_OFFSET..ESSENTIAL_OFFSET + ESSENTIAL_SIZE];

    let sysdata = data_dir.join("sysdata");
    fs::create_dir_all(&sysdata)
        .map_err(|error| format!("could not create the application's private system-data folder: {error}"))?;
    set_private_directory_permissions(&sysdata)
        .map_err(|error| format!("could not secure the system-data folder: {error}"))?;

    let seed = essential_file(essential, 3);
    if seed.len() != 0x110 || seed[0x108..0x110].iter().all(|byte| *byte == 0) {
        return Err("the embedded LocalFriendCodeSeed_B record is empty or invalid".to_owned());
    }
    let secure = essential_file(essential, 1);
    let movable = essential_file(essential, 2);
    let nand_cid = essential_file(essential, 4);
    let otp = essential_file(essential, 5);

    let mut mac = [0u8; 6];
    generate_virtual_nintendo_mac(&mut mac)?;
    let mac_text = format_mac(mac);
    let nasc_config = serde_json::json!({
        "mac_address": mac_text,
        "bssid": mac_text,
        "apinfo": "01:0000000000",
        "device_name": "Mario Kart 7",
        "serial_number": report.serial_number.clone(),
        "fpd_version": 16
    });
    let nasc_bytes = serde_json::to_vec_pretty(&nasc_config)
        .map_err(|error| format!("could not prepare local network configuration: {error}"))?;

    let mut outputs: Vec<(PathBuf, &[u8])> = vec![
        (sysdata.join("LocalFriendCodeSeed_B"), seed),
        (sysdata.join("SecureInfo_A"), secure),
        (sysdata.join("movable.sed"), movable),
        (sysdata.join("nand_cid.bin"), nand_cid),
        (sysdata.join("otp.bin"), otp),
        (sysdata.join("nasc.json"), nasc_bytes.as_slice()),
    ];
    if let Some(resource) = mii_resource.as_deref() {
        outputs.push((sysdata.join("CFL_Res.dat"), resource));
    }
    if let Some(records) = friend_records.as_ref() {
        let account_dir = data_dir.join("user/nand/system-save/0000000000010032/2");
        fs::create_dir_all(&account_dir)
            .map_err(|error| format!("could not create the Friends system-save folder: {error}"))?;
        set_private_directory_permissions(&account_dir)
            .map_err(|error| format!("could not secure the Friends system-save folder: {error}"))?;
        outputs.push((account_dir.join("account"), records.account.as_slice()));
        outputs.push((account_dir.join("mydata"), records.mydata.as_slice()));
    }
    let mii_database_target = crate::services::mii_selector::shared_mii_database_path(data_dir);
    if let Some(database) = mii_database.as_deref() {
        let personal = crate::services::mii_selector::personal_mii_from_database(database)
            .map_err(|error| format!("the imported Mii database is invalid: {error}"))?;
        if personal.name.is_empty() {
            log::warn!("NAND import: the extracted personal Mii has an empty name");
        }
        match fs::read(&mii_database_target) {
            Ok(existing) if existing == database => {}
            Ok(existing) => {
                let existing_is_real = crate::services::mii_selector::personal_mii_from_database(&existing)
                    .is_ok_and(|mii| !mii.uses_virtual_console_identity());
                if existing_is_real {
                    log::info!("NAND import: keeping the existing shared Mii database with a saved console Mii");
                } else {
                    // Replace a virtual-console or blank database, not a real one.
                    outputs.push((mii_database_target.clone(), database));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                outputs.push((mii_database_target.clone(), database));
            }
            Err(error) => return Err(format!("could not inspect existing {}: {error}", mii_database_target.display())),
        }
    }
    // Permit a user to repeat the import after first importing a plain NAND
    // image and later adding the XORpad to the ZIP. Existing identity files
    // must be byte-identical; nasc.json is intentionally kept stable so its
    // generated per-install adapter value is never rotated on a retry.
    let mut pending_outputs = Vec::new();
    for (target, bytes) in outputs {
        let is_mii_database = target == mii_database_target;
        match fs::read(&target) {
            Ok(_existing) if target.file_name().is_some_and(|name| name == "nasc.json") => {}
            Ok(existing) if existing == bytes => {}
            Ok(existing) if is_mii_database => {
                // A database that appeared with a real console Mii during the
                // import is user data. Keep it instead of overwriting it.
                let existing_is_real = crate::services::mii_selector::personal_mii_from_database(&existing)
                    .is_ok_and(|mii| !mii.uses_virtual_console_identity());
                if !existing_is_real {
                    pending_outputs.push((target, bytes));
                }
            }
            Ok(_) => {
                return Err(format!(
                    "{} already contains different system data; refusing to mix console identities",
                    target.file_name().and_then(|name| name.to_str()).unwrap_or("system file")
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                pending_outputs.push((target, bytes));
            }
            Err(error) => return Err(format!("could not inspect existing {}: {error}", target.display())),
        }
    }

    for (target, _) in &pending_outputs {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("could not create the import folder {}: {error}", parent.display()))?;
            if target == &mii_database_target {
                set_private_directory_permissions(parent)
                    .map_err(|error| format!("could not secure the shared Mii folder: {error}"))?;
            }
        }
    }

    let mut staged = Vec::<(PathBuf, PathBuf)>::new();
    for (target, bytes) in pending_outputs {
        let temporary = target.with_extension(format!("import-{}.tmp", std::process::id()));
        if let Err(error) = write_private_new(&temporary, bytes) {
            for (temporary, _) in &staged {
                let _ = fs::remove_file(temporary);
            }
            let _ = fs::remove_file(&temporary);
            return Err(format!("could not stage {}: {error}", target.display()));
        }
        staged.push((temporary, target));
    }

    for (temporary, target) in &staged {
        let mut install_result = fs::rename(temporary, target);
        if install_result.is_err() && target.as_path() == mii_database_target.as_path() {
            // Windows cannot rename over an existing file. The target here is
            // only a virtual-console or blank Mii database, never a saved one.
            if fs::remove_file(target).is_ok() {
                install_result = fs::rename(temporary, target);
            }
        }
        if let Err(error) = install_result {
            for (_, committed) in &staged {
                let _ = fs::remove_file(committed);
            }
            for (pending, _) in &staged {
                let _ = fs::remove_file(pending);
            }
            return Err(format!("could not install imported system data: {error}"));
        }
    }
    if let Some(database) = mii_database.as_deref() {
        report.mii_database_imported = fs::read(&mii_database_target)
            .is_ok_and(|installed| installed == database);
    }

    Ok(report)
}


struct TemporaryFile(PathBuf);

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn create_private_temporary_file(label: &str) -> Result<(TemporaryFile, File), String> {
    for _ in 0..8 {
        let mut random = [0u8; 12];
        getrandom::fill(&mut random)
            .map_err(|error| format!("could not generate a temporary file name: {error}"))?;
        let suffix = random.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let path = std::env::temp_dir().join(format!("mk7-{label}-{suffix}.tmp"));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((TemporaryFile(path), file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("could not create a private temporary file: {error}")),
        }
    }
    Err("could not allocate a unique temporary file for NAND extraction".to_owned())
}

fn extract_system_data_from_zip(
    path: &Path,
    report: &NandBackupReport,
    prefix: &[u8],
) -> Result<SystemDataExtraction, String> {
    let mut source = File::open(path)
        .map_err(|error| format!("could not reopen NAND backup: {error}"))?;
    let mut signature = [0u8; 4];
    source.read_exact(&mut signature)
        .map_err(|error| format!("could not read NAND backup type: {error}"))?;
    if signature != *b"PK\x03\x04" && signature != *b"PK\x05\x06" && signature != *b"PK\x07\x08" {
        return extract_system_data_from_raw(path, report, prefix);
    }

    let is_new_3ds = report.serial_number.starts_with('Y')
        || report.serial_number.starts_with('Q')
        || report.serial_number.starts_with('N');
    let mut archive = zip::ZipArchive::new(File::open(path)
        .map_err(|error| format!("could not reopen NAND.zip: {error}"))?)
        .map_err(|error| format!("NAND.zip is not a readable ZIP archive: {error}"))?;

    let mut xorpad_index = None;
    let mut boot9_entry = None;
    let mut mii_database_entry = None;
    for index in 0..archive.len() {
        let entry = archive.by_index(index)
            .map_err(|error| format!("could not inspect ZIP entry {index}: {error}"))?;
        if entry.is_dir() {
            continue;
        }
        let entry_name = entry.name()
            .map_err(|error| format!("ZIP entry {index} has an invalid name: {error}"))?;
        let basename = entry_name.rsplit('/').next().unwrap_or(entry_name.as_ref());
        if basename.eq_ignore_ascii_case("nand.fat16.xorpad") {
            if xorpad_index.replace((index, entry.size())).is_some() {
                return Err("NAND.zip contains more than one CTRNAND XORpad".to_owned());
            }
        }
        if basename.eq_ignore_ascii_case("boot9.bin") || basename.eq_ignore_ascii_case("boot9_prot.bin") {
            if boot9_entry.replace((index, entry.size())).is_some() {
                return Err("NAND.zip contains more than one Boot9 dump".to_owned());
            }
        }
        if basename.eq_ignore_ascii_case("CFL_DB.dat") {
            if mii_database_entry.replace((index, entry.size())).is_some() {
                return Err("NAND.zip contains more than one CFL_DB.dat file".to_owned());
            }
        }
    }

    if xorpad_index.is_none() {
        if let Some((boot9_index, boot9_size)) = boot9_entry {
            let boot9 = read_zip_boot9(path, boot9_index, boot9_size)?;
            return extract_system_data_from_zip_with_boot9(
                path,
                report,
                prefix,
                &boot9,
                mii_database_entry,
            );
        }
        return Ok(SystemDataExtraction {
            mii_database: read_zip_mii_database(path, mii_database_entry)?,
            ..SystemDataExtraction::default()
        });
    }

    let Some((xorpad_index, xorpad_size)) = xorpad_index else { unreachable!() };
    let layout = crate::nand_crypto::ctrnand_layout(is_new_3ds, xorpad_size)
        .map_err(|error| format!("{error}. Generate CTRNAND Padgen on the same 3DS and place nand.fat16.xorpad inside NAND.zip"))?;

    let (pad_guard, mut pad_output) = create_private_temporary_file("ctrnand-xorpad")?;
    {
        let mut entry = archive.by_index(xorpad_index)
            .map_err(|error| format!("could not open CTRNAND XORpad: {error}"))?;
        let copied = std::io::copy(&mut entry, &mut pad_output)
            .map_err(|error| format!("could not extract CTRNAND XORpad: {error}"))?;
        if copied != xorpad_size {
            return Err("the CTRNAND XORpad entry was truncated while extracting".to_owned());
        }
        pad_output.sync_all()
            .map_err(|error| format!("could not flush the extracted CTRNAND XORpad: {error}"))?;
    }
    drop(pad_output);
    drop(archive);

    let mut archive = zip::ZipArchive::new(File::open(path)
        .map_err(|error| format!("could not reopen NAND.zip: {error}"))?)
        .map_err(|error| format!("NAND.zip is not a readable ZIP archive: {error}"))?;
    let mut image_index = None;
    for index in 0..archive.len() {
        let entry = archive.by_index(index)
            .map_err(|error| format!("could not inspect NAND.zip entry {index}: {error}"))?;
        if !entry.is_dir() && entry.name().map_err(|error| error.to_string())? == report.image_name {
            image_index = Some(index);
            break;
        }
    }
    let image_index = image_index
        .ok_or_else(|| "the selected NAND image could not be reopened from NAND.zip".to_owned())?;

    let (fat_guard, mut fat_output) = create_private_temporary_file("ctrnand-fat16")?;
    {
        let mut nand_entry = archive.by_index(image_index)
            .map_err(|error| format!("could not reopen the NAND image: {error}"))?;
        let mut xorpad = File::open(&pad_guard.0)
            .map_err(|error| format!("could not reopen extracted CTRNAND XORpad: {error}"))?;
        crate::nand_crypto::decrypt_ctrnand(
            &mut nand_entry,
            &mut xorpad,
            &mut fat_output,
            layout,
        )?;
        fat_output.sync_all()
            .map_err(|error| format!("could not flush decrypted CTRNAND: {error}"))?;
    }
    drop(fat_output);
    drop(archive);
    // The XORpad is no longer needed; release its temporary disk space before
    // reading the decrypted CTRNAND filesystem.
    drop(pad_guard);

    let mut extraction = extract_ctrnand_system_data(&fat_guard.0)?;
    if extraction.mii_database.is_none() {
        extraction.mii_database = read_zip_mii_database(path, mii_database_entry)?;
    }
    Ok(extraction)
}

fn read_zip_mii_database(
    path: &Path,
    index: Option<(usize, u64)>,
) -> Result<Option<Vec<u8>>, String> {
    let Some((index, size)) = index else { return Ok(None) };
    if size != crate::services::mii_selector::DATABASE_SIZE as u64 {
        log::warn!(
            "NAND import: ignoring CFL_DB.dat in the ZIP because its size is {size:#X}, expected {:#X}",
            crate::services::mii_selector::DATABASE_SIZE
        );
        return Ok(None);
    }
    let archive_file = File::open(path)
        .map_err(|error| format!("could not reopen the ZIP for CFL_DB.dat: {error}"))?;
    let mut archive = zip::ZipArchive::new(archive_file)
        .map_err(|error| format!("the ZIP is not readable for CFL_DB.dat: {error}"))?;
    let mut entry = archive.by_index(index)
        .map_err(|error| format!("could not open CFL_DB.dat in the ZIP: {error}"))?;
    let mut database = vec![0u8; size as usize];
    entry.read_exact(&mut database)
        .map_err(|error| format!("could not read CFL_DB.dat from the ZIP: {error}"))?;
    match crate::services::mii_selector::personal_mii_from_database(&database) {
        Ok(_) => {
            log::info!("NAND import: using the bundled CFL_DB.dat Mii database");
            Ok(Some(database))
        }
        Err(error) => {
            log::warn!("NAND import: ignoring the bundled CFL_DB.dat because it is not usable: {error}");
            Ok(None)
        }
    }
}

fn read_sibling_mii_database(nand_path: &Path) -> Option<Vec<u8>> {
    let parent = nand_path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let path = parent.join("CFL_DB.dat");
    let database = match fs::read(&path) {
        Ok(database) => database,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            log::warn!("NAND import: could not read sibling CFL_DB.dat: {error}");
            return None;
        }
    };
    match crate::services::mii_selector::personal_mii_from_database(&database) {
        Ok(_) => {
            log::info!("NAND import: using the sibling CFL_DB.dat Mii database");
            Some(database)
        }
        Err(error) => {
            log::warn!("NAND import: ignoring the sibling CFL_DB.dat because it is not usable: {error}");
            None
        }
    }
}

fn extract_ctrnand_system_data(fat_path: &Path) -> Result<SystemDataExtraction, String> {
    let friends = {
        let file = File::open(fat_path)
            .map_err(|error| format!("could not reopen decrypted CTRNAND: {error}"))?;
        let disa = crate::nand_crypto::extract_friends_disa(file)?;
        Some(crate::nand_disa::extract_friend_records(&disa)?)
    };
    // The Mii component archive and shared Mii database are optional for
    // identity/Friends import; missing or damaged Mii data must not block the
    // rest of the import.
    let mii_resource = extract_mii_resource_from_ctrnand(fat_path);
    let mii_database = extract_mii_database_from_ctrnand(fat_path);
    Ok(SystemDataExtraction {
        friend_records: friends,
        mii_resource,
        mii_database,
        boot9_decryption_used: false,
    })
}

fn extract_mii_database_from_ctrnand(fat_path: &Path) -> Option<Vec<u8>> {
    let file = match File::open(fat_path) {
        Ok(file) => file,
        Err(error) => {
            log::warn!("NAND import: could not reopen decrypted CTRNAND for the Mii database: {error}");
            return None;
        }
    };
    let database = match crate::nand_crypto::extract_mii_database(file) {
        Ok(database) => database,
        Err(error) => {
            log::warn!("NAND import: could not extract the shared Mii database: {error}");
            return None;
        }
    };
    match crate::services::mii_selector::personal_mii_from_database(&database) {
        Ok(_) => {
            log::info!("NAND import: extracted the shared Mii database CFL_DB.dat");
            Some(database)
        }
        Err(error) => {
            log::warn!("NAND import: extracted CFL_DB.dat is not usable: {error}");
            None
        }
    }
}

fn extract_mii_resource_from_ctrnand(fat_path: &Path) -> Option<Vec<u8>> {
    let file = match File::open(fat_path) {
        Ok(file) => file,
        Err(error) => {
            log::warn!("NAND import: could not reopen decrypted CTRNAND for the Mii archive: {error}");
            return None;
        }
    };
    let archive = match crate::nand_crypto::extract_mii_archive(file) {
        Ok(archive) => archive,
        Err(error) => {
            log::warn!("NAND import: could not extract the shared Mii title 0004009B/00010202: {error}");
            return None;
        }
    };
    match crate::services::system_archives::extract_mii_resource(&archive) {
        Ok(resource) => {
            log::info!("NAND import: extracted Mii component resource CFL_Res.dat ({} KiB)", resource.len() / 1024);
            Some(resource)
        }
        Err(error) => {
            log::warn!("NAND import: extracted Mii title is not usable: {error}");
            None
        }
    }
}

/// Extracts the Friends save from a raw NAND plus a sibling CTRNAND XORpad
/// or, for an Old 3DS, a sibling Boot9 dump. The NAND remains read-only;
/// only the decrypted FAT16 work file is written to a private temporary
/// location.
fn extract_system_data_from_raw(
    path: &Path,
    report: &NandBackupReport,
    prefix: &[u8],
) -> Result<SystemDataExtraction, String> {
    let parent = path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let is_new_3ds = report.serial_number.starts_with('Y')
        || report.serial_number.starts_with('Q')
        || report.serial_number.starts_with('N');
    let xorpad_path = parent.join("nand.fat16.xorpad");
    let xorpad_size = match fs::metadata(&xorpad_path) {
        Ok(metadata) => Some(metadata.len()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("could not inspect nand.fat16.xorpad: {error}")),
    };
    if let Some(xorpad_size) = xorpad_size {
        let layout = crate::nand_crypto::ctrnand_layout(is_new_3ds, xorpad_size)
            .map_err(|error| format!("{error}. Generate CTRNAND Padgen on the same 3DS and place nand.fat16.xorpad beside nand.bin"))?;
        let mut nand = File::open(path)
            .map_err(|error| format!("could not reopen NAND image: {error}"))?;
        let mut xorpad = File::open(&xorpad_path)
            .map_err(|error| format!("could not open nand.fat16.xorpad: {error}"))?;
        let (fat_guard, mut fat_output) = create_private_temporary_file("ctrnand-fat16")?;
        crate::nand_crypto::decrypt_ctrnand(&mut nand, &mut xorpad, &mut fat_output, layout)?;
        fat_output.sync_all()
            .map_err(|error| format!("could not flush decrypted CTRNAND: {error}"))?;
        drop(fat_output);
        drop(xorpad);
        drop(nand);

        let mut extraction = extract_ctrnand_system_data(&fat_guard.0)?;
        if extraction.mii_database.is_none() {
            extraction.mii_database = read_sibling_mii_database(path);
        }
        return Ok(extraction);
    }

    if let Some(boot9) = read_sibling_boot9(path)? {
        let essential = &prefix[ESSENTIAL_OFFSET..ESSENTIAL_OFFSET + ESSENTIAL_SIZE];
        let otp = essential_file(essential, 5);
        let nand_cid = essential_file(essential, 4);
        let key = crate::nand_crypto::derive_ctrnand_key(&boot9, otp, is_new_3ds)?;
        let layout = crate::nand_crypto::ctrnand_boot9_layout(is_new_3ds)?;
        let mut nand = File::open(path)
            .map_err(|error| format!("could not reopen NAND image: {error}"))?;
        let (fat_guard, mut fat_output) = create_private_temporary_file("ctrnand-fat16")?;
        crate::nand_crypto::decrypt_ctrnand_with_boot9(
            &mut nand,
            &mut fat_output,
            layout,
            &key,
            nand_cid,
        )?;
        fat_output.sync_all()
            .map_err(|error| format!("could not flush decrypted CTRNAND: {error}"))?;
        drop(fat_output);
        drop(nand);

        let mut extraction = extract_ctrnand_system_data(&fat_guard.0)?;
        extraction.boot9_decryption_used = true;
        if extraction.mii_database.is_none() {
            extraction.mii_database = read_sibling_mii_database(path);
        }
        return Ok(extraction);
    }

    Ok(SystemDataExtraction {
        mii_database: read_sibling_mii_database(path),
        ..SystemDataExtraction::default()
    })
}

fn read_sibling_boot9(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let parent = path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut found: Option<(PathBuf, u64)> = None;
    for name in ["boot9.bin", "boot9_prot.bin"] {
        let candidate = parent.join(name);
        match fs::metadata(&candidate) {
            Ok(metadata) => {
                if found.is_some() {
                    return Err("the folder contains both boot9.bin and boot9_prot.bin; keep only one Boot9 dump beside the NAND".to_owned());
                }
                found = Some((candidate, metadata.len()));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("could not inspect {name}: {error}")),
        }
    }
    let Some((path, size)) = found else { return Ok(None) };
    if size != 0x8000 && size != 0x10000 {
        return Err(format!(
            "{} is {size:#X} bytes; Boot9 must be 0x8000 (boot9_prot) or 0x10000 (full boot9) bytes",
            path.display()
        ));
    }
    let bytes = fs::read(&path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    Ok(Some(bytes))
}

fn read_zip_boot9(path: &Path, index: usize, size: u64) -> Result<Vec<u8>, String> {
    if size != 0x8000 && size != 0x10000 {
        return Err(format!(
            "the Boot9 file inside NAND.zip is {size:#X} bytes; Boot9 must be 0x8000 (boot9_prot) or 0x10000 (full boot9) bytes"
        ));
    }
    let mut archive = zip::ZipArchive::new(File::open(path)
        .map_err(|error| format!("could not reopen NAND.zip for Boot9: {error}"))?)
        .map_err(|error| format!("NAND.zip is not a readable ZIP archive: {error}"))?;
    let mut entry = archive.by_index(index)
        .map_err(|error| format!("could not open the Boot9 entry in NAND.zip: {error}"))?;
    let mut bytes = vec![0u8; size as usize];
    entry.read_exact(&mut bytes)
        .map_err(|error| format!("could not read the Boot9 entry from NAND.zip: {error}"))?;
    Ok(bytes)
}

fn extract_system_data_from_zip_with_boot9(
    path: &Path,
    report: &NandBackupReport,
    prefix: &[u8],
    boot9: &[u8],
    mii_database_entry: Option<(usize, u64)>,
) -> Result<SystemDataExtraction, String> {
    let is_new_3ds = report.serial_number.starts_with('Y')
        || report.serial_number.starts_with('Q')
        || report.serial_number.starts_with('N');
    let essential = &prefix[ESSENTIAL_OFFSET..ESSENTIAL_OFFSET + ESSENTIAL_SIZE];
    let otp = essential_file(essential, 5);
    let nand_cid = essential_file(essential, 4);
    let key = crate::nand_crypto::derive_ctrnand_key(boot9, otp, is_new_3ds)?;
    let layout = crate::nand_crypto::ctrnand_boot9_layout(is_new_3ds)?;

    let mut archive = zip::ZipArchive::new(File::open(path)
        .map_err(|error| format!("could not reopen NAND.zip: {error}"))?)
        .map_err(|error| format!("NAND.zip is not a readable ZIP archive: {error}"))?;
    let mut image_index = None;
    for index in 0..archive.len() {
        let entry = archive.by_index(index)
            .map_err(|error| format!("could not inspect NAND.zip entry {index}: {error}"))?;
        if !entry.is_dir() && entry.name().map_err(|error| error.to_string())? == report.image_name {
            image_index = Some(index);
            break;
        }
    }
    let image_index = image_index
        .ok_or_else(|| "the selected NAND image could not be reopened from NAND.zip".to_owned())?;
    let (fat_guard, mut fat_output) = create_private_temporary_file("ctrnand-fat16")?;
    {
        let mut nand_entry = archive.by_index(image_index)
            .map_err(|error| format!("could not reopen the NAND image: {error}"))?;
        crate::nand_crypto::decrypt_ctrnand_with_boot9(
            &mut nand_entry,
            &mut fat_output,
            layout,
            &key,
            nand_cid,
        )?;
        fat_output.sync_all()
            .map_err(|error| format!("could not flush decrypted CTRNAND: {error}"))?;
    }
    drop(fat_output);
    drop(archive);

    let mut extraction = extract_ctrnand_system_data(&fat_guard.0)?;
    extraction.boot9_decryption_used = true;
    if extraction.mii_database.is_none() {
        extraction.mii_database = read_zip_mii_database(path, mii_database_entry)?;
    }
    Ok(extraction)
}

fn read_prefix_again(path: &Path, image_name: &str) -> Result<Vec<u8>, String> {
    let mut file = File::open(path).map_err(|error| format!("could not reopen NAND backup: {error}"))?;
    let mut signature = [0u8; 4];
    file.read_exact(&mut signature).map_err(|error| error.to_string())?;
    file.seek(SeekFrom::Start(0)).map_err(|error| error.to_string())?;
    if signature == *b"PK\x03\x04" || signature == *b"PK\x05\x06" || signature == *b"PK\x07\x08" {
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|error| format!("NAND.zip is not a readable ZIP archive: {error}"))?;
        let mut selected = None;
        let mut essential = None;
        for index in 0..archive.len() {
            let entry = archive.by_index(index)
                .map_err(|error| format!("could not inspect ZIP entry {index}: {error}"))?;
            if entry.is_dir() {
                continue;
            }
            let name = entry.name()
                .map_err(|error| format!("ZIP entry {index} has an invalid name: {error}"))?
                .to_owned();
            let basename = name.rsplit('/').next().unwrap_or(name.as_ref());
            if name == image_name {
                if selected.replace((index, entry.size())).is_some() {
                    return Err("NAND.zip contains duplicate entries for the selected image".to_owned());
                }
            } else if basename.eq_ignore_ascii_case("essential.exefs") {
                if essential.replace((index, entry.size())).is_some() {
                    return Err("NAND.zip contains more than one essential.exefs file".to_owned());
                }
            }
        }
        let (image_index, image_size) = selected
            .ok_or_else(|| "the selected NAND image could not be reopened from NAND.zip".to_owned())?;
        if image_size < PREFIX_SIZE as u64 || image_size > MAX_IMAGE_SIZE {
            return Err("the NAND image inside the ZIP has an invalid size".to_owned());
        }
        let mut prefix = vec![0u8; PREFIX_SIZE];
        archive.by_index(image_index)
            .map_err(|error| format!("could not open {image_name}: {error}"))?
            .read_exact(&mut prefix)
            .map_err(|error| format!("could not reread the NAND header: {error}"))?;

        if let Some((essential_index, essential_size)) = essential {
            if essential_size != ESSENTIAL_SIZE as u64 {
                return Err(format!("essential.exefs must be exactly 0x{ESSENTIAL_SIZE:X} bytes"));
            }
            let mut bytes = vec![0u8; ESSENTIAL_SIZE];
            archive.by_index(essential_index)
                .map_err(|error| format!("could not reopen essential.exefs: {error}"))?
                .read_exact(&mut bytes)
                .map_err(|error| format!("could not reread essential.exefs: {error}"))?;
            prefix[ESSENTIAL_OFFSET..PREFIX_SIZE].copy_from_slice(&bytes);
        }
        Ok(prefix)
    } else {
        let mut prefix = vec![0u8; PREFIX_SIZE];
        file.read_exact(&mut prefix).map_err(|error| format!("could not reread NAND prefix: {error}"))?;
        overlay_sibling_essential(path, &mut prefix)?;
        Ok(prefix)
    }
}

/// Allows a raw GodMode9 NAND dump to use the separately exported
/// essential.exefs file beside nand.bin, matching the ZIP import behavior.
fn overlay_sibling_essential(path: &Path, prefix: &mut [u8]) -> Result<(), String> {
    let parent = path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let essential_path = parent.join("essential.exefs");
    let mut essential = match File::open(&essential_path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("could not open essential.exefs: {error}")),
    };
    if essential.metadata()
        .map_err(|error| format!("could not inspect essential.exefs: {error}"))?
        .len() != ESSENTIAL_SIZE as u64
    {
        return Err(format!("essential.exefs must be exactly 0x{ESSENTIAL_SIZE:X} bytes"));
    }
    essential.read_exact(&mut prefix[ESSENTIAL_OFFSET..PREFIX_SIZE])
        .map_err(|error| format!("could not read essential.exefs: {error}"))?;
    Ok(())
}
fn validate_essential(essential: &[u8]) -> Result<(), String> {
    if essential.len() != ESSENTIAL_SIZE {
        return Err("the embedded essential backup has an invalid size".to_owned());
    }
    // The first six records are mandatory. GodMode9 may omit HWCAL0/1 when
    // they cannot be read, so those last two records are optional.
    const REQUIRED: [(&str, u32, u32); 6] = [
        ("nand_hdr", 0x0000, 0x0200),
        ("secinfo",  0x0200, 0x0111),
        ("movable",  0x0400, 0x0140),
        ("frndseed", 0x0600, 0x0110),
        ("nand_cid", 0x0800, 0x0010),
        ("otp",      0x0A00, 0x0100),
    ];
    for (index, (name, offset, size)) in REQUIRED.iter().enumerate() {
        let descriptor = &essential[index * 16..(index + 1) * 16];
        let actual_name = &descriptor[..8];
        let expected_name = name.as_bytes();
        if actual_name[..expected_name.len()] != *expected_name
            || actual_name[expected_name.len()..].iter().any(|byte| *byte != 0)
        {
            return Err(format!("essential.exefs is missing its expected {name} record"));
        }
        let actual_offset = u32::from_le_bytes(descriptor[8..12].try_into().unwrap());
        let actual_size = u32::from_le_bytes(descriptor[12..16].try_into().unwrap());
        if actual_offset != *offset || actual_size != *size {
            return Err(format!("essential.exefs has an unexpected {name} record layout"));
        }
        verify_essential_hash(essential, index, *offset as usize, *size as usize)?;
    }
    for index in 6..8 {
        let descriptor = &essential[index * 16..(index + 1) * 16];
        let name = &descriptor[..8];
        if name.iter().any(|byte| *byte != 0) {
            let offset = u32::from_le_bytes(descriptor[8..12].try_into().unwrap()) as usize;
            let size = u32::from_le_bytes(descriptor[12..16].try_into().unwrap()) as usize;
            if size == 0 || offset.checked_add(size).is_none_or(|end| end > 0x2000) {
                return Err("essential.exefs contains an invalid optional hardware-calibration record".to_owned());
            }
            verify_essential_hash(essential, index, offset, size)?;
        }
    }
    Ok(())
}

fn verify_essential_hash(essential: &[u8], file_index: usize, offset: usize, size: usize) -> Result<(), String> {
    let end = offset.checked_add(size)
        .filter(|end| *end <= 0x2000)
        .ok_or_else(|| "essential.exefs contains a file outside its data area".to_owned())?;
    let payload = &essential[EXEFS_HEADER_SIZE + offset..EXEFS_HEADER_SIZE + end];
    let digest = Sha256::digest(payload);
    let hash_index = 9 - file_index;
    let hash_start = 0xC0 + hash_index * 0x20;
    if essential[hash_start..hash_start + 0x20] != digest[..] {
        return Err("the embedded essential.exefs integrity check failed".to_owned());
    }
    Ok(())
}

fn essential_file<'a>(essential: &'a [u8], index: usize) -> &'a [u8] {
    let descriptor = &essential[index * 16..(index + 1) * 16];
    let offset = u32::from_le_bytes(descriptor[8..12].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(descriptor[12..16].try_into().unwrap()) as usize;
    &essential[EXEFS_HEADER_SIZE + offset..EXEFS_HEADER_SIZE + offset + size]
}

fn generate_virtual_nintendo_mac(out: &mut [u8; 6]) -> Result<(), String> {
    // These are Nintendo OUIs accepted by Pretendo's NASC validator. The
    // address is a stable virtual adapter identifier, not the console's
    // hardware MAC and not a substitute for its signed friend-code seed.
    const OUIS: [[u8; 3]; 8] = [
        [0x18, 0x2A, 0x7B],
        [0x2C, 0x10, 0xC1],
        [0x34, 0x2F, 0xBD],
        [0x40, 0xD2, 0x8A],
        [0x48, 0xA5, 0xE7],
        [0x58, 0x2F, 0x40],
        [0x60, 0x6B, 0xFF],
        [0x64, 0xB5, 0xC6],
    ];
    let mut random = [0u8; 4];
    getrandom::fill(&mut random)
        .map_err(|error| format!("could not generate a virtual network adapter address: {error}"))?;
    let oui = (u32::from_le_bytes(random) as usize) % OUIS.len();
    out[..3].copy_from_slice(&OUIS[oui]);
    out[3..].copy_from_slice(&random[1..4]);
    Ok(())
}

fn format_mac(mac: [u8; 6]) -> String {
    mac.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":")
}

fn write_private_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

#[cfg(unix)]
fn set_private_directory_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_private_directory_permissions(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_nand_prefix() -> Vec<u8> {
        let mut prefix = vec![0u8; PREFIX_SIZE];
        {
            let ncsd = &mut prefix[..0x200];
            ncsd[0x100..0x104].copy_from_slice(b"NCSD");
            ncsd[0x104..0x108].copy_from_slice(&0x12u32.to_le_bytes());
            ncsd[0x110] = 1;
            ncsd[0x111] = 3;
            ncsd[0x120..0x124].copy_from_slice(&1u32.to_le_bytes());
            ncsd[0x124..0x128].copy_from_slice(&1u32.to_le_bytes());
            ncsd[0x128..0x12C].copy_from_slice(&2u32.to_le_bytes());
            ncsd[0x12C..0x130].copy_from_slice(&1u32.to_le_bytes());
        }
        let ncsd_header = prefix[..0x200].to_vec();

        let essential = &mut prefix[ESSENTIAL_OFFSET..ESSENTIAL_OFFSET + ESSENTIAL_SIZE];
        essential[EXEFS_HEADER_SIZE..EXEFS_HEADER_SIZE + 0x200].copy_from_slice(&ncsd_header);
        const RECORDS: [(&str, usize, usize); 8] = [
            ("nand_hdr", 0x0000, 0x0200),
            ("secinfo",  0x0200, 0x0111),
            ("movable",  0x0400, 0x0140),
            ("frndseed", 0x0600, 0x0110),
            ("nand_cid", 0x0800, 0x0010),
            ("otp",      0x0A00, 0x0100),
            ("hwcal0",   0x0C00, 0x09D0),
            ("hwcal1",   0x1600, 0x09D0),
        ];
        for (index, (name, offset, size)) in RECORDS.iter().enumerate() {
            let descriptor = &mut essential[index * 16..(index + 1) * 16];
            descriptor[..name.len()].copy_from_slice(name.as_bytes());
            descriptor[8..12].copy_from_slice(&(*offset as u32).to_le_bytes());
            descriptor[12..16].copy_from_slice(&(*size as u32).to_le_bytes());
            let data_start = EXEFS_HEADER_SIZE + *offset;
            let data_end = data_start + *size;
            if index == 0 {
                essential[data_start..data_end].copy_from_slice(&ncsd_header);
            } else {
                essential[data_start..data_end].fill((index as u8) + 1);
            }
            if index == 1 {
                essential[data_start + 0x100] = 1; // USA
                essential[data_start + 0x102..data_start + 0x111].fill(0);
                essential[data_start + 0x102..data_start + 0x10C].copy_from_slice(b"CTR1234567");
            }
            if index == 3 {
                essential[data_start + 0x108..data_start + 0x110].copy_from_slice(&1u64.to_le_bytes());
            }
            let digest = Sha256::digest(&essential[data_start..data_end]);
            let hash_index = 9 - index;
            let hash_start = 0xC0 + hash_index * 0x20;
            essential[hash_start..hash_start + 0x20].copy_from_slice(&digest);
        }
        prefix
    }

    fn set_declared_ncsd_sectors(prefix: &mut [u8], sectors: u32) {
        let header = &mut prefix[..0x200];
        header[0x104..0x108].copy_from_slice(&sectors.to_le_bytes());
        let header_copy = header.to_vec();

        let essential = &mut prefix[ESSENTIAL_OFFSET..ESSENTIAL_OFFSET + ESSENTIAL_SIZE];
        essential[EXEFS_HEADER_SIZE..EXEFS_HEADER_SIZE + 0x200].copy_from_slice(&header_copy);
        // nand_hdr is ExeFS entry zero; refresh its corresponding integrity hash.
        let digest = Sha256::digest(&header_copy);
        let hash_start = 0xC0 + 9 * 0x20;
        essential[hash_start..hash_start + 0x20].copy_from_slice(&digest);
    }

    #[test]
    fn accepts_an_old_2ds_sized_trimmed_image_when_all_ncsd_partitions_are_present() {
        // The issue report is a 988,807,168-byte GodMode9 minsize dump.
        // Simulate a logical NCSD capacity that exceeds the file, while all
        // partition end offsets remain inside the supplied image.
        const TRIMMED_IMAGE_SIZE: u64 = 988_807_168;
        let mut prefix = fake_nand_prefix();
        let declared_sectors = (TRIMMED_IMAGE_SIZE / SECTOR_SIZE + 0x1000) as u32;
        set_declared_ncsd_sectors(&mut prefix, declared_sectors);

        let report = parse_prefix("NAND.bin", TRIMMED_IMAGE_SIZE, &prefix).unwrap();
        assert_eq!(report.image_size, TRIMMED_IMAGE_SIZE);
        assert_eq!(report.console_model, "Old 3DS (CTR)");
    }

    #[test]
    fn rejects_a_trimmed_image_if_a_partition_is_missing() {
        let mut prefix = fake_nand_prefix();
        set_declared_ncsd_sectors(&mut prefix, 0x40);
        // Move the second partition past the actual 0x12-sector file while
        // keeping it inside the logical NCSD capacity.
        prefix[0x128..0x12C].copy_from_slice(&0x20u32.to_le_bytes());
        let header_copy = prefix[..0x200].to_vec();
        let essential = &mut prefix[ESSENTIAL_OFFSET..ESSENTIAL_OFFSET + ESSENTIAL_SIZE];
        essential[EXEFS_HEADER_SIZE..EXEFS_HEADER_SIZE + 0x200].copy_from_slice(&header_copy);
        let digest = Sha256::digest(&header_copy);
        let hash_start = 0xC0 + 9 * 0x20;
        essential[hash_start..hash_start + 0x20].copy_from_slice(&digest);

        let error = parse_prefix("NAND.bin", PREFIX_SIZE as u64, &prefix).unwrap_err();
        assert!(error.contains("extends beyond the supplied image"));
    }

    fn temp_dir() -> PathBuf {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let suffix = random.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let path = std::env::temp_dir().join(format!("mk7-nand-import-{suffix}"));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn parses_godmode9_nand_and_embedded_essential_backup() {
        let prefix = fake_nand_prefix();
        let report = parse_prefix("NAND.bin", PREFIX_SIZE as u64, &prefix).unwrap();
        assert_eq!(report.console_model, "Old 3DS (CTR)");
        assert_eq!(report.region, "USA");
        assert_eq!(report.serial_number, "CTR1234567");
    }

    #[test]
    fn inspects_a_nand_image_inside_zip_without_expanding_the_whole_archive() {
        use std::io::Cursor;
        use zip::write::SimpleFileOptions;

        let directory = temp_dir();
        let zip_path = directory.join("NAND.zip");
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer.start_file(
            "NAND.bin",
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
        ).unwrap();
        let mut nand = fake_nand_prefix();
        set_declared_ncsd_sectors(&mut nand, 0x40);
        writer.write_all(&nand).unwrap();
        let archive = writer.finish().unwrap().into_inner();
        fs::write(&zip_path, archive).unwrap();

        let report = inspect_nand_backup(&zip_path).unwrap();
        assert_eq!(report.image_name, "NAND.bin");
        assert_eq!(report.serial_number, "CTR1234567");

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn accepts_a_separate_essential_exefs_inside_the_same_zip() {
        use std::io::Cursor;
        use zip::write::SimpleFileOptions;

        let directory = temp_dir();
        let zip_path = directory.join("NAND.zip");
        let mut nand = fake_nand_prefix();
        set_declared_ncsd_sectors(&mut nand, 0x40);
        let essential = nand[ESSENTIAL_OFFSET..PREFIX_SIZE].to_vec();
        nand[ESSENTIAL_OFFSET..PREFIX_SIZE].fill(0);

        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        writer.start_file("NAND.bin", options).unwrap();
        writer.write_all(&nand).unwrap();
        writer.start_file("gm9/out/essential.exefs", options.clone()).unwrap();
        writer.write_all(&essential).unwrap();
        fs::write(&zip_path, writer.finish().unwrap().into_inner()).unwrap();

        let data_dir = directory.join("appdata");
        fs::create_dir_all(&data_dir).unwrap();
        let report = import_nand_backup(&zip_path, &data_dir).unwrap();
        assert_eq!(report.serial_number, "CTR1234567");
        assert_eq!(
            fs::metadata(data_dir.join("sysdata/LocalFriendCodeSeed_B")).unwrap().len(),
            0x110
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn imports_a_raw_nand_with_a_sibling_essential_backup() {
        let directory = temp_dir();
        let nand = directory.join("NAND.bin");
        let mut image = fake_nand_prefix();
        set_declared_ncsd_sectors(&mut image, 0x40);
        let essential = image[ESSENTIAL_OFFSET..PREFIX_SIZE].to_vec();
        image[ESSENTIAL_OFFSET..PREFIX_SIZE].fill(0);
        fs::write(&nand, image).unwrap();
        fs::write(directory.join("essential.exefs"), essential).unwrap();

        let data_dir = directory.join("appdata");
        fs::create_dir_all(&data_dir).unwrap();
        let report = import_nand_backup(&nand, &data_dir).unwrap();
        assert_eq!(report.serial_number, "CTR1234567");
        assert_eq!(
            fs::metadata(data_dir.join("sysdata/LocalFriendCodeSeed_B")).unwrap().len(),
            0x110
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_a_non_nand_header() {
        let mut prefix = fake_nand_prefix();
        prefix[0x100..0x104].copy_from_slice(b"NCCH");
        assert!(parse_prefix("wrong.bin", PREFIX_SIZE as u64, &prefix)
            .unwrap_err().contains("NCSD header"));
    }

    #[test]
    fn rejects_a_corrupt_embedded_essential_hash() {
        let mut prefix = fake_nand_prefix();
        prefix[ESSENTIAL_OFFSET + EXEFS_HEADER_SIZE + 0x200 + 0x10] ^= 0x80;
        assert!(parse_prefix("NAND.bin", PREFIX_SIZE as u64, &prefix)
            .unwrap_err().contains("integrity check"));
    }

    #[test]
    fn imports_only_private_system_identity_material_and_nasc_config() {
        let directory = temp_dir();
        let nand = directory.join("NAND.bin");
        fs::write(&nand, fake_nand_prefix()).unwrap();
        let data_dir = directory.join("appdata");
        fs::create_dir_all(&data_dir).unwrap();

        let report = import_nand_backup(&nand, &data_dir).unwrap();
        assert_eq!(report.serial_number, "CTR1234567");
        assert!(!report.friends_save_imported);
        assert!(!report.mii_resources_imported);
        assert!(!report.mii_database_imported);
        assert!(!report.boot9_decryption_used);
        assert!(!report.friend_code_seed_signature_valid);
        let sysdata = data_dir.join("sysdata");
        assert_eq!(fs::metadata(sysdata.join("LocalFriendCodeSeed_B")).unwrap().len(), 0x110);
        assert_eq!(fs::metadata(sysdata.join("SecureInfo_A")).unwrap().len(), 0x111);
        assert_eq!(fs::metadata(sysdata.join("nand_cid.bin")).unwrap().len(), 0x10);
        let config: serde_json::Value = serde_json::from_slice(&fs::read(sysdata.join("nasc.json")).unwrap()).unwrap();
        assert_eq!(config["serial_number"], "CTR1234567");
        let mac = config["mac_address"].as_str().unwrap();
        assert_eq!(mac.len(), 17);
        assert_eq!(config["bssid"].as_str(), Some(mac));
        let compact_mac = mac.replace(':', "").to_ascii_uppercase();
        assert_eq!(compact_mac.len(), 12);
        assert!(compact_mac.bytes().all(|byte| byte.is_ascii_hexdigit()));
        // Keep generated adapter OUIs compatible with Pretendo's NASC validator.
        const PRETENDO_NINTENDO_OUIS: [&str; 8] = [
            "182A7B", "2C10C1", "342FBD", "40D28A",
            "48A5E7", "582F40", "606BFF", "64B5C6",
        ];
        assert!(PRETENDO_NINTENDO_OUIS.iter().any(|oui| compact_mac.starts_with(oui)));
        assert!(!sysdata.join("NAND.bin").exists());

        fs::remove_dir_all(directory).unwrap();
    }

    fn crc16_test(bytes: &[u8]) -> u16 {
        bytes.iter().fold(0, |crc, &byte| {
            (0..8).fold(crc ^ (byte as u16) << 8, |crc, _| {
                if crc & 0x8000 != 0 { crc << 1 ^ 0x1021 } else { crc << 1 }
            })
        })
    }

    fn console_database(name: &str, console_byte: u8) -> Vec<u8> {
        let mut bytes = crate::services::mii_selector::Mii {
            name: name.into(),
            ..Default::default()
        }.store_data();
        bytes[0x01] = 1;
        bytes[0x02] = 0x10;
        bytes[0x03] = 0x30;
        bytes[0x04..0x0C].fill(console_byte);
        bytes[0x0C..0x10].copy_from_slice(&[0x12, 0x34, 0x56, console_byte]);
        bytes[0x10..0x16].copy_from_slice(&[0x18, 0x2A, 0x7B, 0xAA, 0xBB, console_byte]);
        let crc = crc16_test(&bytes[..0x5E]);
        bytes[0x5E..0x60].copy_from_slice(&crc.to_be_bytes());
        let mii = crate::services::mii_selector::Mii::from_store_data(&bytes).unwrap();
        assert!(!mii.uses_virtual_console_identity());
        mii.database_data()
    }

    fn nand_zip_with_database(directory: &Path, name: &str, database: &[u8]) -> PathBuf {
        use std::io::Cursor;
        use zip::write::SimpleFileOptions;

        let zip_path = directory.join(name);
        let mut nand = fake_nand_prefix();
        set_declared_ncsd_sectors(&mut nand, 0x40);
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        writer.start_file("NAND.bin", options.clone()).unwrap();
        writer.write_all(&nand).unwrap();
        writer.start_file("CFL_DB.dat", options).unwrap();
        writer.write_all(database).unwrap();
        fs::write(&zip_path, writer.finish().unwrap().into_inner()).unwrap();
        zip_path
    }

    #[test]
    fn imports_shared_mii_database_from_zip_and_preserves_a_real_console_database() {
        let directory = temp_dir();
        let data_dir = directory.join("appdata");
        fs::create_dir_all(&data_dir).unwrap();
        let target = data_dir.join("user/extdata/shared/00000000F000000B/CFL_DB.dat");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        // Simulate a database created by an earlier virtual-console launch.
        fs::write(&target, crate::services::mii_selector::Mii::default().database_data()).unwrap();

        let first = console_database("FirstMii", 0x11);
        let zip_path = nand_zip_with_database(&directory, "first.zip", &first);
        let report = import_nand_backup(&zip_path, &data_dir).unwrap();
        assert!(report.mii_database_imported);
        assert_eq!(fs::read(&target).unwrap(), first);
        let personal = crate::services::mii_selector::personal_mii_from_database(&fs::read(&target).unwrap()).unwrap();
        assert_eq!(personal.name, "FirstMii");

        // A second NAND import must not overwrite a real saved console Mii database.
        let second = console_database("SecondMii", 0x22);
        let zip_path = nand_zip_with_database(&directory, "second.zip", &second);
        let report = import_nand_backup(&zip_path, &data_dir).unwrap();
        assert!(!report.mii_database_imported);
        assert_eq!(fs::read(&target).unwrap(), first);

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn import_never_overwrites_existing_device_identity() {
        let directory = temp_dir();
        let nand = directory.join("NAND.bin");
        fs::write(&nand, fake_nand_prefix()).unwrap();
        let data_dir = directory.join("appdata");
        fs::create_dir_all(data_dir.join("sysdata")).unwrap();
        fs::write(data_dir.join("sysdata/LocalFriendCodeSeed_B"), b"existing").unwrap();

        assert!(import_nand_backup(&nand, &data_dir).unwrap_err().contains("already contains different system data"));
        assert_eq!(fs::read(data_dir.join("sysdata/LocalFriendCodeSeed_B")).unwrap(), b"existing");

        fs::remove_dir_all(directory).unwrap();
    }
}
