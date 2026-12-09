//! fs:USER, the filesystem service, plus the file and directory sessions it
//! hands out.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use zakuro_common::result::{errors, ResultCode};

use crate::kernel::ipc::{CommandBuffer, Descriptor, Header};
use crate::kernel::thread::nanos_to_ticks;
use crate::services::host_archive::{self, DirectoryEntry, FormatInfo, HostArchive};
use crate::kernel::object::{ClientSession, KObject};
use crate::services::Target;
use crate::System;

/// archive ids, as FS_ArchiveID defines them.
pub const ARCHIVE_SELF_NCCH: u32 = 0x0000_0003;
pub const ARCHIVE_SAVEDATA: u32 = 0x0000_0004;
pub const ARCHIVE_EXTDATA: u32 = 0x0000_0006;
pub const ARCHIVE_SHARED_EXTDATA: u32 = 0x0000_0007;
pub const ARCHIVE_SYSTEM_SAVEDATA: u32 = 0x0000_0008;
pub const ARCHIVE_SDMC: u32 = 0x0000_0009;
/// "Title access", reaches an NCCH by program ID rather than the implicit self
/// that ARCHIVE_SELF_NCCH gives.
pub const ARCHIVE_NCCH: u32 = 0x2345_678A;

/// media the NCCH archive's path can select.
const MEDIA_NAND: u8 = 0;
const MEDIA_SDMC: u8 = 1;
const MEDIA_GAMECARD: u8 = 2;

/// high title IDs of the two NAND archives a game reads shared data from.
const SHARED_DATA_ARCHIVE: u32 = 0x0004_009B;
const SYSTEM_DATA_ARCHIVE: u32 = 0x0004_00DB;

/// low title IDs of the individual shared data files.
const SYSTEM_FILE_MII_DATA: u32 = 0x0001_0202;
const SYSTEM_FILE_BAD_WORD_LIST: u32 = 0x0001_0302;
const SYSTEM_FILE_REGION_MANIFEST: u32 = 0x0001_0402;
const SYSTEM_FILE_TLS_ROOT_CERTIFICATES: u32 = 0x0001_0602;
const SYSTEM_FILE_SHARED_FONT: u32 = 0x0001_4002;

/// which title an NCCH-archive path points at.
#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub struct NcchArchivePath {
    pub low_program_id: u32,
    pub high_program_id: u32,
    pub media_type: u8,
}

impl NcchArchivePath {
    /// decodes the 16-byte binary path, the program ID as two words, then
    /// the media type as a single byte at offset 8.
    fn decode(system: &mut System, path_size: u32, path_ptr: u32) -> Option<NcchArchivePath> {
        use zakuro_cpu::Bus;
        if path_size != 16 {
            return None;
        }
        Some(NcchArchivePath {
            low_program_id: system.memory.read32(path_ptr),
            high_program_id: system.memory.read32(path_ptr + 4),
            media_type: system.memory.read8(path_ptr + 8),
        })
    }

    /// a human-readable name for the shared data file this points at, for logs.
    fn system_file_name(&self) -> Option<&'static str> {
        match (self.high_program_id, self.low_program_id) {
            (SHARED_DATA_ARCHIVE, SYSTEM_FILE_MII_DATA) => Some("Mii data"),
            (SHARED_DATA_ARCHIVE, SYSTEM_FILE_REGION_MANIFEST) => Some("region manifest"),
            (SHARED_DATA_ARCHIVE, SYSTEM_FILE_TLS_ROOT_CERTIFICATES) => {
                Some("TLS root certificates")
            }
            (SHARED_DATA_ARCHIVE, SYSTEM_FILE_SHARED_FONT) => Some("shared font"),
            (SYSTEM_DATA_ARCHIVE, SYSTEM_FILE_BAD_WORD_LIST) => Some("bad word list"),
            _ => None,
        }
    }
}

/// NCCH file paths consist of open type, content index, ExeFS type and
/// an eight-byte ExeFS filename, matching Azahar's NCCHFilePath layout.
const NCCH_FILE_PATH_SIZE: u32 = 0x14;
const SELF_NCCH_FILE_PATH_SIZE: u32 = 0x0C;

#[derive(Debug, Clone, PartialEq, Eq)]
struct NcchFilePath {
    open_type: u32,
    content_index: u32,
    kind: u32,
    filename: String,
}

impl NcchFilePath {
    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != NCCH_FILE_PATH_SIZE as usize {
            return None;
        }
        let word = |offset: usize| {
            Some(u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?))
        };
        Some(Self {
            open_type: word(0)?,
            content_index: word(4)?,
            kind: word(8)?,
            filename: parse_exefs_filename(bytes.get(12..20)?)?,
        })
    }

    fn decode(system: &mut System, path_size: u32, path_ptr: u32) -> Option<Self> {
        use zakuro_cpu::Bus;
        if path_size != NCCH_FILE_PATH_SIZE {
            return None;
        }
        let mut bytes = [0u8; NCCH_FILE_PATH_SIZE as usize];
        system.memory.read_bytes(path_ptr, &mut bytes);
        Self::parse(&bytes)
    }
}

fn parse_exefs_filename(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 8 {
        return None;
    }
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    Some(std::str::from_utf8(&bytes[..end]).ok()?.to_owned())
}

fn read_exefs_filename(system: &mut System, address: u32) -> Option<String> {
    use zakuro_cpu::Bus;
    let mut bytes = [0u8; 8];
    system.memory.read_bytes(address, &mut bytes);
    parse_exefs_filename(&bytes)
}

/// path encodings.
pub const PATH_INVALID: u32 = 0;
pub const PATH_EMPTY: u32 = 1;
pub const PATH_BINARY: u32 = 2;
pub const PATH_ASCII: u32 = 3;
pub const PATH_UTF16: u32 = 4;

/// which part of its own NCCH a title is asking for.
const SELF_NCCH_ROMFS: u32 = 0;
const SELF_NCCH_CODE: u32 = 1;
const SELF_NCCH_EXEFS: u32 = 2;
/// the RomFS of the title's update, which is its own RomFS while no update
/// is installed.
const SELF_NCCH_UPDATE_ROMFS: u32 = 5;

/// OpenFile flags.
const OPEN_CREATE: u32 = 1 << 2;

/// size of one entry a directory read returns.
const DIRECTORY_ENTRY_SIZE: u32 = 0x228;

/// an open file, and where its bytes come from.
#[derive(Debug, Clone)]
pub enum FileBacking {
    /// a window into a ROM image, the title's, its update's or its DLC's.
    RomImage { image: std::sync::Arc<zakuro_fs::RomImage>, offset: u64, size: u64 },
    /// a file in one of the writable archives, kept on the host.
    Host(PathBuf),
    /// read-only bytes generated in memory.
    Memory(Vec<u8>),
    /// a RomFS with mods over it, and the image it is in.
    Layered(std::sync::Arc<zakuro_fs::layered::Layered>, std::sync::Arc<zakuro_fs::RomImage>),
}

impl FileBacking {
    pub fn size(&self) -> u64 {
        match self {
            FileBacking::RomImage { size, .. } => *size,
            FileBacking::Host(path) => host_archive::size_of(path),
            FileBacking::Memory(data) => data.len() as u64,
            FileBacking::Layered(layered, _) => layered.len(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OpenFile {
    pub path: String,
    pub backing: FileBacking,
}

/// an open file as a saved state keeps it, the ROM image it reads by its
/// place among the title's, see state::images.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct SavedFile {
    path: String,
    backing: SavedBacking,
}

#[derive(serde::Serialize, serde::Deserialize)]
enum SavedBacking {
    RomImage { image: u32, offset: u64, size: u64 },
    Host(PathBuf),
    Memory(Vec<u8>),
    Layered { layered: u32, image: u32 },
}

type Images<'a> = (&'a [std::sync::Arc<zakuro_fs::RomImage>], &'a [std::sync::Arc<zakuro_fs::layered::Layered>]);

impl OpenFile {
    /// the file as a saved state keeps it, none when it reads an image the
    /// title does not have.
    pub fn save(&self, (images, layers): Images) -> Option<SavedFile> {
        let place = |image: &std::sync::Arc<zakuro_fs::RomImage>| images.iter().position(|known| std::sync::Arc::ptr_eq(known, image)).map(|i| i as u32);
        let backing = match &self.backing {
            FileBacking::RomImage { image, offset, size } => SavedBacking::RomImage { image: place(image)?, offset: *offset, size: *size },
            FileBacking::Host(path) => SavedBacking::Host(path.clone()),
            FileBacking::Memory(bytes) => SavedBacking::Memory(bytes.clone()),
            FileBacking::Layered(layered, image) => SavedBacking::Layered {
                layered: layers.iter().position(|known| std::sync::Arc::ptr_eq(known, layered))? as u32,
                image: place(image)?,
            },
        };
        Some(SavedFile { path: self.path.clone(), backing })
    }
}

impl SavedFile {
    /// the file open again, on the title's images.
    pub fn open(self, (images, layers): Images) -> Option<OpenFile> {
        let backing = match self.backing {
            SavedBacking::RomImage { image, offset, size } => FileBacking::RomImage { image: images.get(image as usize)?.clone(), offset, size },
            SavedBacking::Host(path) => FileBacking::Host(path),
            SavedBacking::Memory(bytes) => FileBacking::Memory(bytes),
            SavedBacking::Layered { layered, image } => {
                FileBacking::Layered(layers.get(layered as usize)?.clone(), images.get(image as usize)?.clone())
            }
        };
        Some(OpenFile { path: self.path, backing })
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OpenArchive {
    pub id: u32,
    /// for [ARCHIVE_NCCH], which title the archive was opened on, a file
    /// opened through it means nothing without knowing that.
    pub ncch_path: Option<NcchArchivePath>,
    /// for the writable archives, the host directory behind it.
    pub host: Option<HostArchive>,
}

/// an open directory, its listing, taken when it was opened, and how much
/// of it has been read.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OpenDirectory {
    entries: Vec<DirectoryEntry>,
    cursor: usize,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct FsState {
    /// where the writable archives live on the host, this run's.
    #[serde(skip)]
    pub user_dir: PathBuf,
    pub archives: HashMap<u64, OpenArchive>,
    pub next_archive: u64,
    /// the files, which a saved state keeps apart, see SavedFile.
    #[serde(skip)]
    pub files: HashMap<u32, OpenFile>,
    pub next_file: u32,
    pub directories: HashMap<u32, OpenDirectory>,
    pub next_directory: u32,
    pub priority: u32,
    /// the tick each medium, the game's and the SD card, is busy until. a
    /// medium reads one request after another.
    pub busy_until: [u64; 2],
}

impl Default for FsState {
    fn default() -> Self {
        FsState {
            user_dir: PathBuf::from("user"),
            archives: HashMap::new(),
            next_archive: 0,
            files: HashMap::new(),
            next_file: 0,
            directories: HashMap::new(),
            next_directory: 0,
            busy_until: [0; 2],
            priority: 0,
        }
    }
}

impl FsState {
    fn add_archive(&mut self, archive: OpenArchive) -> u64 {
        self.next_archive += 1;
        let handle = self.next_archive;
        self.archives.insert(handle, archive);
        handle
    }

    fn add_file(&mut self, file: OpenFile) -> u32 {
        self.next_file += 1;
        let id = self.next_file;
        self.files.insert(id, file);
        id
    }

    fn add_directory(&mut self, directory: OpenDirectory) -> u32 {
        self.next_directory += 1;
        let id = self.next_directory;
        self.directories.insert(id, directory);
        id
    }
}

pub fn handle(
    system: &mut System,
    buffer: &CommandBuffer,
    header: Header,
    target: &Target,
) -> bool {
    // file and directory sessions carry the object id in the session's
    // subhandle.
    if let Target::Service { name, subhandle } = target {
        match name.as_str() {
            "FSFile" => return file_command(system, buffer, header, *subhandle),
            "FSDirectory" => return directory_command(system, buffer, header, *subhandle),
            _ => {}
        }
    }
    user_command(system, buffer, header)
}

/// replies with nothing but result's code, success or not.
fn reply_result(system: &mut System, buffer: &CommandBuffer, command: u16, result: Result<(), ResultCode>) {
    match result {
        Ok(()) => buffer.reply(&mut system.memory, command, &[]),
        Err(code) => buffer.reply_error(&mut system.memory, command, code.0),
    }
}

/// reads an IPC path argument as raw bytes.
fn path_bytes(system: &mut System, size: u32, pointer: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; size.min(0x400) as usize];
    system.memory.read_bytes(pointer, &mut bytes);
    bytes
}

/// the host directory behind a writable archive, whether or not it has
/// been created yet. None for archives that are not writable.
fn host_archive_for(system: &System, archive_id: u32, path: &[u8]) -> Option<HostArchive> {
    let base = &system.services.fs.user_dir;
    let word = |i: usize| {
        path.get(i..i + 4)
            .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    match archive_id {
        ARCHIVE_SAVEDATA => Some(HostArchive::save_data(base, system.kernel.program_id)),
        // path, media type, then the 64-bit extra data id.
        ARCHIVE_EXTDATA | ARCHIVE_SHARED_EXTDATA => {
            let id = word(4) as u64 | ((word(8) as u64) << 32);
            Some(HostArchive::ext_data(base, id, archive_id == ARCHIVE_SHARED_EXTDATA))
        }
        ARCHIVE_SYSTEM_SAVEDATA => {
            let id = word(4) as u64 | ((word(0) as u64) << 32);
            Some(HostArchive::system_save_data(base, id))
        }
        ARCHIVE_SDMC => Some(HostArchive::sdmc(base)),
        _ => None,
    }
}

/// opens a writable archive, failing the way a console does when it was
/// never created, each kind has its own code, and titles tell "create it"
/// apart from "it is broken" by exactly which one comes back.
fn open_host_archive(system: &System, archive_id: u32, path: &[u8]) -> Result<HostArchive, ResultCode> {
    let archive = host_archive_for(system, archive_id, path).ok_or(errors::FS_NOT_FOUND)?;
    if archive_id == ARCHIVE_SDMC {
        // The guest SD card root must exist before reporting a successful mount.
        let root = archive.resolve("")?;
        std::fs::create_dir_all(&root).map_err(|error| {
            log::error!("fs: creating SDMC root {} failed: {error}", root.display());
            errors::FS_NOT_IMPLEMENTED
        })?;
        return Ok(archive);
    }
    let id = path.get(4..8).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()));
    if archive_id == ARCHIVE_SHARED_EXTDATA && id == PLAY_COINS {
        if !archive.exists() {
            make_play_coins(&archive)?;
        }
        seed_mii_database(&archive, &system.config.mii);
    }
    if archive.exists() {
        return Ok(archive);
    }
    Err(match archive_id {
        ARCHIVE_EXTDATA => errors::FS_NOT_FOUND_INVALID_STATE,
        _ => errors::FS_NOT_FORMATTED,
    })
}

/// the shared extra data holding the play coins, which every console has
/// and titles open without ever creating it.
const PLAY_COINS: u32 = 0xF000_000B;

/// Mii Maker walks 100 fixed-size records in CFL_DB.dat, beginning at
/// offset 0x8; each 0x5C-byte record stores its big-endian Mii ID at +0x0C.
fn mii_database_has_saved_profile(data: &[u8]) -> bool {
    const FIRST_RECORD: usize = 0x08;
    const RECORD_SIZE: usize = 0x5C;
    const ID_OFFSET: usize = 0x0C;
    (0..100).any(|index| {
        let offset = FIRST_RECORD + index * RECORD_SIZE + ID_OFFSET;
        data.get(offset..offset + 4)
            .is_some_and(|bytes| u32::from_be_bytes(bytes.try_into().unwrap()) != 0)
    })
}

/// Seeds a personal Mii only when shared extdata has no valid Mii records.
/// Older builds could leave a non-empty, all-zero CFL_DB.dat behind; migrate
/// that blank database while preserving any populated user database.
fn seed_mii_database(
    archive: &HostArchive,
    mii: &crate::services::mii_selector::Mii,
) {
    let path = match archive.resolve("CFL_DB.dat") {
        Ok(path) => path,
        Err(error) => {
            log::warn!("fs: could not resolve the Mii database path: {error:?}");
            return;
        }
    };

    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            match std::fs::read(&path) {
                Ok(existing) if mii_database_has_saved_profile(&existing) => return,
                Ok(_) => log::info!(
                    "fs: existing CFL_DB.dat has no valid Mii records; restoring the Mii Editor profile"
                ),
                Err(error) => {
                    log::warn!("fs: could not read Mii database {}: {error}", path.display());
                    return;
                }
            }
        }
        Ok(metadata) if !metadata.file_type().is_file() => {
            log::warn!("fs: refusing to replace a non-file Mii database path {}", path.display());
            return;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            log::warn!("fs: could not inspect Mii database {}: {error}", path.display());
            return;
        }
    }

    let database = mii.database_data();
    match std::fs::write(&path, database) {
        Ok(()) => log::info!(
            "fs: initialized shared extdata with the Mii Editor profile ({:#X} byte CFL_DB.dat)",
            0x4BD20
        ),
        Err(error) => log::warn!("fs: could not initialize Mii database {}: {error}", path.display()),
    }
}

/// makes the play coins' extra data the way a console that never walked
/// anywhere has it, a magic, 42 coins, no steps and the date they were
/// last counted.
fn make_play_coins(archive: &HostArchive) -> Result<(), ResultCode> {
    archive.format(FormatInfo::default())?;
    let mut coins = Vec::with_capacity(20);
    coins.extend_from_slice(&0x4F00u32.to_le_bytes());
    coins.extend_from_slice(&42u16.to_le_bytes());
    coins.extend_from_slice(&[0; 10]);
    coins.extend_from_slice(&2014u16.to_le_bytes());
    coins.extend_from_slice(&[12, 29]);
    let file = archive.resolve("gamecoin.dat")?;
    std::fs::write(file, coins).map_err(|_| errors::FS_NOT_FORMATTED)
}

/// the writable archive an archive handle refers to.
fn archive_of(system: &System, handle: u64) -> Result<HostArchive, ResultCode> {
    match system.services.fs.archives.get(&handle) {
        Some(OpenArchive { host: Some(host), .. }) => Ok(host.clone()),
        // read-only archives have nowhere to put anything.
        Some(_) => Err(errors::FS_UNEXPECTED_FILE_OR_DIRECTORY),
        None => Err(errors::FS_ARCHIVE_NOT_MOUNTED),
    }
}

fn user_command(system: &mut System, buffer: &CommandBuffer, header: Header) -> bool {
    let command = header.command_id();
    match command {
        // initialize / InitializeWithSdkVersion
        0x0801 | 0x0861 => {
            buffer.reply(&mut system.memory, command, &[]);
            true
        }

        // OpenFile(transaction, archive handle, path type, path size, flags,
        //          attributes, <path>)
        0x0802 => {
            let archive = read_u64(system, buffer, 2);
            let path_type = buffer.get(&mut system.memory, 4);
            let path_size = buffer.get(&mut system.memory, 5);
            let flags = buffer.get(&mut system.memory, 6);
            let path_ptr = buffer.get(&mut system.memory, 9);
            let open = system.services.fs.archives.get(&archive).cloned();

            let result = match open {
                Some(OpenArchive { host: Some(host), .. }) => {
                    open_host_file(system, &host, path_type, path_size, path_ptr, flags)
                }
                Some(open) => {
                    open_file(system, open.id, open.ncch_path, path_type, path_size, path_ptr)
                        .ok_or(errors::FS_NOT_FOUND)
                }
                None => Err(errors::FS_ARCHIVE_NOT_MOUNTED),
            };
            reply_with_file(system, buffer, command, result);
            true
        }

        // OpenFileDirectly(transaction, archive id, archive path type,
        //   archive path size, file path type, file path size, flags,
        //   attributes, <archive path>, <file path>)
        0x0803 => {
            let archive_id = buffer.get(&mut system.memory, 2);
            let archive_path_size = buffer.get(&mut system.memory, 4);
            let file_path_type = buffer.get(&mut system.memory, 5);
            let file_path_size = buffer.get(&mut system.memory, 6);
            let flags = buffer.get(&mut system.memory, 7);
            let archive_path_ptr = buffer.get(&mut system.memory, 10);
            let file_path_ptr = buffer.get(&mut system.memory, 12);

            let archive_path = path_bytes(system, archive_path_size, archive_path_ptr);
            let result = if host_archive_for(system, archive_id, &archive_path).is_some() {
                open_host_archive(system, archive_id, &archive_path).and_then(|host| {
                    open_host_file(system, &host, file_path_type, file_path_size, file_path_ptr, flags)
                })
            } else {
                let ncch_path = if archive_id == ARCHIVE_NCCH {
                    NcchArchivePath::decode(system, archive_path_size, archive_path_ptr)
                } else {
                    None
                };
                open_file(system, archive_id, ncch_path, file_path_type, file_path_size, file_path_ptr)
                    .ok_or(errors::FS_NOT_FOUND)
            };
            reply_with_file(system, buffer, command, result);
            true
        }

        // DeleteFile / DeleteDirectory / DeleteDirectoryRecursively
        //   (transaction, archive handle, path type, path size, <path>)
        0x0804 | 0x0806 | 0x0807 => {
            let archive = read_u64(system, buffer, 2);
            let path_type = buffer.get(&mut system.memory, 4);
            let path_size = buffer.get(&mut system.memory, 5);
            let path_ptr = buffer.get(&mut system.memory, 7);
            let path = decode_path(system, path_type, path_size, path_ptr);
            let result = archive_of(system, archive).and_then(|host| match command {
                0x0804 => host.delete_file(&path),
                _ => host.delete_directory(&path, command == 0x0807),
            });
            log::debug!("fs: delete '{path}' (command 0x{command:04X}) -> {result:?}");
            reply_result(system, buffer, command, result);
            true
        }

        // RenameFile / RenameDirectory(transaction, source archive, source
        //   path type, source path size, destination archive, destination
        //   path type, destination path size, <source>, <destination>)
        0x0805 | 0x080A => {
            let source_archive = read_u64(system, buffer, 2);
            let source_type = buffer.get(&mut system.memory, 4);
            let source_size = buffer.get(&mut system.memory, 5);
            let dest_type = buffer.get(&mut system.memory, 8);
            let dest_size = buffer.get(&mut system.memory, 9);
            let source_ptr = buffer.get(&mut system.memory, 11);
            let dest_ptr = buffer.get(&mut system.memory, 13);
            let source = decode_path(system, source_type, source_size, source_ptr);
            let dest = decode_path(system, dest_type, dest_size, dest_ptr);
            // renames only ever happen within one archive.
            let result = archive_of(system, source_archive).and_then(|host| {
                if command == 0x0805 {
                    host.rename_file(&source, &dest)
                } else {
                    host.rename_directory(&source, &dest)
                }
            });
            log::debug!("fs: rename '{source}' -> '{dest}' -> {result:?}");
            reply_result(system, buffer, command, result);
            true
        }

        // CreateFile(transaction, archive handle, path type, path size,
        //   attributes, size u64, <path>)
        0x0808 => {
            let archive = read_u64(system, buffer, 2);
            let path_type = buffer.get(&mut system.memory, 4);
            let path_size = buffer.get(&mut system.memory, 5);
            let size = read_u64(system, buffer, 7);
            let path_ptr = buffer.get(&mut system.memory, 10);
            let path = decode_path(system, path_type, path_size, path_ptr);
            let result = archive_of(system, archive).and_then(|host| host.create_file(&path, size));
            log::debug!("fs: create file '{path}' of 0x{size:X} bytes -> {result:?}");
            reply_result(system, buffer, command, result);
            true
        }

        // CreateDirectory(transaction, archive handle, path type, path
        //   size, attributes, <path>)
        0x0809 => {
            let archive = read_u64(system, buffer, 2);
            let path_type = buffer.get(&mut system.memory, 4);
            let path_size = buffer.get(&mut system.memory, 5);
            let path_ptr = buffer.get(&mut system.memory, 8);
            let path = decode_path(system, path_type, path_size, path_ptr);
            let result = archive_of(system, archive).and_then(|host| host.create_directory(&path));
            log::debug!("fs: create directory '{path}' -> {result:?}");
            reply_result(system, buffer, command, result);
            true
        }

        // OpenDirectory(archive handle, path type, path size, <path>)
        0x080B => {
            let archive = read_u64(system, buffer, 1);
            let path_type = buffer.get(&mut system.memory, 3);
            let path_size = buffer.get(&mut system.memory, 4);
            let path_ptr = buffer.get(&mut system.memory, 6);
            let path = decode_path(system, path_type, path_size, path_ptr);
            match archive_of(system, archive).and_then(|host| host.list(&path)) {
                Ok(entries) => {
                    log::debug!("fs: opened directory '{path}' ({} entries)", entries.len());
                    let id = system
                        .services
                        .fs
                        .add_directory(OpenDirectory { entries, cursor: 0 });
                    let handle = make_session(system, "FSDirectory", id);
                    buffer.reply_with_handle(&mut system.memory, command, handle);
                }
                Err(code) => {
                    log::debug!("fs: directory '{path}' -> {code:?}");
                    buffer.reply_error(&mut system.memory, command, code.0);
                }
            }
            true
        }

        // OpenArchive(archive id, path type, path size, <path>)
        0x080C => {
            let archive_id = buffer.get(&mut system.memory, 1);
            let path_size = buffer.get(&mut system.memory, 3);
            let path_ptr = buffer.get(&mut system.memory, 5);
            let path = path_bytes(system, path_size, path_ptr);

            let host = if host_archive_for(system, archive_id, &path).is_some() {
                match open_host_archive(system, archive_id, &path) {
                    Ok(host) => Some(host),
                    Err(code) => {
                        log::debug!("fs: archive 0x{archive_id:08X} {path:02X?} -> {code:?}");
                        buffer.reply_error(&mut system.memory, command, code.0);
                        return true;
                    }
                }
            } else {
                None
            };
            let ncch_path = if archive_id == ARCHIVE_NCCH {
                NcchArchivePath::decode(system, path_size, path_ptr)
            } else {
                None
            };
            let handle = system.services.fs.add_archive(OpenArchive {
                id: archive_id,
                ncch_path,
                host,
            });
            log::debug!("fs: opened archive 0x{archive_id:08X} -> {handle}");
            buffer.set(&mut system.memory, 0, Header::new(command, 3, 0).0);
            buffer.set(&mut system.memory, 1, 0);
            buffer.set(&mut system.memory, 2, handle as u32);
            buffer.set(&mut system.memory, 3, (handle >> 32) as u32);
            true
        }

        // ControlArchive(archive handle, action, input size, output size,
        //   <input>, <output>). The one action titles use commits save
        //   data, which host files do on every write anyway.
        0x080D => {
            let descriptors: Vec<u32> = (6..10).map(|i| buffer.get(&mut system.memory, i)).collect();
            buffer.set(&mut system.memory, 0, Header::new(command, 1, 4).0);
            buffer.set(&mut system.memory, 1, 0);
            for (i, word) in descriptors.into_iter().enumerate() {
                buffer.set(&mut system.memory, 2 + i as u32, word);
            }
            true
        }

        // CloseArchive
        0x080E => {
            let archive = read_u64(system, buffer, 1);
            system.services.fs.archives.remove(&archive);
            buffer.reply(&mut system.memory, command, &[]);
            true
        }

        // FormatThisUserSaveData(block size, directories, files, directory
        //   buckets, file buckets, duplicate data)
        0x080F => {
            let info = FormatInfo {
                total_size: buffer.get(&mut system.memory, 1).wrapping_mul(512),
                directories: buffer.get(&mut system.memory, 2),
                files: buffer.get(&mut system.memory, 3),
                duplicate_data: buffer.get(&mut system.memory, 6) & 0xFF != 0,
                icon_size: 0,
            };
            let archive = HostArchive::save_data(&system.services.fs.user_dir, system.kernel.program_id);
            let result = archive.format(info);
            reply_result(system, buffer, command, result);
            true
        }

        // FormatSaveData(archive id, path type, path size, block size,
        //   directories, files, directory buckets, file buckets, duplicate
        //   data, <path>)
        0x084C => {
            let archive_id = buffer.get(&mut system.memory, 1);
            let path_size = buffer.get(&mut system.memory, 3);
            let info = FormatInfo {
                total_size: buffer.get(&mut system.memory, 4).wrapping_mul(512),
                directories: buffer.get(&mut system.memory, 5),
                files: buffer.get(&mut system.memory, 6),
                duplicate_data: buffer.get(&mut system.memory, 9) & 0xFF != 0,
                icon_size: 0,
            };
            let path_ptr = buffer.get(&mut system.memory, 11);
            let path = path_bytes(system, path_size, path_ptr);
            let result = match host_archive_for(system, archive_id, &path) {
                Some(archive) if archive_id == ARCHIVE_SAVEDATA => archive.format(info),
                _ => Err(errors::FS_INVALID_PATH),
            };
            log::debug!("fs: format archive 0x{archive_id:08X} with {info:?} -> {result:?}");
            reply_result(system, buffer, command, result);
            true
        }

        // GetFreeBytes(archive handle). SDMC reports 1 GiB.
        0x0812 => {
            let handle = read_u64(system, buffer, 1);
            let is_sdmc = system.services.fs.archives.get(&handle).is_some_and(|archive| archive.id == ARCHIVE_SDMC);
            let free: u64 = if is_sdmc { 1024 * 1024 * 1024 } else { 512 * 1024 * 1024 };
            buffer.reply(&mut system.memory, command, &[free as u32, (free >> 32) as u32]);
            true
        }

        // GetCardType, a CTR card.
        0x0813 => {
            buffer.reply(&mut system.memory, command, &[0]);
            true
        }

        // GetSdmcArchiveResource / GetNandArchiveResource /
        // GetArchiveResource(media type), sector size, cluster size, total
        // and free clusters. These are independent of GetFreeBytes.
        0x0814 | 0x0815 | 0x0849 => {
            buffer.reply(&mut system.memory, command, &[0x200, 0x4000, 0x8_0000, 0x8_0000]);
            true
        }

        // IsSdmcDetected / IsSdmcWritable / CardSlotIsInserted
        0x0817 | 0x0818 | 0x0821 => {
            buffer.reply(&mut system.memory, command, &[1]);
            true
        }

        // CheckAuthorityToAccessExtSaveData, yes.
        0x083D => {
            buffer.reply(&mut system.memory, command, &[1]);
            true
        }

        // AbnegateAccessRight / SetArchivePriority / SetFsCompatibilityInfo
        0x0840 | 0x085A | 0x085D => {
            buffer.reply(&mut system.memory, command, &[]);
            true
        }

        // GetFormatInfo(archive id, path type, path size, <path>) -> total
        // size, directories, files, duplicate data
        0x0845 => {
            let archive_id = buffer.get(&mut system.memory, 1);
            let path_size = buffer.get(&mut system.memory, 3);
            let path_ptr = buffer.get(&mut system.memory, 5);
            let path = path_bytes(system, path_size, path_ptr);
            if archive_id == ARCHIVE_SDMC {
                // SDMC does not expose archive format information.
                buffer.reply_error(&mut system.memory, command, errors::UNKNOWN_RESULT.0);
            } else {
                match host_archive_for(system, archive_id, &path).and_then(|a| a.format_info()) {
                    Some(info) => buffer.reply(
                        &mut system.memory,
                        command,
                        &[info.total_size, info.directories, info.files, info.duplicate_data as u32],
                    ),
                    None => {
                        log::debug!("fs: format info of archive 0x{archive_id:08X}: not formatted");
                        buffer.reply_error(&mut system.memory, command, errors::FS_NOT_FORMATTED.0);
                    }
                }
            }
            true
        }

        // CreateExtSaveData(media type, id low, id high, unknown,
        //   directories, files, size limit u64, icon size, <icon>)
        0x0851 => {
            let path: Vec<u8> = (1..4)
                .flat_map(|i| buffer.get(&mut system.memory, i).to_le_bytes())
                .collect();
            let size_limit = read_u64(system, buffer, 7);
            let info = FormatInfo {
                // FormatInfo stores bytes in a u32. Saturating the unlimited
                // u64::MAX sentinel gives this host-backed extdata a safe,
                // effectively-unlimited quota while retaining real game limits.
                total_size: size_limit.min(u32::MAX as u64) as u32,
                directories: buffer.get(&mut system.memory, 5),
                files: buffer.get(&mut system.memory, 6),
                duplicate_data: false,
                icon_size: buffer.get(&mut system.memory, 9),
            };
            let icon_descriptor = buffer.get(&mut system.memory, 10);
            let icon_ptr = buffer.get(&mut system.memory, 11);
            let result = match host_archive_for(system, ARCHIVE_EXTDATA, &path) {
                // creating extra data that is already there leaves its
                // contents alone.
                Some(archive) if archive.exists() => Ok(()),
                Some(archive) => archive.format(info),
                None => Err(errors::FS_INVALID_PATH),
            };
            log::debug!("fs: create extra data {path:02X?} -> {result:?}");
            buffer.set(&mut system.memory, 0, Header::new(command, 1, 2).0);
            buffer.set(&mut system.memory, 1, result.err().map_or(0, |code| code.0));
            buffer.set(&mut system.memory, 2, icon_descriptor);
            buffer.set(&mut system.memory, 3, icon_ptr);
            true
        }

        // DeleteExtSaveData(media type, id low, id high, unknown)
        0x0852 => {
            let path: Vec<u8> = (1..4)
                .flat_map(|i| buffer.get(&mut system.memory, i).to_le_bytes())
                .collect();
            let result = host_archive_for(system, ARCHIVE_EXTDATA, &path)
                .ok_or(errors::FS_INVALID_PATH)
                .and_then(|archive| archive.delete());
            reply_result(system, buffer, command, result);
            true
        }

        // GetExtDataBlockSize(info) -> total blocks, free blocks, block size.
        0x0854 => {
            let path: Vec<u8> = (1..5)
                .flat_map(|i| buffer.get(&mut system.memory, i).to_le_bytes())
                .collect();
            let result = host_archive_for(system, ARCHIVE_EXTDATA, &path)
                .filter(|archive| archive.exists())
                .map(|archive| {
                    const BLOCK_SIZE: u64 = 0x1000;
                    // Earlier builds created the extdata directory without
                    // persisting CreateExtSaveData's size limit. Give those
                    // existing archives a conservative 16 MiB migration quota.
                    let stored_limit = archive.format_info().map_or(0, |info| info.total_size) as u64;
                    let total_bytes = if stored_limit == 0 { 0x0100_0000 } else { stored_limit };
                    let total_blocks = total_bytes / BLOCK_SIZE;
                    let used_blocks = archive.used_blocks(BLOCK_SIZE);
                    let free_blocks = total_blocks.saturating_sub(used_blocks);
                    [
                        total_blocks as u32,
                        (total_blocks >> 32) as u32,
                        free_blocks as u32,
                        (free_blocks >> 32) as u32,
                        BLOCK_SIZE as u32,
                    ]
                });
            match result {
                Some(values) => buffer.reply(&mut system.memory, command, &values),
                None => buffer.reply_error(
                    &mut system.memory,
                    command,
                    errors::FS_NOT_FOUND_INVALID_STATE.0,
                ),
            }
            true
        }

        // SetPriority / GetPriority
        0x0862 => {
            system.services.fs.priority = buffer.get(&mut system.memory, 1);
            buffer.reply(&mut system.memory, command, &[]);
            true
        }
        0x0863 => {
            let priority = system.services.fs.priority;
            buffer.reply(&mut system.memory, command, &[priority]);
            true
        }

        // SetThisSaveDataSecureValue(slot, value) / GetThisSaveDataSecureValue
        // (slot) -> exists, on a game card, value. the value only keeps a
        // save from being swapped for an older one, which nothing here
        // checks, and a title finding none takes the save as it is, the
        // Pokémon games that set one when saving among them
        0x086E => {
            buffer.reply(&mut system.memory, command, &[]);
            true
        }
        0x086F => {
            buffer.reply(&mut system.memory, command, &[0, 0, 0, 0]);
            true
        }

        _ => false,
    }
}

/// opens a file inside a writable archive.
fn open_host_file(
    system: &mut System,
    host: &HostArchive,
    path_type: u32,
    path_size: u32,
    path_ptr: u32,
    flags: u32,
) -> Result<u32, ResultCode> {
    let path = decode_path(system, path_type, path_size, path_ptr);
    let result = host.open_file(&path, flags & OPEN_CREATE != 0);
    log::debug!("fs: open '{path}' (flags {flags:#X}) -> {:?}", result.as_ref().map(|_| ()));
    let host_path = result?;
    if is_sdmc_path(&system.services.fs.user_dir, &host_path) {
        wait_for_medium(system, 1, SDMC_OPEN_DELAY_NS);
    }
    Ok(system.services.fs.add_file(OpenFile {
        path,
        backing: FileBacking::Host(host_path),
    }))
}

fn reply_with_file(
    system: &mut System,
    buffer: &CommandBuffer,
    command: u16,
    result: Result<u32, ResultCode>,
) {
    match result {
        Ok(id) => {
            let handle = make_session(system, "FSFile", id);
            buffer.reply_with_handle(&mut system.memory, command, handle);
        }
        Err(code) => buffer.reply_error(&mut system.memory, command, code.0),
    }
}

/// commands sent to a file session.
fn file_command(
    system: &mut System,
    buffer: &CommandBuffer,
    header: Header,
    file_id: u32,
) -> bool {
    let command = header.command_id();
    if log::log_enabled!(log::Level::Trace) {
        let name = system
            .services
            .fs
            .files
            .get(&file_id)
            .map(|f| f.path.clone())
            .unwrap_or_else(|| "<closed>".into());
        log::trace!("fs: file {file_id} ('{name}') command 0x{command:04X}");
    }
    let backing = system.services.fs.files.get(&file_id).map(|f| f.backing.clone());
    match command {
        // read(offset u64, size, <mapped buffer>)
        0x0802 => {
            let offset = read_u64(system, buffer, 1);
            let size = buffer.get(&mut system.memory, 3);
            let dest = buffer.get(&mut system.memory, 5);
            log::trace!("fs: file {file_id} read offset 0x{offset:X} size 0x{size:X}");

            let read = read_file(system, file_id, offset, size, dest);
            buffer.set(&mut system.memory, 0, Header::new(command, 2, 2).0);
            buffer.set(&mut system.memory, 1, 0);
            buffer.set(&mut system.memory, 2, read);
            buffer.set(&mut system.memory, 3, (size << 4) | 0xC);
            buffer.set(&mut system.memory, 4, dest);
            // Game-card and SDMC reads use their own measured timing curves.
            let (medium, delay) = match &backing {
                Some(FileBacking::Host(path)) => {
                    let delay = if is_sdmc_path(&system.services.fs.user_dir, path) {
                        sdmc_read_delay(read)
                    } else {
                        read_delay(read)
                    };
                    (1, delay)
                }
                _ => (0, read_delay(read)),
            };
            wait_for_medium(system, medium, delay);
            true
        }
        // write(offset u64, size, flags, <mapped buffer>)
        0x0803 => {
            let offset = read_u64(system, buffer, 1);
            let size = buffer.get(&mut system.memory, 3);
            let source = buffer.get(&mut system.memory, 6);

            let result = match backing {
                Some(FileBacking::Host(path)) => {
                    let mut data = vec![0u8; size as usize];
                    system.memory.read_bytes(source, &mut data);
                    host_archive::write_at(&path, offset, &data)
                }
                // anything else is read-only, the ROM image and the
                // generated system archives have nowhere to put writes.
                _ => Err(errors::FS_NOT_IMPLEMENTED),
            };

            buffer.set(&mut system.memory, 0, Header::new(command, 2, 2).0);
            buffer.set(&mut system.memory, 1, result.as_ref().map_or_else(|error| error.0, |_| 0));
            buffer.set(&mut system.memory, 2, result.unwrap_or(0) as u32);
            buffer.set(&mut system.memory, 3, (size << 4) | 0xA);
            buffer.set(&mut system.memory, 4, source);
            true
        }
        // GetSize -> u64
        0x0804 => {
            let size = backing.map_or(0, |b| b.size());
            buffer.reply(
                &mut system.memory,
                command,
                &[size as u32, (size >> 32) as u32],
            );
            true
        }
        // SetSize(size u64)
        0x0805 => {
            let size = read_u64(system, buffer, 1);
            let result = match backing {
                Some(FileBacking::Host(path)) => host_archive::set_size(&path, size),
                _ => Ok(()),
            };
            reply_result(system, buffer, command, result);
            true
        }
        // GetAttributes, an ordinary file.
        0x0806 => {
            buffer.reply(&mut system.memory, command, &[0]);
            true
        }
        // close: commit host-backed files before discarding their handles.
        0x0808 => {
            let result = match system.services.fs.files.remove(&file_id).map(|file| file.backing) {
                Some(FileBacking::Host(path)) => host_archive::flush(&path),
                _ => Ok(()),
            };
            reply_result(system, buffer, command, result);
            true
        }
        // SetAttributes / SetPriority.
        0x0807 | 0x080A => {
            buffer.reply(&mut system.memory, command, &[]);
            true
        }
        // Flush: the game uses this for persistent data such as time-trial ghosts.
        0x0809 => {
            let result = match backing {
                Some(FileBacking::Host(path)) => host_archive::flush(&path),
                _ => Ok(()),
            };
            reply_result(system, buffer, command, result);
            true
        }
        // GetPriority
        0x080B => {
            buffer.reply(&mut system.memory, command, &[0]);
            true
        }
        // OpenLinkFile, hand back another session onto the same file.
        0x080C => {
            let handle = make_session(system, "FSFile", file_id);
            buffer.reply_with_handle(&mut system.memory, command, handle);
            true
        }
        _ => false,
    }
}

/// commands sent to a directory session.
fn directory_command(
    system: &mut System,
    buffer: &CommandBuffer,
    header: Header,
    directory_id: u32,
) -> bool {
    let command = header.command_id();
    match command {
        // read(count, <mapped buffer>) -> entries read
        0x0801 => {
            let count = buffer.get(&mut system.memory, 1);
            let descriptor = buffer.get(&mut system.memory, 2);
            let dest = buffer.get(&mut system.memory, 3);
            let entries: Vec<DirectoryEntry> = match system.services.fs.directories.get_mut(&directory_id) {
                Some(directory) => {
                    let end = (directory.cursor + count as usize).min(directory.entries.len());
                    let batch = directory.entries[directory.cursor..end].to_vec();
                    directory.cursor = end;
                    batch
                }
                None => Vec::new(),
            };
            for (i, entry) in entries.iter().enumerate() {
                let raw = encode_directory_entry(entry);
                system.write_from_service(dest + i as u32 * DIRECTORY_ENTRY_SIZE, &raw);
            }
            buffer.set(&mut system.memory, 0, Header::new(command, 2, 2).0);
            buffer.set(&mut system.memory, 1, 0);
            buffer.set(&mut system.memory, 2, entries.len() as u32);
            buffer.set(&mut system.memory, 3, descriptor);
            buffer.set(&mut system.memory, 4, dest);
            true
        }
        // close
        0x0802 => {
            system.services.fs.directories.remove(&directory_id);
            buffer.reply(&mut system.memory, command, &[]);
            true
        }
        _ => false,
    }
}

/// lays out one directory entry the way FSDir:Read returns them, the
/// UTF-16 name, an 8.3 short name and extension, flags, and the size.
fn encode_directory_entry(entry: &DirectoryEntry) -> [u8; DIRECTORY_ENTRY_SIZE as usize] {
    let mut raw = [0u8; DIRECTORY_ENTRY_SIZE as usize];
    for (i, unit) in entry.name.encode_utf16().take(0x105).enumerate() {
        raw[i * 2..i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    let (stem, extension) = match entry.name.rsplit_once('.') {
        Some((stem, extension)) if !entry.is_directory => (stem, extension),
        _ => (entry.name.as_str(), ""),
    };
    for (i, byte) in stem.bytes().take(8).enumerate() {
        raw[0x20C + i] = byte.to_ascii_uppercase();
    }
    for (i, byte) in extension.bytes().take(3).enumerate() {
        raw[0x216 + i] = byte.to_ascii_uppercase();
    }
    raw[0x21A] = 1;
    raw[0x21C] = entry.is_directory as u8;
    raw[0x21E] = !entry.is_directory as u8;
    raw[0x220..0x228].copy_from_slice(&entry.size.to_le_bytes());
    raw
}

fn read_u64(system: &mut System, buffer: &CommandBuffer, index: u32) -> u64 {
    let low = buffer.get(&mut system.memory, index) as u64;
    let high = buffer.get(&mut system.memory, index + 1) as u64;
    low | (high << 32)
}

/// creates the session object a file or directory is reached through.
fn make_session(system: &mut System, service: &str, id: u32) -> u32 {
    let object = system
        .kernel
        .objects
        .insert(KObject::ClientSession(ClientSession {
            service: service.into(),
            subhandle: id,
        }));
    system
        .kernel
        .handles
        .create(&mut system.kernel.objects, object, service)
}

/// opens a file in one of the read-only archives, the title's own NCCH
/// and the system's shared data.
fn open_file(
    system: &mut System,
    archive_id: u32,
    archive_path: Option<NcchArchivePath>,
    path_type: u32,
    path_size: u32,
    path_ptr: u32,
) -> Option<u32> {
    match archive_id {
        ARCHIVE_SELF_NCCH => open_self_ncch(system, path_type, path_size, path_ptr),
        ARCHIVE_NCCH if path_type == PATH_BINARY => {
            let Some(file_path) = NcchFilePath::decode(system, path_size, path_ptr) else {
                log::warn!("fs: malformed NCCH file path ({path_size} bytes)");
                return None;
            };
            if file_path.open_type != 0 {
                log::warn!("fs: NCCH archive open type {} is not implemented", file_path.open_type);
                return None;
            }

            let archive_path = archive_path.unwrap_or_default();
            match archive_path.media_type {
                MEDIA_NAND => open_system_archive(system, archive_path),
                MEDIA_GAMECARD => open_ncch_kind(
                    system,
                    file_path.kind,
                    false,
                    NcchCodeSource::SelectedNcch,
                    &file_path.filename,
                ),
                MEDIA_SDMC => {
                    let title_id = (archive_path.high_program_id as u64) << 32
                        | archive_path.low_program_id as u64;
                    open_sd_title(
                        system,
                        title_id,
                        file_path.content_index as u16,
                        file_path.kind,
                        &file_path.filename,
                    )
                }
                other => {
                    log::warn!(
                        "fs: NCCH archive media type {other} is not implemented ({:08X}{:08X})",
                        archive_path.high_program_id,
                        archive_path.low_program_id
                    );
                    None
                }
            }
        }
        other => {
            log::warn!("fs: unknown archive 0x{other:08X}");
            None
        }
    }
}

fn open_self_ncch(
    system: &mut System,
    path_type: u32,
    path_size: u32,
    path_ptr: u32,
) -> Option<u32> {
    if path_type != PATH_BINARY || path_size != SELF_NCCH_FILE_PATH_SIZE {
        log::warn!("fs: malformed SelfNCCH path type {path_type} size {path_size}");
        return None;
    }

    use zakuro_cpu::Bus;
    let kind = system.memory.read32(path_ptr);
    let filename = read_exefs_filename(system, path_ptr + 4)?;
    match kind {
        SELF_NCCH_ROMFS | SELF_NCCH_UPDATE_ROMFS => open_ncch_kind(
            system,
            kind,
            false,
            NcchCodeSource::Runtime,
            &filename,
        ),
        SELF_NCCH_CODE => {
            log::debug!("fs: SelfNCCH does not expose the executable code section");
            None
        }
        SELF_NCCH_EXEFS => {
            let title = system.title.as_ref()?;
            let file = self_ncch_exefs_file(title, &filename)?;
            Some(system.services.fs.add_file(file))
        }
        other => {
            log::warn!("fs: unknown SelfNCCH path type {other}");
            None
        }
    }
}

fn self_ncch_exefs_file(title: &zakuro_fs::Title, filename: &str) -> Option<OpenFile> {
    // SelfNCCH exposes only metadata sections, not the executable .code file.
    if !matches!(filename, "icon" | "banner" | "logo") {
        return None;
    }
    let data = title.exefs_file(filename)?.to_vec();
    Some(OpenFile {
        path: format!("exefs:/{filename}"),
        backing: FileBacking::Memory(data),
    })
}

/// opens one of the system's shared data archives on NAND.
fn open_system_archive(system: &mut System, path: NcchArchivePath) -> Option<u32> {
    let Some(name) = path.system_file_name() else {
        log::warn!(
            "fs: unknown NAND shared archive {:08X}/{:08X}",
            path.high_program_id,
            path.low_program_id
        );
        return None;
    };

    let data = system_archive_data(path, system.config.data_dir.as_deref());
    log::debug!("fs: opened the system's {name} ({} bytes)", data.len());
    Some(system.services.fs.add_file(OpenFile {
        path: format!("nand:/{name}"),
        backing: FileBacking::Memory(data),
    }))
}

/// stand-in contents for a shared data archive.
fn system_archive_data(path: NcchArchivePath, data_dir: Option<&std::path::Path>) -> Vec<u8> {
    use crate::services::system_archives;
    match (path.high_program_id, path.low_program_id) {
        (SHARED_DATA_ARCHIVE, SYSTEM_FILE_REGION_MANIFEST) => system_archives::region_manifest(),
        (SYSTEM_DATA_ARCHIVE, SYSTEM_FILE_BAD_WORD_LIST) => system_archives::bad_word_list(),
        (SHARED_DATA_ARCHIVE, SYSTEM_FILE_MII_DATA) => system_archives::mii_data(data_dir),
        (SHARED_DATA_ARCHIVE, SYSTEM_FILE_TLS_ROOT_CERTIFICATES) => system_archives::tls_root_certificates(data_dir),
        _ => Vec::new(),
    }
}

/// Opens the executable image exactly as it is mapped into the game's memory.
/// ExeFS .code can be BLZ-compressed; returning its raw bytes here makes
/// code-integrity checks disagree with the code the runtime actually runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NcchCodeSource {
    /// The code currently used by the running title (including an installed update).
    Runtime,
    /// The .code section from the exact NCCH selected by the archive path.
    SelectedNcch,
}

fn ncch_code_file(title: &zakuro_fs::Title) -> Option<OpenFile> {
    let code = title.ncch_code().ok()?;
    Some(OpenFile {
        path: "exefs:/.code".into(),
        backing: FileBacking::Memory(code),
    })
}

fn executable_code_file(
    title: &zakuro_fs::Title,
    data_dir: Option<&std::path::Path>,
) -> Option<OpenFile> {
    let (code, _) = crate::mods::code(title, data_dir).ok()?;
    Some(OpenFile {
        path: "exefs:/.code".into(),
        backing: FileBacking::Memory(code),
    })
}

/// builds the file view for an NCCH part. `title` is always the running
/// base title, so SELF_NCCH_CODE follows its attached update and applies
/// title-level code mods; `selected` is the actual base or update NCCH for
/// raw ExeFS and RomFS reads.
fn ncch_kind_file(
    title: &zakuro_fs::Title,
    selected: &zakuro_fs::Title,
    kind: u32,
    update: bool,
    code_source: NcchCodeSource,
    data_dir: Option<&std::path::Path>,
    filename: &str,
) -> Option<OpenFile> {
    match kind {
        SELF_NCCH_ROMFS | SELF_NCCH_UPDATE_ROMFS => {
            let backing = romfs_backing(selected)?;
            let path = if update || kind == SELF_NCCH_UPDATE_ROMFS { "patch:/" } else { "romfs:/" };
            Some(OpenFile { path: path.into(), backing })
        }
        SELF_NCCH_CODE | SELF_NCCH_EXEFS if filename == ".code" => match code_source {
            NcchCodeSource::Runtime => executable_code_file(title, data_dir),
            NcchCodeSource::SelectedNcch => ncch_code_file(selected),
        },
        SELF_NCCH_CODE | SELF_NCCH_EXEFS => {
            let data = selected.exefs_file(filename)?.to_vec();
            Some(OpenFile {
                path: format!("exefs:/{filename}"),
                backing: FileBacking::Memory(data),
            })
        }
        other => {
            log::warn!("fs: NCCH file path type {other} is not implemented");
            None
        }
    }
}

fn open_ncch_kind(
    system: &mut System,
    kind: u32,
    use_update: bool,
    code_source: NcchCodeSource,
    filename: &str,
) -> Option<u32> {
    let data_dir = system.config.data_dir.clone().filter(|_| system.config.mods_enabled);
    let title = system.title.as_ref()?;
    let update = use_update || kind == SELF_NCCH_UPDATE_ROMFS;
    let selected = if update { &title.update()?.title } else { title };
    let file = ncch_kind_file(
        title,
        selected,
        kind,
        update,
        code_source,
        data_dir.as_deref(),
        filename,
    )?;
    match kind {
        SELF_NCCH_ROMFS | SELF_NCCH_UPDATE_ROMFS => {
            log::debug!("fs: opened {}, {} MiB", file.path, file.backing.size() / (1024 * 1024));
        }
        SELF_NCCH_CODE | SELF_NCCH_EXEFS if filename == ".code" => {
            let source = match code_source {
                NcchCodeSource::Runtime => "runtime",
                NcchCodeSource::SelectedNcch => "selected NCCH",
            };
            let code_title = if code_source == NcchCodeSource::Runtime {
                title.program_id()
            } else {
                selected.program_id()
            };
            log::info!(
                "fs: opened {} .code for title {:016X}, {} bytes (path type {})",
                source,
                code_title,
                file.backing.size(),
                kind
            );
        }
        SELF_NCCH_CODE | SELF_NCCH_EXEFS => {
            log::debug!("fs: opened NCCH ExeFS section '{filename}' ({} bytes)", file.backing.size());
        }
        _ => {}
    }
    Some(system.services.fs.add_file(file))
}

/// what a title's RomFS reads through, with its mods over it when it has
/// any.
fn romfs_backing(title: &zakuro_fs::Title) -> Option<FileBacking> {
    if let Some(layered) = title.layered.clone() {
        return Some(FileBacking::Layered(layered, title.shared_image()));
    }
    let romfs = title.romfs.as_ref()?;
    // from level 3 to the end of the RomFS
    let end = title.ncch_offset() + title.ncch.romfs_offset + title.ncch.romfs_size;
    Some(FileBacking::RomImage { image: title.shared_image(), offset: romfs.base, size: end.saturating_sub(romfs.base) })
}

/// opens a title on the SD card through the NCCH archive, the game itself
/// installed from a CIA, its update, or the content of an index of its DLC.
fn open_sd_title(
    system: &mut System,
    title_id: u64,
    content_index: u16,
    kind: u32,
    filename: &str,
) -> Option<u32> {
    let (is_base_title, is_update_title) = {
        let title = system.title.as_ref()?;
        (
            title_id == title.program_id(),
            title.update().is_some_and(|update| update.title_id == title_id),
        )
    };
    if is_base_title {
        return open_ncch_kind(system, kind, false, NcchCodeSource::SelectedNcch, filename);
    }
    if is_update_title {
        return open_ncch_kind(system, kind, true, NcchCodeSource::SelectedNcch, filename);
    }
    let Some(dlc) = system.dlc.iter().find(|dlc| dlc.title_id == title_id) else {
        log::warn!("fs: {title_id:016X} is not on the SD card");
        return None;
    };
    if kind != SELF_NCCH_ROMFS {
        log::warn!("fs: DLC {title_id:016X} opened as path type {kind}, which DLC does not have");
        return None;
    }
    let Some((offset, size)) = dlc.romfs(content_index) else {
        log::warn!("fs: DLC {title_id:016X} has no content {content_index}");
        return None;
    };
    let image = dlc.image();
    log::debug!("fs: opened DLC {title_id:016X} content {content_index}, {} KiB", size / 1024);
    Some(system.services.fs.add_file(OpenFile {
        path: format!("dlc:/{content_index}"),
        backing: FileBacking::RomImage { image, offset, size },
    }))
}

/// how long a read of length bytes takes on the console, in nanoseconds,
/// the numbers Citra measured reading a game card on an Old 3DS. titles
/// that load on a worker thread count on their other threads getting
/// ahead meanwhile, Animal Crossing runs out of memory when a load is
/// done before it asks.
fn read_delay(length: u32) -> u64 {
    (u64::from(length) * 94 + 582_778).max(663_124)
}

/// SDMC read latency measured on Old 3DS / Old 2DS, in nanoseconds.
fn sdmc_read_delay(length: u32) -> u64 {
    (u64::from(length) * 183 + 524_879).max(631_826)
}

const SDMC_OPEN_DELAY_NS: u64 = 269_082;

fn is_sdmc_path(user_dir: &Path, path: &Path) -> bool {
    path.starts_with(user_dir.join("sdmc"))
}

fn wait_for_medium(system: &mut System, medium: usize, nanoseconds: u64) {
    let tick = system.cpu.cycles;
    let busy = &mut system.services.fs.busy_until[medium];
    *busy = (*busy).max(tick) + nanos_to_ticks(nanoseconds);
    let wait = *busy - tick;
    system.kernel.sleep_current(wait, tick);
}

fn read_file(system: &mut System, file_id: u32, offset: u64, size: u32, dest: u32) -> u32 {
    let Some(file) = system.services.fs.files.get(&file_id).cloned() else {
        return 0;
    };

    match file.backing {
        FileBacking::RomImage {
            image,
            offset: base,
            size: total,
        } => {
            if offset >= total {
                return 0;
            }
            let count = (size as u64).min(total - offset) as usize;
            let start = (base + offset) as usize;
            let Some(slice) = image.data().get(start..start + count) else {
                log::warn!("fs: read past the end of the ROM image");
                return 0;
            };
            // copying through a temporary keeps the borrow of title from
            // overlapping the mutable borrow of memory.
            let data = slice.to_vec();
            system.write_from_service(dest, &data);
            count as u32
        }
        FileBacking::Host(path) => {
            let mut data = vec![0u8; size as usize];
            let count = host_archive::read_at(&path, offset, &mut data);
            system.write_from_service(dest, &data[..count]);
            count as u32
        }
        FileBacking::Memory(data) => {
            if offset >= data.len() as u64 {
                return 0;
            }
            let start = offset as usize;
            let count = (size as usize).min(data.len() - start);
            system.write_from_service(dest, &data[start..start + count]);
            count as u32
        }
        FileBacking::Layered(layered, image) => {
            let mut data = vec![0u8; (size as u64).min(layered.len().saturating_sub(offset)) as usize];
            let count = layered.read(image.data(), offset, &mut data);
            system.write_from_service(dest, &data[..count]);
            count as u32
        }
    }
}

fn decode_path(system: &mut System, path_type: u32, path_size: u32, path_ptr: u32) -> String {
    match path_type {
        PATH_ASCII => system.memory.read_cstring(path_ptr, path_size as usize),
        PATH_UTF16 => {
            let mut bytes = vec![0u8; path_size as usize];
            system.memory.read_bytes(path_ptr, &mut bytes);
            let units: Vec<u16> = bytes
                .as_chunks::<2>().0.iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            String::from_utf16_lossy(&units)
        }
        PATH_EMPTY => String::new(),
        PATH_BINARY => {
            let mut bytes = vec![0u8; path_size.min(64) as usize];
            system.memory.read_bytes(path_ptr, &mut bytes);
            format!("<binary {bytes:02X?}>")
        }
        _ => "<invalid>".into(),
    }
}

/// kept so the descriptor helper stays in scope for the mapped-buffer replies
/// above, which build their descriptors by hand.
pub const _MAPPED_BUFFER_RW: u32 = Descriptor::static_buffer(0, 0);

#[cfg(test)]
mod sdmc_compatibility_tests {
    use super::*;

    #[test]
    fn sdmc_read_and_open_delays_match_the_measured_model() {
        assert_eq!(sdmc_read_delay(0), 631_826);
        assert_eq!(sdmc_read_delay(1024), 712_271);
        assert_eq!(SDMC_OPEN_DELAY_NS, 269_082);
    }

    #[test]
    fn only_the_guest_sdmc_root_uses_sdmc_timing() {
        let root = Path::new("/user");
        assert!(is_sdmc_path(root, Path::new("/user/sdmc/Nintendo 3DS/title.bin")));
        assert!(!is_sdmc_path(root, Path::new("/user/savedata/title.bin")));
        assert!(!is_sdmc_path(root, Path::new("/user/sdmc-other/title.bin")));
    }
}

#[cfg(test)]
mod mii_database_seed_tests {
    use super::*;

    #[test]
    fn shared_extdata_gets_a_personal_mii_once_without_overwriting_existing_data() {
        let root = std::env::temp_dir().join(format!("zakuro-mii-db-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let archive = HostArchive::ext_data(&root, u64::from(PLAY_COINS), true);
        std::fs::create_dir_all(archive.resolve("").unwrap()).unwrap();

        let profile = crate::services::mii_selector::Mii {
            name: "PlayerOne".into(),
            ..Default::default()
        };
        let database_path = archive.resolve("CFL_DB.dat").unwrap();
        seed_mii_database(&archive, &profile);
        assert_eq!(std::fs::read(&database_path).unwrap(), profile.database_data());

        // Older builds could leave a non-empty but entirely blank database.
        let blank = vec![0u8; 0x4BD20];
        std::fs::write(&database_path, &blank).unwrap();
        seed_mii_database(&archive, &profile);
        assert_eq!(std::fs::read(&database_path).unwrap(), profile.database_data());

        // A database containing any real Mii is user-owned and remains unchanged.
        let mut existing = vec![0u8; 0x08 + 0x5C];
        existing[0x08 + 0x0C..0x08 + 0x10].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        std::fs::write(&database_path, &existing).unwrap();
        seed_mii_database(&archive, &crate::services::mii_selector::Mii::default());
        assert_eq!(std::fs::read(&database_path).unwrap(), existing);

        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod executable_code_tests {
    use super::*;

    #[test]
    fn ncch_file_path_decodes_filename_and_all_header_words() {
        let mut bytes = [0u8; NCCH_FILE_PATH_SIZE as usize];
        bytes[0..4].copy_from_slice(&0u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&3u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&SELF_NCCH_EXEFS.to_le_bytes());
        bytes[12..17].copy_from_slice(b".code");
        let path = NcchFilePath::parse(&bytes).unwrap();
        assert_eq!(path.open_type, 0);
        assert_eq!(path.content_index, 3);
        assert_eq!(path.kind, SELF_NCCH_EXEFS);
        assert_eq!(path.filename, ".code");
        assert!(NcchFilePath::parse(&bytes[..19]).is_none());
        assert_eq!(parse_exefs_filename(&[0; 8]).as_deref(), Some(""));
    }

    #[test]
    fn ncch_code_archive_exposes_the_runtime_executable_image() {
        use zakuro_fs::testing::{ncch, write};

        const PROGRAM_ID: u64 = 0x0004_0000_0003_0800;
        let original = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let path = write("fs-code-image", "game.cxi", &ncch(PROGRAM_ID, Some(&original), &[]));
        let title = zakuro_fs::Title::load(&path).unwrap();

        let file = executable_code_file(&title, None).unwrap();
        let FileBacking::Memory(actual) = file.backing else {
            panic!("the executable code must be an in-memory file");
        };
        assert_eq!(actual, original);

        // The FS code view must include the same code.bin override that the
        // runtime maps, rather than exposing a stale copy of the base image.
        let data_dir = std::env::temp_dir().join(format!("zakuro-fs-code-image-{}", std::process::id()));
        let mods_dir = crate::mods::dir(&data_dir, PROGRAM_ID);
        std::fs::create_dir_all(&mods_dir).unwrap();
        let replacement = [0x99, 0xAA, 0xBB, 0xCC];
        std::fs::write(mods_dir.join("code.bin"), replacement).unwrap();

        let file = executable_code_file(&title, Some(&data_dir)).unwrap();
        let FileBacking::Memory(actual) = file.backing else {
            panic!("the executable code must be an in-memory file");
        };
        assert_eq!(actual, replacement);

        std::fs::remove_dir_all(data_dir).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn update_ncch_requests_use_the_update_exefs_and_runtime_code() {
        use zakuro_fs::testing::{cia, ncch, write};

        const PROGRAM_ID: u64 = 0x0004_0000_0003_0800;
        const UPDATE_ID: u64 = PROGRAM_ID & 0xFFFF_FFFF | 0x0004_000E_0000_0000;
        let base_code = [0x11; 16];
        let update_code = [0x22; 24];
        let game_path = write("fs-update-code", "game.cxi", &ncch(PROGRAM_ID, Some(&base_code), &[]));
        let update_ncch = ncch(UPDATE_ID, Some(&update_code), &[]);
        let update_path = write(
            "fs-update-code",
            "update.cia",
            &cia(UPDATE_ID, 0x0410, &[(0, Some(&update_ncch))]),
        );

        let mut title = zakuro_fs::Title::load(&game_path).unwrap();
        let update = zakuro_fs::Update::load(&update_path).unwrap();
        title.attach_update(update);
        let update_title = &title.update().unwrap().title;

        let exefs = ncch_kind_file(
            &title,
            update_title,
            SELF_NCCH_EXEFS,
            true,
            NcchCodeSource::SelectedNcch,
            None,
            ".code",
        )
        .unwrap();
        let FileBacking::Memory(exefs_code) = exefs.backing else {
            panic!("the update ExeFS code must be exposed as in-memory bytes");
        };
        assert_eq!(exefs_code, update_code);
        assert_ne!(exefs_code, base_code);

        let selected_update_code = ncch_kind_file(
            &title,
            update_title,
            SELF_NCCH_CODE,
            true,
            NcchCodeSource::SelectedNcch,
            None,
            ".code",
        )
        .unwrap();
        let FileBacking::Memory(selected_update_code) = selected_update_code.backing else {
            panic!("the selected update NCCH code must be exposed as in-memory bytes");
        };
        assert_eq!(selected_update_code, update_code);

        let code = ncch_kind_file(
            &title,
            update_title,
            SELF_NCCH_CODE,
            true,
            NcchCodeSource::Runtime,
            None,
            ".code",
        )
        .unwrap();
        let FileBacking::Memory(runtime_code) = code.backing else {
            panic!("the runtime executable code must be exposed as in-memory bytes");
        };
        assert_eq!(runtime_code, update_code);
        assert_eq!(runtime_code, title.code().unwrap());

        // A base-title ExeFS request must continue to return the base .code.
        let base_exefs = ncch_kind_file(
            &title,
            &title,
            SELF_NCCH_EXEFS,
            false,
            NcchCodeSource::SelectedNcch,
            None,
            ".code",
        )
        .unwrap();
        let FileBacking::Memory(base_exefs_code) = base_exefs.backing else {
            panic!("the base ExeFS code must be exposed as in-memory bytes");
        };
        assert_eq!(base_exefs_code, base_code);

        let base_code_file = ncch_kind_file(
            &title,
            &title,
            SELF_NCCH_CODE,
            false,
            NcchCodeSource::SelectedNcch,
            None,
            ".code",
        )
        .unwrap();
        let FileBacking::Memory(base_code_image) = base_code_file.backing else {
            panic!("the base NCCH code must be exposed as in-memory bytes");
        };
        assert_eq!(base_code_image, base_code);

        std::fs::remove_file(game_path).unwrap();
        std::fs::remove_file(update_path).unwrap();
    }
}
