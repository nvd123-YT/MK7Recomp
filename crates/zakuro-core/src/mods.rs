//! mods, kept in the data directory's mods folder under the title's id, laid
//! out the way Luma3DS and Citra take them.

use std::io::Read;
use std::path::{Path, PathBuf};

use zakuro_common::memory_map::PAGE_SIZE;
use zakuro_fs::ncch::ExHeader;
use zakuro_fs::{lz77, patch, FsError, Title};

/// the folder a title's mods go in.
pub fn dir(data_dir: &Path, program_id: u64) -> PathBuf {
    let mods = data_dir.join("mods");
    let upper = mods.join(format!("{program_id:016X}"));
    let lower = mods.join(format!("{program_id:016x}"));
    if !upper.exists() && lower.exists() { lower } else { upper }
}

/// the folder of a title's texture pack, in its mods folder, laid out as in
/// Citra's load/textures/<title id>.
pub fn textures(data_dir: &Path, program_id: u64) -> PathBuf {
    dir(data_dir, program_id).join("textures")
}

/// the files that change a title's code, each in the mod's folder or in its
/// exefs folder.
const CODE: [&str; 3] = ["code.bin", "code.ips", "code.bps"];

/// the extended header a mod gives in place of the title's, in its folder,
/// which a mod that makes the code longer needs.
const EXHEADER: &str = "exheader.bin";

/// The marker managed by RecompLauncher for one independently switchable mod.
const LAUNCHER_ENABLED: &str = ".recomplauncher-enabled";
const LAUNCHER_MANAGED: &str = ".recomp-managed-mod";

/// A CTGP-7 character pack installed in the guest SD card's MyStuff folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedChpack {
    pub filename: String,
    pub bytes: u64,
}

/// A public Mario Kart 7 submission from GameBanana.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameBananaMod {
    pub id: u64,
    pub name: String,
    pub author: String,
    pub category: String,
    /// True only when the GameBanana title or category explicitly identifies CTGP-7/Chpack.
    pub requires_ctgp7: bool,
    pub thumbnail_url: Option<String>,
    pub profile_url: String,
}

/// A category available in the Mario Kart 7 GameBanana hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameBananaCategory {
    pub id: u64,
    pub name: String,
    pub count: usize,
}

/// A page of GameBanana submissions and the category's reported record count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameBananaModFeed {
    pub items: Vec<GameBananaMod>,
    pub total_count: usize,
    pub per_page: usize,
    pub page: usize,
}

/// What kind of content an online GameBanana install placed in the game.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameBananaInstallKind {
    LayeredFs,
    CharacterPacks,
}

/// Result of an online GameBanana install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameBananaInstallReport {
    pub kind: GameBananaInstallKind,
    pub installed: Vec<String>,
}

/// Where CTGP-7 reads character packs from the guest SD card.
pub fn ctgp_chpack_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("user").join("sdmc").join("CTGP-7").join("MyStuff").join("Characters")
}

/// Whether the CTGP-7 plugin is present at one of the paths the runtime searches.
pub fn ctgp_plugin_available(data_dir: &Path) -> bool {
    [
        data_dir.join("user").join("sdmc").join("CTGP-7").join("resources").join("CTGP-7.3gx"),
        data_dir.join("CTGP-7").join("resources").join("CTGP-7.3gx"),
    ].iter().any(|path| path.is_file())
}

/// The guest SD-card folder that holds CTGP-7's complete resources.
pub fn ctgp_resource_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("user").join("sdmc").join("CTGP-7")
}

/// Installs the player's complete CTGP-7 folder or ZIP into the guest SD card,
/// merging over existing files so installed character packs are kept. Returns
/// the installed CTGP-7 folder.
pub fn install_ctgp_plugin_files(data_dir: &Path, source: &Path) -> Result<PathBuf, String> {
    let metadata = std::fs::metadata(source)
        .map_err(|error| format!("Could not read the selected CTGP-7 files: {error}"))?;
    if metadata.is_dir() {
        let root = ctgp_folder_in(source)?;
        let destination = ctgp_resource_dir(data_dir);
        if same_dir(&root, &destination) {
            return Ok(destination);
        }
        let mut files = 0usize;
        let mut bytes = 0u64;
        copy_tree_merged(&root, &destination, 0, &mut files, &mut bytes)
            .map_err(|error| format!("Could not copy the CTGP-7 folder: {error}"))?;
        if !destination.join("resources").join("CTGP-7.3gx").is_file() {
            return Err("The CTGP-7 folder did not include resources/CTGP-7.3gx after copying.".into());
        }
        log::info!("installed CTGP-7 files ({files} files, {bytes} bytes) into {}", destination.display());
        return Ok(destination);
    }
    let extension = source.extension().and_then(|value| value.to_str()).unwrap_or_default();
    if !extension.eq_ignore_ascii_case("zip") {
        return Err("Choose the complete extracted CTGP-7 folder or its ZIP archive, not only a single file.".into());
    }
    let destination = ctgp_resource_dir(data_dir);
    let staging = destination.with_file_name(format!(
        ".ctgp-7-install-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |time| time.as_nanos())
    ));
    let _ = std::fs::remove_dir_all(&staging);
    let result = (|| -> Result<(usize, u64), String> {
        let file = std::fs::File::open(source)
            .map_err(|error| format!("Could not open the CTGP-7 ZIP: {error}"))?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|error| format!("That file is not a readable ZIP archive: {error}"))?;
        if archive.len() == 0 || archive.len() > 100_000 {
            return Err("The CTGP-7 ZIP must contain between 1 and 100,000 entries.".into());
        }
        let mut prefix: Option<Vec<String>> = None;
        for index in 0..archive.len() {
            let entry = archive.by_index(index).map_err(|error| format!("Could not read ZIP entry {index}: {error}"))?;
            let Some(relative) = entry.enclosed_name() else { continue };
            let parts: Vec<String> = relative.components().filter_map(|part| match part {
                std::path::Component::Normal(value) => value.to_str().map(str::to_owned),
                _ => None,
            }).collect();
            if parts.len() >= 2
                && parts.last().is_some_and(|name| name.eq_ignore_ascii_case("CTGP-7.3gx"))
                && parts[parts.len() - 2].eq_ignore_ascii_case("resources")
            {
                let root_len = parts.len() - 2;
                let candidate = parts[..root_len].to_vec();
                match &prefix {
                    Some(existing) if existing != &candidate => {
                        return Err("The CTGP-7 ZIP contains more than one CTGP-7 plugin folder. Extract the ZIP and choose the complete CTGP-7 folder instead.".into());
                    }
                    None => prefix = Some(candidate),
                    _ => {}
                }
            }
        }
        let prefix = prefix.ok_or_else(|| "The ZIP does not contain CTGP-7/resources/CTGP-7.3gx. Choose the complete CTGP-7 ZIP.".to_owned())?;
        std::fs::create_dir_all(&staging).map_err(|error| format!("Could not create a staging folder: {error}"))?;
        let mut files = 0usize;
        let mut bytes = 0u64;
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).map_err(|error| format!("Could not read ZIP entry {index}: {error}"))?;
            let Some(relative) = entry.enclosed_name() else { continue };
            let parts: Vec<String> = relative.components().filter_map(|part| match part {
                std::path::Component::Normal(value) => value.to_str().map(str::to_owned),
                _ => None,
            }).collect();
            if parts.len() <= prefix.len() || !parts[..prefix.len()].iter().zip(&prefix).all(|(a, b)| a == b) {
                continue;
            }
            if entry.unix_mode().is_some_and(|mode| mode & 0o170000 == 0o120000) {
                continue;
            }
            let target = staging.join(parts[prefix.len()..].iter().collect::<PathBuf>());
            if entry.is_dir() {
                std::fs::create_dir_all(&target).map_err(|error| format!("Could not create {}: {error}", target.display()))?;
                continue;
            }
            if !entry.is_file() {
                continue;
            }
            files += 1;
            if files > 100_000 {
                return Err("The CTGP-7 ZIP contains too many files.".into());
            }
            bytes = bytes.saturating_add(entry.size());
            if bytes > 8 * 1024 * 1024 * 1024 {
                return Err("The CTGP-7 ZIP expands to more than the 8 GiB install limit.".into());
            }
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|error| format!("Could not create {}: {error}", parent.display()))?;
            }
            let mut output = std::fs::File::create(&target)
                .map_err(|error| format!("Could not extract {}: {error}", target.display()))?;
            std::io::copy(&mut entry, &mut output)
                .map_err(|error| format!("Could not extract {}: {error}", target.display()))?;
        }
        if !staging.join("resources").join("CTGP-7.3gx").is_file() {
            return Err("The CTGP-7 ZIP did not include resources/CTGP-7.3gx.".into());
        }
        let mut merged_files = 0usize;
        let mut merged_bytes = 0u64;
        copy_tree_merged(&staging, &destination, 0, &mut merged_files, &mut merged_bytes)
            .map_err(|error| format!("Could not install the extracted CTGP-7 files: {error}"))?;
        Ok((merged_files, merged_bytes))
    })();
    let _ = std::fs::remove_dir_all(&staging);
    let (files, bytes) = result?;
    log::info!("installed CTGP-7 files from ZIP ({files} files, {bytes} bytes) into {}", destination.display());
    Ok(destination)
}

const CTGP_MAX_FILES: usize = 100_000;
const CTGP_MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const CTGP_MAX_DEPTH: usize = 24;

fn ctgp_folder_in(source: &Path) -> Result<PathBuf, String> {
    if source.join("resources").join("CTGP-7.3gx").is_file() {
        return Ok(source.to_path_buf());
    }
    if source.join("CTGP-7").join("resources").join("CTGP-7.3gx").is_file() {
        return Ok(source.join("CTGP-7"));
    }
    if source.file_name().is_some_and(|name| name.eq_ignore_ascii_case("resources"))
        && source.join("CTGP-7.3gx").is_file()
    {
        if let Some(parent) = source.parent() {
            return Ok(parent.to_path_buf());
        }
    }
    Err("The selected folder does not contain resources/CTGP-7.3gx. Choose the complete extracted CTGP-7 folder (or a folder containing CTGP-7/resources/CTGP-7.3gx).".into())
}

fn same_dir(left: &Path, right: &Path) -> bool {
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

fn copy_tree_merged(from: &Path, to: &Path, depth: usize, files: &mut usize, bytes: &mut u64) -> Result<(), String> {
    if depth > CTGP_MAX_DEPTH {
        return Err("The CTGP-7 folder is nested too deeply.".into());
    }
    std::fs::create_dir_all(to).map_err(|error| format!("Could not create {}: {error}", to.display()))?;
    for entry in std::fs::read_dir(from).map_err(|error| format!("Could not read {}: {error}", from.display()))? {
        let entry = entry.map_err(|error| format!("Could not read {}: {error}", from.display()))?;
        let metadata = std::fs::symlink_metadata(entry.path())
            .map_err(|error| format!("Could not inspect {}: {error}", entry.path().display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        let target = to.join(entry.file_name());
        if metadata.is_dir() {
            copy_tree_merged(&entry.path(), &target, depth + 1, files, bytes)?;
        } else if metadata.is_file() {
            *files += 1;
            if *files > CTGP_MAX_FILES {
                return Err("The CTGP-7 folder contains more than 100,000 files.".into());
            }
            *bytes = bytes.saturating_add(metadata.len());
            if *bytes > CTGP_MAX_BYTES {
                return Err("The CTGP-7 folder is larger than the 8 GiB install limit.".into());
            }
            std::fs::copy(entry.path(), &target)
                .map_err(|error| format!("Could not copy {}: {error}", target.display()))?;
        }
    }
    Ok(())
}

/// Count unmarked LayeredFS packages that the user placed in the title-ID folder.
/// The legacy title-ID root itself is one package; child folders are counted separately.
pub fn unmanaged_mod_count(data_dir: &Path, program_id: u64) -> usize {
    let root = dir(data_dir, program_id);
    let mut count = if has_mod_contents(&root) { 1 } else { 0 };
    let Ok(entries) = std::fs::read_dir(&root) else { return count };
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        if name.to_str().is_some_and(|name| name.starts_with('.'))
            || path.join(LAUNCHER_MANAGED).is_file()
            || path.join(LAUNCHER_ENABLED).is_file()
        {
            continue;
        }
        if has_mod_contents(&path) {
            count += 1;
        }
    }
    count
}

const CHPACK_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const CHPACK_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const CHPACK_MAX_FILES: usize = 64;
const CHPACK_MAX_ARCHIVE_ENTRIES: usize = 20_000;

/// Keep only a single, portable .chpack filename; directory components are never accepted.
fn safe_chpack_name(name: &str) -> Option<String> {
    let path = Path::new(name);
    let extension = path.extension()?.to_str()?;
    if !extension.eq_ignore_ascii_case("chpack") {
        return None;
    }
    let stem = path.file_stem()?.to_str()?;
    let clean: String = stem.chars()
        .map(|ch| if ch.is_alphanumeric() || " -_.()[]".contains(ch) { ch } else { '_' })
        .take(120)
        .collect();
    let clean = clean.trim_matches(|ch: char| ch == '.' || ch == ' ').to_owned();
    if clean.is_empty() {
        return None;
    }
    let filename = format!("{clean}.chpack");
    safe_folder_name(&filename)?;
    Some(filename)
}

/// List regular .chpack files. Symlinks and non-pack files are deliberately ignored.
pub fn managed_chpacks(data_dir: &Path) -> Vec<ManagedChpack> {
    let Ok(entries) = std::fs::read_dir(ctgp_chpack_dir(data_dir)) else { return Vec::new() };
    let mut result: Vec<ManagedChpack> = entries.flatten().filter_map(|entry| {
        if !entry.file_type().ok()?.is_file() {
            return None;
        }
        let filename = entry.file_name().into_string().ok()?;
        let filename = safe_chpack_name(&filename)?;
        let bytes = entry.metadata().ok()?.len();
        Some(ManagedChpack { filename, bytes })
    }).collect();
    result.sort_by(|left, right| left.filename.to_lowercase().cmp(&right.filename.to_lowercase()));
    result
}

const GAMEBANANA_INSTALLS_MANIFEST: &str = "ctgp-gamebanana-installs.json";

/// Return GameBanana submissions whose installed files or managed folders still exist.
/// Old 1.1.2 character-only manifests (plain filename arrays) remain supported.
pub fn installed_gamebanana_mod_ids(data_dir: &Path, program_id: u64) -> Vec<u64> {
    let manifest_path = data_dir.join(GAMEBANANA_INSTALLS_MANIFEST);
    let Ok(bytes) = std::fs::read(manifest_path) else { return Vec::new() };
    let Ok(manifest) = serde_json::from_slice::<serde_json::Value>(&bytes) else { return Vec::new() };
    let Some(entries) = manifest.as_object() else { return Vec::new() };
    let character_dir = ctgp_chpack_dir(data_dir);
    let local_mods = managed_mods(data_dir, program_id);
    let mut installed = entries.iter().filter_map(|(raw_id, value)| {
        let id = raw_id.parse::<u64>().ok().filter(|id| *id > 0)?;
        let (kind, names) = if let Some(array) = value.as_array() {
            ("CharacterPacks", array)
        } else {
            (value.get("kind")?.as_str()?, value.get("entries")?.as_array()?)
        };
        if names.is_empty() {
            return None;
        }
        let complete = match kind {
            "CharacterPacks" => names.iter().all(|entry| {
                let Some(filename) = entry.as_str().and_then(safe_chpack_name) else { return false };
                std::fs::symlink_metadata(character_dir.join(filename))
                    .is_ok_and(|metadata| metadata.file_type().is_file())
            }),
            "LayeredFs" => names.iter().all(|entry| {
                let Some(folder) = entry.as_str() else { return false };
                local_mods.iter().any(|managed| managed.folder == folder)
            }),
            _ => false,
        };
        complete.then_some(id)
    }).collect::<Vec<_>>();
    installed.sort_unstable();
    installed
}

/// Persist the exact files installed for a GameBanana submission.
fn record_gamebanana_chpack_install(data_dir: &Path, mod_id: u64, files: &[String]) -> Result<(), String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|error| format!("Could not create the application data folder for GameBanana install state: {error}"))?;
    let path = data_dir.join(GAMEBANANA_INSTALLS_MANIFEST);
    let mut manifest = if path.exists() {
        let bytes = std::fs::read(&path)
            .map_err(|error| format!("Could not read the GameBanana install-state file: {error}"))?;
        serde_json::from_slice::<serde_json::Value>(&bytes)
            .map_err(|error| format!("The GameBanana install-state file is invalid JSON: {error}"))?
    } else {
        serde_json::json!({})
    };
    let object = manifest.as_object_mut()
        .ok_or_else(|| "The GameBanana install-state file must contain a JSON object.".to_owned())?;
    object.insert(mod_id.to_string(), serde_json::json!({
        "kind": "CharacterPacks",
        "entries": files,
    }));

    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos());
    let temporary = data_dir.join(format!(".ctgp-gamebanana-installs-{}-{stamp}.tmp", std::process::id()));
    let backup = data_dir.join(format!(".ctgp-gamebanana-installs-{}-{stamp}.bak", std::process::id()));
    let bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| format!("Could not encode GameBanana install state: {error}"))?;
    std::fs::write(&temporary, bytes)
        .map_err(|error| format!("Could not write GameBanana install state: {error}"))?;

    if path.exists() {
        if let Err(error) = std::fs::rename(&path, &backup) {
            let _ = std::fs::remove_file(&temporary);
            return Err(format!("Could not preserve the previous GameBanana install state: {error}"));
        }
        if let Err(error) = std::fs::rename(&temporary, &path) {
            let _ = std::fs::rename(&backup, &path);
            let _ = std::fs::remove_file(&temporary);
            return Err(format!("Could not replace GameBanana install state: {error}"));
        }
        let _ = std::fs::remove_file(backup);
    } else if let Err(error) = std::fs::rename(&temporary, &path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(format!("Could not finish writing GameBanana install state: {error}"));
    }
    Ok(())
}

/// Find the previous LayeredFS folder recorded for this GameBanana submission.
fn existing_gamebanana_layeredfs_folder(data_dir: &Path, mod_id: u64) -> Option<String> {
    let bytes = std::fs::read(data_dir.join(GAMEBANANA_INSTALLS_MANIFEST)).ok()?;
    let manifest = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    let entry = manifest.get(mod_id.to_string())?;
    if entry.get("kind")?.as_str()? != "LayeredFs" {
        return None;
    }
    let folder = entry.get("entries")?.as_array()?.first()?.as_str()?;
    safe_folder_name(folder).map(str::to_owned)
}

/// Persist the LayeredFS folder installed for a GameBanana submission.
fn record_gamebanana_layeredfs_install(data_dir: &Path, mod_id: u64, folder: &str) -> Result<(), String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|error| format!("Could not create the application data folder for GameBanana install state: {error}"))?;
    let path = data_dir.join(GAMEBANANA_INSTALLS_MANIFEST);
    let mut manifest = if path.exists() {
        let bytes = std::fs::read(&path)
            .map_err(|error| format!("Could not read the GameBanana install-state file: {error}"))?;
        serde_json::from_slice::<serde_json::Value>(&bytes)
            .map_err(|error| format!("The GameBanana install-state file is invalid JSON: {error}"))?
    } else {
        serde_json::json!({})
    };
    let object = manifest.as_object_mut()
        .ok_or_else(|| "The GameBanana install-state file must contain a JSON object.".to_owned())?;
    object.insert(mod_id.to_string(), serde_json::json!({
        "kind": "LayeredFs",
        "entries": [folder],
    }));
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos());
    let temporary = data_dir.join(format!(".ctgp-gamebanana-installs-{}-{stamp}.tmp", std::process::id()));
    let backup = data_dir.join(format!(".ctgp-gamebanana-installs-{}-{stamp}.bak", std::process::id()));
    let bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| format!("Could not encode GameBanana install state: {error}"))?;
    std::fs::write(&temporary, bytes)
        .map_err(|error| format!("Could not write GameBanana install state: {error}"))?;
    if path.exists() {
        if let Err(error) = std::fs::rename(&path, &backup) {
            let _ = std::fs::remove_file(&temporary);
            return Err(format!("Could not preserve the previous GameBanana install state: {error}"));
        }
        if let Err(error) = std::fs::rename(&temporary, &path) {
            let _ = std::fs::rename(&backup, &path);
            let _ = std::fs::remove_file(&temporary);
            return Err(format!("Could not replace GameBanana install state: {error}"));
        }
        let _ = std::fs::remove_file(backup);
    } else if let Err(error) = std::fs::rename(&temporary, &path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(format!("Could not finish writing GameBanana install state: {error}"));
    }
    Ok(())
}

/// Install one .chpack file or every .chpack found in a ZIP from a user-selected source.
pub fn install_ctgp_chpacks(data_dir: &Path, source: &Path) -> Result<Vec<String>, String> {
    install_ctgp_chpacks_inner(data_dir, source, false)
}

/// Update downloaded character packs, replacing only files with the same filename.
/// Existing files are backed up inside the staging folder and restored on failure.
fn install_ctgp_chpacks_inner(data_dir: &Path, source: &Path, replace_existing: bool) -> Result<Vec<String>, String> {
    let extension = source.extension().and_then(|value| value.to_str()).unwrap_or_default();
    if !extension.eq_ignore_ascii_case("chpack") && !extension.eq_ignore_ascii_case("zip") {
        return Err("Choose a .chpack file or a ZIP archive containing .chpack files.".into());
    }
    let directory = ctgp_chpack_dir(data_dir);
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("Could not create CTGP-7's MyStuff/Characters folder: {error}"))?;
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos());
    let staging = directory.join(format!(".chpack-install-{}-{stamp}", std::process::id()));
    std::fs::create_dir(&staging)
        .map_err(|error| format!("Could not create a temporary character-pack folder: {error}"))?;

    let staged = (|| -> Result<Vec<String>, String> {
        let mut names = Vec::new();
        let mut total_bytes = 0u64;
        if extension.eq_ignore_ascii_case("chpack") {
            let name = source.file_name().and_then(|value| value.to_str())
                .and_then(safe_chpack_name)
                .ok_or_else(|| "The selected file does not have a safe .chpack filename.".to_owned())?;
            let metadata = std::fs::metadata(source)
                .map_err(|error| format!("Could not inspect the selected character pack: {error}"))?;
            if !metadata.is_file() || metadata.len() == 0 || metadata.len() > CHPACK_MAX_FILE_BYTES {
                return Err("A character pack must be a non-empty regular file no larger than 64 MiB.".into());
            }
            let mut input = std::fs::File::open(source)
                .map_err(|error| format!("Could not open the selected character pack: {error}"))?;
            let mut output = std::fs::OpenOptions::new().write(true).create_new(true)
                .open(staging.join(&name))
                .map_err(|error| format!("Could not stage {name}: {error}"))?;
            let copied = std::io::copy(&mut input.by_ref().take(CHPACK_MAX_FILE_BYTES + 1), &mut output)
                .map_err(|error| format!("Could not copy {name}: {error}"))?;
            if copied != metadata.len() {
                return Err("The selected character pack changed or exceeded the 64 MiB install limit while copying.".into());
            }
            names.push(name);
        } else {
            let file = std::fs::File::open(source)
                .map_err(|error| format!("Could not open the character-pack ZIP: {error}"))?;
            let mut archive = zip::ZipArchive::new(file)
                .map_err(|error| format!("That file is not a readable ZIP archive: {error}"))?;
            if archive.len() == 0 || archive.len() > CHPACK_MAX_ARCHIVE_ENTRIES {
                return Err("The ZIP must contain between 1 and 20,000 entries.".into());
            }
            for index in 0..archive.len() {
                let mut entry = archive.by_index(index)
                    .map_err(|error| format!("Could not read ZIP entry {index}: {error}"))?;
                if !entry.is_file() {
                    continue;
                }
                let Some(relative) = entry.enclosed_name() else { continue };
                let Some(raw_name) = relative.file_name().and_then(|value| value.to_str()) else { continue };
                if !raw_name.to_ascii_lowercase().ends_with(".chpack") {
                    continue;
                }
                let name = safe_chpack_name(raw_name)
                    .ok_or_else(|| format!("The archive contains an unsafe character-pack filename: {raw_name}"))?;
                let expected = entry.size();
                if expected == 0 || expected > CHPACK_MAX_FILE_BYTES {
                    return Err(format!("{name} must be non-empty and no larger than 64 MiB."));
                }
                if names.len() >= CHPACK_MAX_FILES {
                    return Err("The ZIP contains more than 64 character packs.".into());
                }
                total_bytes = total_bytes.checked_add(expected)
                    .ok_or_else(|| "The archive's total character-pack size overflowed.".to_owned())?;
                if total_bytes > CHPACK_MAX_TOTAL_BYTES {
                    return Err("The ZIP contains more than 256 MiB of character packs.".into());
                }
                let target = staging.join(&name);
                let mut output = std::fs::OpenOptions::new().write(true).create_new(true)
                    .open(&target)
                    .map_err(|_| format!("The archive contains duplicate character-pack filename {name}."))?;
                let copied = std::io::copy(&mut entry.by_ref().take(CHPACK_MAX_FILE_BYTES + 1), &mut output)
                    .map_err(|error| format!("Could not extract {name}: {error}"))?;
                if copied != expected || copied > CHPACK_MAX_FILE_BYTES {
                    return Err(format!("{name} did not extract to its declared size."));
                }
                names.push(name);
            }
            if names.is_empty() {
                return Err("The ZIP contains no .chpack files.".into());
            }
        }
        Ok(names)
    })();

    let names = match staged {
        Ok(names) => names,
        Err(error) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(error);
        }
    };

    let mut backups = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let destination = directory.join(name);
        match std::fs::symlink_metadata(&destination) {
            Ok(metadata) if metadata.file_type().is_file() && replace_existing => {
                let backup = staging.join(format!(".backup-{index}"));
                if let Err(error) = std::fs::rename(&destination, &backup) {
                    for (original, saved) in backups.iter().rev() {
                        let _ = std::fs::rename(saved, original);
                    }
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err(format!("Could not back up the existing {name}: {error}"));
                }
                backups.push((destination, backup));
            }
            Ok(metadata) if metadata.file_type().is_file() => {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(format!("{name} is already installed. Remove it before importing another copy."));
            }
            Ok(_) => {
                for (original, saved) in backups.iter().rev() {
                    let _ = std::fs::rename(saved, original);
                }
                let _ = std::fs::remove_dir_all(&staging);
                return Err(format!("{name} exists but is not a regular character-pack file."));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                for (original, saved) in backups.iter().rev() {
                    let _ = std::fs::rename(saved, original);
                }
                let _ = std::fs::remove_dir_all(&staging);
                return Err(format!("Could not inspect existing {name}: {error}"));
            }
        }
    }

    let mut installed = Vec::new();
    for name in &names {
        if let Err(error) = std::fs::rename(staging.join(name), directory.join(name)) {
            for previous in &installed {
                let _ = std::fs::remove_file(directory.join(previous));
            }
            for (original, saved) in backups.iter().rev() {
                let _ = std::fs::rename(saved, original);
            }
            let _ = std::fs::remove_dir_all(&staging);
            return Err(format!("Could not install {name}: {error}"));
        }
        installed.push(name.clone());
    }
    let _ = std::fs::remove_dir_all(&staging);
    log::info!("installed or updated {} CTGP-7 character pack(s): {}", installed.len(), installed.join(", "));
    Ok(installed)
}


/// The Mario Kart 7 game entry on GameBanana.
const GAMEBANANA_GAME_ID: &str = "5955";
const GAMEBANANA_INDEX: &str = "https://gamebanana.com/apiv11/Mod/Index";
const GAMEBANANA_CATEGORIES: &str = "https://gamebanana.com/apiv11/Util/ModCategory/NestedStructure";
const GAMEBANANA_SEARCH: &str = "https://gamebanana.com/apiv11/Util/Search/Results";
const GAMEBANANA_CORE_DATA: &str = "https://api.gamebanana.com/Core/Item/Data";
const GAMEBANANA_DOWNLOAD: &str = "https://gamebanana.com/dl/";
const GAMEBANANA_RESPONSE_LIMIT: u64 = 8 * 1024 * 1024;
const GAMEBANANA_THUMBNAIL_LIMIT: u64 = 4 * 1024 * 1024;
const GAMEBANANA_MOD_DOWNLOAD_LIMIT: u64 = 1024 * 1024 * 1024;

/// Walk GameBanana's nested category tree, preserving the path for every child.
fn collect_gamebanana_category_tree(value: &serde_json::Value, parent: &str, output: &mut Vec<GameBananaCategory>) {
    match value {
        serde_json::Value::Array(values) => {
            for value in values {
                collect_gamebanana_category_tree(value, parent, output);
            }
        }
        serde_json::Value::Object(object) => {
            let id = object.get("_idRow").and_then(serde_json::Value::as_u64).filter(|id| *id > 0);
            let name = object.get("_sName").and_then(serde_json::Value::as_str)
                .map(str::trim).filter(|name| !name.is_empty());
            if let (Some(id), Some(name)) = (id, name) {
                let path = if parent.is_empty() {
                    name.to_owned()
                } else {
                    format!("{parent} / {name}")
                };
                let count = object.get("_nItemCount")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                output.push(GameBananaCategory { id, name: path.clone(), count });
                if let Some(children) = object.get("_aChildren") {
                    collect_gamebanana_category_tree(children, &path, output);
                }
            } else {
                // The API wraps the tree in a root object. Find its category
                // children without assuming whether they arrive as an array
                // or a keyed object.
                for child in object.values() {
                    collect_gamebanana_category_tree(child, parent, output);
                }
            }
        }
        _ => {}
    }
}

/// Fetch the live hierarchical category tree for the full Mario Kart 7 hub.
pub fn gamebanana_mod_categories() -> Result<Vec<GameBananaCategory>, String> {
    let client = reqwest::blocking::Client::builder()
        .user_agent("MarioKart7Recomp/1.1.4 (GameBanana mod browser)")
        .timeout(std::time::Duration::from_secs(25))
        .build()
        .map_err(|error| format!("Could not initialize GameBanana networking: {error}"))?;
    let url = format!("{GAMEBANANA_CATEGORIES}?_idGameRow={GAMEBANANA_GAME_ID}");
    let value = gamebanana_json(client.get(url))?;
    let mut categories = Vec::new();
    collect_gamebanana_category_tree(&value, "", &mut categories);
    categories.sort_by(|left, right| left.name.to_lowercase().cmp(&right.name.to_lowercase()));
    categories.dedup_by_key(|category| category.id);
    if categories.is_empty() {
        return Err("GameBanana returned no Mario Kart 7 categories.".into());
    }
    Ok(categories)
}

/// Download a thumbnail from GameBanana's own HTTPS image hosts.
pub fn fetch_gamebanana_thumbnail(url: &str) -> Result<Vec<u8>, String> {
    let host = url.strip_prefix("https://")
        .and_then(|value| value.split('/').next())
        .unwrap_or_default()
        .split(':').next().unwrap_or_default();
    if !(host == "gamebanana.com" || host.ends_with(".gamebanana.com")) {
        return Err("The GameBanana thumbnail URL is not hosted by GameBanana.".into());
    }
    let client = reqwest::blocking::Client::builder()
        .user_agent("MarioKart7Recomp/1.1.4 (GameBanana thumbnails)")
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|error| format!("Could not initialize thumbnail networking: {error}"))?;
    let mut response = client.get(url).send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|error| format!("Could not download the GameBanana thumbnail: {error}"))?;
    if response.content_length().is_some_and(|length| length > GAMEBANANA_THUMBNAIL_LIMIT) {
        return Err("The GameBanana thumbnail is larger than 4 MiB.".into());
    }
    let mut bytes = Vec::new();
    response.by_ref().take(GAMEBANANA_THUMBNAIL_LIMIT + 1).read_to_end(&mut bytes)
        .map_err(|error| format!("Could not read the GameBanana thumbnail: {error}"))?;
    if bytes.is_empty() || bytes.len() as u64 > GAMEBANANA_THUMBNAIL_LIMIT {
        return Err("The GameBanana thumbnail is empty or larger than 4 MiB.".into());
    }
    Ok(bytes)
}

/// Whether GameBanana explicitly marks a listing as CTGP-7/Chpack-specific.
fn gamebanana_category_requires_ctgp7(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Array(values) => values.iter().any(gamebanana_category_requires_ctgp7),
        serde_json::Value::Object(object) => {
            let marked = object.get("_sName")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|name| {
                    let name = name.trim().to_ascii_lowercase();
                    name.contains("chpack") || name.contains("ctgp-7") || name.contains("ctgp7")
                        || name.contains("character packs")
                });
            marked || object.values().any(gamebanana_category_requires_ctgp7)
        }
        _ => false,
    }
}

fn gamebanana_mod_requires_ctgp7(name: &str, record: &serde_json::Value) -> bool {
    let name = name.to_ascii_lowercase();
    let title_marked = ["ctgp-7", "ctgp7", "chpack"].iter().any(|marker| name.contains(marker));
    ["_aSubCategory", "_aCategory", "_aRootCategory"].iter().any(|key| {
        record.get(*key).is_some_and(gamebanana_category_requires_ctgp7)
    }) || title_marked
}

/// Browse or search every public Mod submission for Mario Kart 7.
/// Category filtering is optional; with no category selected this is the full game hub.
pub fn search_gamebanana_mods(query: &str, category: Option<u64>, page: usize) -> Result<GameBananaModFeed, String> {
    let page = page.clamp(1, 200);
    let client = reqwest::blocking::Client::builder()
        .user_agent("MarioKart7Recomp/1.1.4 (GameBanana mod browser)")
        .timeout(std::time::Duration::from_secs(25))
        .build()
        .map_err(|error| format!("Could not initialize GameBanana networking: {error}"))?;

    let page_text = page.to_string();
    let per_page = "50";
    let game_id = GAMEBANANA_GAME_ID;
    let mut request = if query.trim().is_empty() {
        client.get(GAMEBANANA_INDEX)
            .query(&[("_aFilters[Generic_Game]", game_id), ("_nPage", page_text.as_str()), ("_nPerpage", per_page), ("_sSort", "Generic_Newest")])
    } else {
        client.get(GAMEBANANA_SEARCH)
            .query(&[("_sModelName", "Mod"), ("_sSearchString", query.trim()), ("_idGameRow", game_id), ("_nPage", page_text.as_str()), ("_nPerpage", per_page)])
    };
    if let Some(category) = category {
        let category = category.to_string();
        request = request.query(&[("_aFilters[Generic_Category]", category.as_str())]);
    }

    let value = gamebanana_json(request)?;
    let metadata = value.get("_aMetadata");
    let total_count = metadata
        .and_then(|meta| meta.get("_nRecordCount"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as usize;
    // GameBanana's live search endpoint currently forces 15 results per page,
    // even when _nPerpage=50 is supplied. Browse/Index uses the requested 50.
    let per_page = metadata
        .and_then(|meta| meta.get("_nPerpage"))
        .and_then(serde_json::Value::as_u64)
        .map(|value| value as usize)
        .filter(|value| *value > 0)
        .unwrap_or(if query.trim().is_empty() { 50 } else { 15 });
    let records = value.get("_aRecords")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "GameBanana returned an unexpected Mario Kart 7 mod feed.".to_owned())?;
    let mut items = Vec::new();
    for record in records {
        if record.get("_sInitialVisibility").and_then(serde_json::Value::as_str)
            .is_some_and(|visibility| visibility != "show")
        {
            continue;
        }
        let Some(id) = record.get("_idRow").and_then(serde_json::Value::as_u64).filter(|id| *id > 0) else {
            continue;
        };
        let name = record.get("_sName").and_then(serde_json::Value::as_str)
            .unwrap_or("Unnamed Mario Kart 7 mod").trim().to_owned();
        let author = record.get("_aSubmitter")
            .and_then(|user| user.get("_sName"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Unknown creator").to_owned();
        let category_name = record.get("_aSubCategory")
            .and_then(|category| category.get("_sName"))
            .or_else(|| record.get("_aCategory").and_then(|category| category.get("_sName")))
            .or_else(|| record.get("_aRootCategory").and_then(|category| category.get("_sName")))
            .or_else(|| record.get("_sCategory"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Mario Kart 7 mod")
            .to_owned();
        let profile_url = record.get("_sProfileUrl")
            .and_then(serde_json::Value::as_str)
            .filter(|url| url.starts_with("https://gamebanana.com/"))
            .map(str::to_owned)
            .unwrap_or_else(|| format!("https://gamebanana.com/mods/{id}"));
        let requires_ctgp7 = gamebanana_mod_requires_ctgp7(&name, record);
        let thumbnail_url = record.get("_aPreviewMedia")
            .and_then(|media| media.get("_aImages"))
            .and_then(serde_json::Value::as_array)
            .and_then(|images| images.first())
            .and_then(|image| {
                let base = image.get("_sBaseUrl")?.as_str()?;
                let file = image.get("_sFile220")
                    .or_else(|| image.get("_sFile100"))
                    .or_else(|| image.get("_sFile"))?.as_str()?;
                let url = format!("{}/{}", base.trim_end_matches('/'), file.trim_start_matches('/'));
                url.starts_with("https://").then_some(url)
            });
        items.push(GameBananaMod { id, name, author, category: category_name, requires_ctgp7, thumbnail_url, profile_url });
    }
    Ok(GameBananaModFeed { items, total_count, per_page, page })
}

fn gamebanana_json(request: reqwest::blocking::RequestBuilder) -> Result<serde_json::Value, String> {
    use std::io::Read;
    let mut response = request.send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|error| format!("GameBanana request failed: {error}"))?;
    let mut bytes = Vec::new();
    response.by_ref().take(GAMEBANANA_RESPONSE_LIMIT + 1).read_to_end(&mut bytes)
        .map_err(|error| format!("Could not read GameBanana's response: {error}"))?;
    if bytes.len() as u64 > GAMEBANANA_RESPONSE_LIMIT {
        return Err("GameBanana returned a response larger than 8 MiB.".into());
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("GameBanana returned invalid JSON: {error}"))
}

#[derive(Debug)]
struct GameBananaFile {
    id: u64,
    added: u64,
    name: String,
}

fn collect_gamebanana_files(value: &serde_json::Value, files: &mut Vec<GameBananaFile>) {
    match value {
        serde_json::Value::Object(object) => {
            if let (Some(id), Some(name)) = (
                object.get("_idRow").and_then(serde_json::Value::as_u64),
                object.get("_sFile").and_then(serde_json::Value::as_str),
            ) {
                if id > 0 {
                    files.push(GameBananaFile {
                        id,
                        added: object.get("_tsDateAdded").and_then(serde_json::Value::as_u64).unwrap_or(0),
                        name: name.to_owned(),
                    });
                }
            }
            for child in object.values() {
                collect_gamebanana_files(child, files);
            }
        }
        serde_json::Value::Array(array) => {
            for child in array {
                collect_gamebanana_files(child, files);
            }
        }
        _ => {}
    }
}

/// Download the newest supported GameBanana file for a submission, install
/// every .chpack in it, and replace older same-named packs transactionally.
/// Download and install a GameBanana submission into the appropriate MK7 mod location.
/// Character archives are placed in CTGP-7's Characters folder; LayeredFS archives
/// are installed as an independently switchable game mod.
pub fn download_install_gamebanana_mod(
    data_dir: &Path,
    program_id: u64,
    mod_id: u64,
) -> Result<GameBananaInstallReport, String> {
    let client = reqwest::blocking::Client::builder()
        .user_agent("MarioKart7Recomp/1.1.4 (GameBanana mod installer)")
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|error| format!("Could not initialize GameBanana networking: {error}"))?;
    let details_url = format!(
        "{GAMEBANANA_CORE_DATA}?itemtype%5B0%5D=Mod&itemid%5B0%5D={mod_id}&fields%5B0%5D=Files%28%29.aFiles%28%29&return_keys=1&format=json"
    );
    let details = gamebanana_json(client.get(details_url))?;
    let mut files = Vec::new();
    collect_gamebanana_files(&details, &mut files);
    files.sort_by(|left, right| right.added.cmp(&left.added));
    let file = files.into_iter().find(|file| {
        let extension = Path::new(&file.name).extension().and_then(|ext| ext.to_str()).unwrap_or("");
        extension.eq_ignore_ascii_case("zip") || extension.eq_ignore_ascii_case("chpack")
    }).ok_or_else(|| "This submission has no supported ZIP or .chpack upload. RAR/7z and standalone patch files are not supported by the in-app installer yet.".to_owned())?;

    let extension = Path::new(&file.name).extension().and_then(|ext| ext.to_str()).unwrap_or("").to_ascii_lowercase();
    let url = format!("{GAMEBANANA_DOWNLOAD}{}", file.id);
    let mut response = client.get(url).send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|error| format!("Could not download the GameBanana mod: {error}"))?;
    if response.content_length().is_some_and(|length| length > GAMEBANANA_MOD_DOWNLOAD_LIMIT) {
        return Err("The GameBanana download is larger than the 1 GiB safety limit.".into());
    }
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos());
    let temporary = std::env::temp_dir().join(format!("mk7-gamebanana-{mod_id}-{}-{stamp}.{extension}", std::process::id()));
    let download_result = (|| -> Result<(), String> {
        let mut output = std::fs::OpenOptions::new().write(true).create_new(true).open(&temporary)
            .map_err(|error| format!("Could not create a temporary GameBanana download: {error}"))?;
        let copied = std::io::copy(
            &mut response.by_ref().take(GAMEBANANA_MOD_DOWNLOAD_LIMIT + 1),
            &mut output,
        ).map_err(|error| format!("Could not save the GameBanana download: {error}"))?;
        if copied == 0 || copied > GAMEBANANA_MOD_DOWNLOAD_LIMIT {
            return Err("The GameBanana download is empty or larger than the 1 GiB safety limit.".into());
        }
        output.sync_all().map_err(|error| format!("Could not flush the GameBanana download: {error}"))
    })();
    if let Err(error) = download_result {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }

    let result = if extension == "chpack" {
        install_ctgp_chpacks_inner(data_dir, &temporary, true).map(|installed| {
            GameBananaInstallReport { kind: GameBananaInstallKind::CharacterPacks, installed }
        })
    } else {
        let contains_chpacks = (|| -> Result<bool, String> {
            let file = std::fs::File::open(&temporary)
                .map_err(|error| format!("Could not reopen the downloaded ZIP: {error}"))?;
            let mut archive = zip::ZipArchive::new(file)
                .map_err(|error| format!("The downloaded file is not a readable ZIP archive: {error}"))?;
            for index in 0..archive.len() {
                let entry = archive.by_index(index)
                    .map_err(|error| format!("Could not inspect downloaded ZIP entry {index}: {error}"))?;
                let entry_name = entry.name()
                    .map_err(|error| format!("Could not read downloaded ZIP entry name {index}: {error}"))?;
                if entry_name.to_ascii_lowercase().ends_with(".chpack") {
                    return Ok(true);
                }
            }
            Ok(false)
        })();
        match contains_chpacks {
            Ok(true) => install_ctgp_chpacks_inner(data_dir, &temporary, true).map(|installed| {
                GameBananaInstallReport { kind: GameBananaInstallKind::CharacterPacks, installed }
            }),
            Ok(false) => {
                let previous_folder = existing_gamebanana_layeredfs_folder(data_dir, mod_id);
                install_managed_mod_archive(data_dir, program_id, &temporary).map(|folder| {
                    let installed = vec![folder.clone()];
                    let report = GameBananaInstallReport { kind: GameBananaInstallKind::LayeredFs, installed };
                    if let Err(error) = record_gamebanana_layeredfs_install(data_dir, mod_id, &folder) {
                        let _ = remove_managed_mod(data_dir, program_id, &folder);
                        return Err(error);
                    }
                    if let Some(previous) = previous_folder.filter(|previous| previous != &folder) {
                        if let Err(error) = remove_managed_mod(data_dir, program_id, &previous) {
                            log::warn!("GameBanana update installed {folder}, but the previous folder {previous} could not be removed: {error}");
                        }
                    }
                    Ok(report)
                }).and_then(|result| result)
            },
            Err(error) => Err(error),
        }
    };
    let _ = std::fs::remove_file(&temporary);
    let report = result?;
    if report.kind == GameBananaInstallKind::CharacterPacks {
        record_gamebanana_chpack_install(data_dir, mod_id, &report.installed)?;
    }
    Ok(report)
}

/// Remove one character pack by its listed filename, never by an arbitrary path.
pub fn remove_ctgp_chpack(data_dir: &Path, filename: &str) -> Result<(), String> {
    let name = safe_chpack_name(filename).ok_or_else(|| "That character-pack filename is invalid.".to_owned())?;
    let path = ctgp_chpack_dir(data_dir).join(name);
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|error| format!("Could not find that installed character pack: {error}"))?;
    if !metadata.file_type().is_file() {
        return Err("That character pack is not a regular file.".into());
    }
    std::fs::remove_file(path).map_err(|error| format!("Could not remove the character pack: {error}"))
}

/// A mod the built-in library UI can switch independently of other mods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedMod {
    pub folder: String,
    pub enabled: bool,
}

fn find_directory_case_insensitive(parent: &Path, name: &str) -> Option<PathBuf> {
    let direct = parent.join(name);
    if direct.is_dir() {
        return Some(direct);
    }
    std::fs::read_dir(parent).ok()?.filter_map(Result::ok).find_map(|entry| {
        let matches = entry.file_name().to_str()
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(name));
        (matches && entry.file_type().ok()?.is_dir()).then(|| entry.path())
    })
}

fn find_file_case_insensitive(parent: &Path, name: &str) -> Option<PathBuf> {
    let direct = parent.join(name);
    if direct.is_file() {
        return Some(direct);
    }
    std::fs::read_dir(parent).ok()?.filter_map(Result::ok).find_map(|entry| {
        let matches = entry.file_name().to_str()
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(name));
        (matches && entry.file_type().ok()?.is_file()).then(|| entry.path())
    })
}

fn has_entries(path: &Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_some())
}

/// Whether one LayeredFS root contains files the runtime knows how to apply.
/// Luma ZIPs are commonly produced on Windows, so recognize RomFS/ExeFS casing too.
fn has_mod_contents(root: &Path) -> bool {
    ["romfs", "romfs_ext"].iter().any(|part| {
        find_directory_case_insensitive(root, part).is_some_and(|path| has_entries(&path))
    }) || CODE.iter().any(|name| find(root, name).is_some())
        || find(root, EXHEADER).is_some()
}

/// Windows reserves these device names even when followed by a file extension.
fn reserved_windows_folder(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches([' ', '.']).to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ["COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"]
            .contains(&stem.as_str())
}

/// The names that are safe as one folder under mods/<title ID>.
fn safe_folder_name(name: &str) -> Option<&str> {
    (!name.is_empty()
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && !name.ends_with(['.', ' '])
        && !reserved_windows_folder(name)
        && name.chars().all(|ch| ch.is_alphanumeric() || " -_.()[]".contains(ch)))
        .then_some(name)
}

fn managed_path(data_dir: &Path, program_id: u64, folder: &str) -> Option<PathBuf> {
    let folder = safe_folder_name(folder)?;
    Some(dir(data_dir, program_id).join(folder))
}

/// The independent LayeredFS packages known to the in-app mod manager.
pub fn managed_mods(data_dir: &Path, program_id: u64) -> Vec<ManagedMod> {
    let root = dir(data_dir, program_id);
    let Ok(entries) = std::fs::read_dir(root) else { return Vec::new() };
    let mut result: Vec<ManagedMod> = entries.flatten().filter_map(|entry| {
        if !entry.file_type().ok()?.is_dir() {
            return None;
        }
        let folder = entry.file_name().into_string().ok()?;
        safe_folder_name(&folder)?;
        let path = entry.path();
        let managed = path.join(LAUNCHER_MANAGED).is_file() || path.join(LAUNCHER_ENABLED).is_file();
        if !managed || !has_mod_contents(&path) {
            return None;
        }
        Some(ManagedMod { enabled: path.join(LAUNCHER_ENABLED).is_file(), folder })
    }).collect();
    result.sort_by(|left, right| left.folder.to_lowercase().cmp(&right.folder.to_lowercase()));
    result
}

/// Switch one managed package without deleting its files. It takes effect on the next game boot.
pub fn set_managed_mod_enabled(data_dir: &Path, program_id: u64, folder: &str, enabled: bool) -> Result<(), String> {
    let path = managed_path(data_dir, program_id, folder).ok_or_else(|| "That mod folder name is invalid.".to_owned())?;
    if !path.is_dir() || !has_mod_contents(&path) {
        return Err("That mod folder is missing or does not contain supported LayeredFS files.".into());
    }
    std::fs::write(path.join(LAUNCHER_MANAGED), b"managed").map_err(|error| error.to_string())?;
    let marker = path.join(LAUNCHER_ENABLED);
    if enabled {
        let temporary = path.join(".recomplauncher-enabled.part");
        std::fs::write(&temporary, b"enabled").map_err(|error| error.to_string())?;
        std::fs::rename(&temporary, &marker).map_err(|error| {
            let _ = std::fs::remove_file(&temporary);
            error.to_string()
        })?;
    } else if marker.exists() {
        std::fs::remove_file(marker).map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// Switch every launcher-managed package for a title on or off. Manual packages are untouched.
pub fn set_all_managed_mods_enabled(data_dir: &Path, program_id: u64, enabled: bool) -> Result<usize, String> {
    let packages = managed_mods(data_dir, program_id);
    let mut changed = 0;
    for package in packages.iter().filter(|package| package.enabled != enabled) {
        set_managed_mod_enabled(data_dir, program_id, &package.folder, enabled)
            .map_err(|error| format!("Could not {} {}: {error}", if enabled { "enable" } else { "disable" }, package.folder))?;
        changed += 1;
    }
    Ok(changed)
}

/// Install a ZIP containing exactly one LayeredFS package. Archives with several independent
/// package roots are rejected instead of silently selecting the wrong region or variant.
pub fn install_managed_mod_archive(data_dir: &Path, program_id: u64, archive_path: &Path) -> Result<String, String> {
    let file = std::fs::File::open(archive_path)
        .map_err(|error| format!("Could not open the ZIP archive: {error}"))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|error| format!("That file is not a readable ZIP archive: {error}"))?;
    if archive.len() == 0 || archive.len() > 100_000 {
        return Err("The ZIP must contain between 1 and 100,000 entries.".into());
    }

    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos());
    let unpacked = std::env::temp_dir().join(format!("mk7-mod-import-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&unpacked).map_err(|error| format!("Could not create a temporary extraction folder: {error}"))?;

    let extract_result = (|| -> Result<(), String> {
        let mut total_bytes = 0u64;
        let mut file_count = 0usize;
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index)
                .map_err(|error| format!("Could not read ZIP entry {index}: {error}"))?;
            let Some(relative) = entry.enclosed_name() else {
                continue;
            };
            if relative.components().count() > 16 {
                return Err("The ZIP contains a path nested too deeply.".into());
            }
            let target = unpacked.join(relative);
            if entry.is_dir() {
                std::fs::create_dir_all(&target).map_err(|error| error.to_string())?;
                continue;
            }
            if !entry.is_file() {
                continue;
            }
            file_count += 1;
            if file_count > 100_000 {
                return Err("The ZIP contains too many files.".into());
            }
            total_bytes = total_bytes.saturating_add(entry.size());
            if total_bytes > 8 * 1024 * 1024 * 1024 {
                return Err("The ZIP expands to more than the 8 GiB install limit.".into());
            }
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
            }
            let mut output = std::fs::File::create(&target).map_err(|error| error.to_string())?;
            std::io::copy(&mut entry, &mut output).map_err(|error| error.to_string())?;
        }
        Ok(())
    })();
    if let Err(error) = extract_result {
        let _ = std::fs::remove_dir_all(&unpacked);
        return Err(error);
    }

    let mut roots = Vec::new();
    layeredfs_roots(&unpacked, 0, &mut roots);
    let result = if roots.len() == 1 {
        install_managed_mod(data_dir, program_id, &roots[0])
    } else if roots.len() > 1 {
        Err("This ZIP contains several mod folders. Extract it and install the specific mod folder you want.".into())
    } else {
        // Some custom-track uploads contain only a Course/ folder and expect
        // the user to place it under LayeredFS romfs/Course manually. Normalize
        // that common track-only layout into a complete, managed LayeredFS mod.
        let mut courses = Vec::new();
        course_roots(&unpacked, 0, &mut courses);
        if courses.len() == 1 {
            let normalized = unpacked.join(".mk7-course-normalized");
            let target = normalized.join("romfs").join("Course");
            let staged = (|| -> Result<(), String> {
                let mut files = 0usize;
                let mut bytes = 0u64;
                copy_managed_dir(&courses[0], &target, 0, &mut files, &mut bytes)
            })();
            match staged {
                Ok(()) => {
                    let name = archive_path.file_stem().and_then(|value| value.to_str())
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or("Custom Track");
                    install_managed_mod_named(data_dir, program_id, &normalized, Some(name))
                }
                Err(error) => Err(format!("The raw Course/ track folder could not be prepared as LayeredFS: {error}")),
            }
        } else if courses.len() > 1 {
            Err("This ZIP contains several separate Course/ folders but no LayeredFS romfs/ root. Package them together under one romfs/Course/ folder, or install one track at a time.".into())
        } else {
            // Other custom-track uploads ship the actual .szs file directly,
            // sometimes wrapped in a download-name folder. Put loose .szs
            // assets in romfs/Course/; duplicate renamed copies are ignored.
            let mut szs_files = Vec::new();
            szs_course_files(&unpacked, 0, &mut szs_files);
            if !szs_files.is_empty() {
                match prepare_szs_course_package(&unpacked, &szs_files) {
                    Ok(normalized) => {
                        let name = archive_path.file_stem().and_then(|value| value.to_str())
                            .filter(|value| !value.trim().is_empty())
                            .unwrap_or("Custom Track");
                        install_managed_mod_named(data_dir, program_id, &normalized, Some(name))
                    }
                    Err(error) => Err(error),
                }
            } else {
                Err("This ZIP contains no supported LayeredFS package. It needs files under romfs/ or romfs_ext/, exefs/code.bin/code.ips/code.bps/exheader.bin, a raw Course/ folder, or loose .szs course files. CTGP .chpack files and .3gx plugins use separate loaders.".into())
            }
        }
    };
    let _ = std::fs::remove_dir_all(&unpacked);
    result
}

/// Find the outermost LayeredFS roots in an extracted archive, not nested romfs subfolders.
fn layeredfs_roots(folder: &Path, depth: usize, roots: &mut Vec<PathBuf>) {
    if depth > 12 || roots.len() > 1 {
        return;
    }
    if has_mod_contents(folder) {
        roots.push(folder.to_path_buf());
        return;
    }
    let Ok(entries) = std::fs::read_dir(folder) else { return };
    let mut children: Vec<PathBuf> = entries.flatten()
        .filter_map(|entry| entry.file_type().ok().filter(|kind| kind.is_dir()).map(|_| entry.path()))
        .collect();
    children.sort();
    for child in children {
        layeredfs_roots(&child, depth + 1, roots);
        if roots.len() > 1 {
            return;
        }
    }
}

/// True only when a Course/ folder contains at least one regular file.
fn course_has_files(folder: &Path, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(folder) else { return false };
    entries.filter_map(Result::ok).any(|entry| {
        match entry.file_type() {
            Ok(kind) if kind.is_file() => true,
            Ok(kind) if kind.is_dir() => course_has_files(&entry.path(), depth + 1),
            _ => false,
        }
    })
}

/// Find raw Course/ directories, stopping at the folder itself so nested
/// course assets are not mistaken for independent packages.
fn course_roots(folder: &Path, depth: usize, roots: &mut Vec<PathBuf>) {
    if depth > 12 || roots.len() > 1 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(folder) else { return };
    let mut children: Vec<PathBuf> = entries.flatten()
        .filter_map(|entry| entry.file_type().ok().filter(|kind| kind.is_dir()).map(|_| entry.path()))
        .collect();
    children.sort();
    for child in children {
        let is_course = child.file_name().and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("Course"));
        if is_course && course_has_files(&child, 0) {
            roots.push(child);
        } else {
            course_roots(&child, depth + 1, roots);
        }
        if roots.len() > 1 {
            return;
        }
    }
}

/// Find loose SZS course files in a ZIP whose author omitted the Course/ folder.
fn szs_course_files(folder: &Path, depth: usize, files: &mut Vec<PathBuf>) {
    if depth > 12 || files.len() > 512 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(folder) else { return };
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_dir() {
            szs_course_files(&entry.path(), depth + 1, files);
        } else if kind.is_file()
            && entry.path().extension().and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension.eq_ignore_ascii_case("szs"))
        {
            files.push(entry.path());
            if files.len() > 512 {
                return;
            }
        }
    }
}

/// Give loose SZS files the LayeredFS layout the game expects: romfs/Course/.
/// Some mod archives include the same file twice (for example, a renamed copy in
/// a CTGP-7 Cup subfolder), so identical contents are installed only once.
fn prepare_szs_course_package(unpacked: &Path, files: &[PathBuf]) -> Result<PathBuf, String> {
    if files.len() > 512 {
        return Err("This ZIP contains more than 512 loose SZS course files; package them under one romfs/Course/ folder.".into());
    }

    let mut ordered = files.to_vec();
    ordered.sort_by(|left, right| {
        let left_name = left.file_name().and_then(|name| name.to_str()).unwrap_or_default();
        let right_name = right.file_name().and_then(|name| name.to_str()).unwrap_or_default();
        (left_name.len(), left.components().count(), left.to_string_lossy())
            .cmp(&(right_name.len(), right.components().count(), right.to_string_lossy()))
    });

    let normalized = unpacked.join(".mk7-szs-normalized");
    let target = normalized.join("romfs").join("Course");
    std::fs::create_dir_all(&target)
        .map_err(|error| format!("Could not create the normalized Course folder: {error}"))?;

    let mut unique_contents: Vec<(u64, u64, PathBuf)> = Vec::new();
    let mut installed_names = std::collections::HashMap::<String, PathBuf>::new();

    for source in ordered {
        let filename = source.file_name().and_then(|name| name.to_str())
            .ok_or_else(|| "A loose SZS course file has an invalid filename.".to_owned())?;
        if safe_folder_name(filename).is_none()
            || !source.extension().and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension.eq_ignore_ascii_case("szs"))
        {
            return Err(format!("The loose course filename {filename:?} is not safe to install."));
        }

        let bytes = std::fs::read(&source)
            .map_err(|error| format!("Could not read SZS course file {}: {error}", source.display()))?;
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        use std::hash::{Hash, Hasher};
        bytes.hash(&mut hasher);
        let signature = (bytes.len() as u64, hasher.finish());

        let mut identical = false;
        for (size, hash, previous) in &unique_contents {
            if *size == signature.0 && *hash == signature.1
                && std::fs::read(previous).is_ok_and(|previous_bytes| previous_bytes == bytes)
            {
                identical = true;
                break;
            }
        }
        if identical {
            continue;
        }

        let key = filename.to_lowercase();
        let destination = target.join(filename);
        if let Some(previous) = installed_names.get(&key) {
            if std::fs::read(previous).is_ok_and(|previous_bytes| previous_bytes == bytes) {
                continue;
            }
            return Err(format!(
                "The ZIP contains different SZS files with the same course filename {filename:?}; install one variant at a time."
            ));
        }

        std::fs::write(&destination, &bytes)
            .map_err(|error| format!("Could not stage course file {filename:?}: {error}"))?;
        installed_names.insert(key, destination);
        unique_contents.push((signature.0, signature.1, source));
    }

    if installed_names.is_empty() {
        return Err("The ZIP did not contain any usable SZS course files.".into());
    }
    Ok(normalized)
}

/// Remove one managed mod folder. The caller supplies its folder name, never an arbitrary path.
pub fn remove_managed_mod(data_dir: &Path, program_id: u64, folder: &str) -> Result<(), String> {
    let path = managed_path(data_dir, program_id, folder).ok_or_else(|| "That mod folder name is invalid.".to_owned())?;
    if !path.is_dir()
        || !(path.join(LAUNCHER_MANAGED).is_file() || path.join(LAUNCHER_ENABLED).is_file())
    {
        return Err("That is not a managed LayeredFS mod folder.".into());
    }
    std::fs::remove_dir_all(path).map_err(|error| error.to_string())
}

/// Copy a selected LayeredFS folder into a fresh, independent managed package.
pub fn install_managed_mod(data_dir: &Path, program_id: u64, source: &Path) -> Result<String, String> {
    install_managed_mod_named(data_dir, program_id, source, None)
}

/// Install a LayeredFS folder, optionally preserving the archive's display name.
fn install_managed_mod_named(
    data_dir: &Path,
    program_id: u64,
    source: &Path,
    preferred_name: Option<&str>,
) -> Result<String, String> {
    if !source.is_dir() || !has_mod_contents(source) {
        return Err("Choose a mod folder containing files under romfs/ or romfs_ext/, or exefs/code.bin, exefs/code.ips, exefs/code.bps, or exefs/exheader.bin.".into());
    }
    let root = dir(data_dir, program_id);
    std::fs::create_dir_all(&root).map_err(|error| format!("Could not create the mods folder: {error}"))?;
    let source_path = source.canonicalize().map_err(|error| format!("Could not resolve the selected mod folder: {error}"))?;
    let mods_path = root.canonicalize().map_err(|error| format!("Could not resolve the game's mods folder: {error}"))?;
    if source_path.starts_with(&mods_path) {
        return Err("Choose an extracted mod folder outside Mario Kart 7's own mods directory.".into());
    }

    let raw_name = preferred_name
        .or_else(|| source.file_name().and_then(|name| name.to_str()))
        .unwrap_or("Mario Kart 7 Mod");
    let clean: String = raw_name.chars()
        .map(|ch| if ch.is_alphanumeric() || " -_.()[]".contains(ch) { ch } else { ' ' })
        .collect();
    let clean = clean.split_whitespace().collect::<Vec<_>>().join(" ")
        .trim_matches(|ch: char| ch == '.' || ch == ' ')
        .chars().take(60).collect::<String>();
    let base = if clean.is_empty() {
        "Mario Kart 7 Mod".to_owned()
    } else if reserved_windows_folder(&clean) {
        format!("{clean} Mod")
    } else {
        clean
    };

    let mut folder = base.clone();
    let mut suffix = 2u32;
    while root.join(&folder).exists() {
        folder = format!("{base} ({suffix})");
        suffix += 1;
    }

    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos());
    let stage = root.join(format!(".install-{}-{stamp}", std::process::id()));
    let copy_result = (|| -> Result<(), String> {
        let mut files = 0usize;
        let mut bytes = 0u64;
        copy_managed_dir(source, &stage, 0, &mut files, &mut bytes)?;
        if !has_mod_contents(&stage) {
            return Err("The selected folder did not contain supported LayeredFS files after copying.".into());
        }
        std::fs::write(stage.join(LAUNCHER_MANAGED), b"managed").map_err(|error| error.to_string())?;
        std::fs::write(stage.join(LAUNCHER_ENABLED), b"enabled").map_err(|error| error.to_string())?;
        std::fs::rename(&stage, root.join(&folder)).map_err(|error| error.to_string())?;
        Ok(())
    })();
    if let Err(error) = copy_result {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(error);
    }
    Ok(folder)
}

fn copy_managed_dir(from: &Path, to: &Path, depth: usize, files: &mut usize, bytes: &mut u64) -> Result<(), String> {
    if depth > 16 {
        return Err("The selected mod folder is nested too deeply.".into());
    }
    std::fs::create_dir_all(to).map_err(|error| error.to_string())?;
    let mut entries = std::fs::read_dir(from).map_err(|error| error.to_string())?
        .collect::<Result<Vec<_>, _>>().map_err(|error| error.to_string())?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let kind = entry.file_type().map_err(|error| error.to_string())?;
        let source = entry.path();
        let mut target_name = entry.file_name();
        if depth == 0 {
            if let Some(name) = target_name.to_str() {
                if name.eq_ignore_ascii_case("romfs") {
                    target_name = "romfs".into();
                } else if name.eq_ignore_ascii_case("romfs_ext") {
                    target_name = "romfs_ext".into();
                } else if name.eq_ignore_ascii_case("exefs") {
                    target_name = "exefs".into();
                }
            }
        }
        let target = to.join(target_name);
        if kind.is_dir() {
            copy_managed_dir(&source, &target, depth + 1, files, bytes)?;
        } else if kind.is_file() {
            *files += 1;
            if *files > 100_000 {
                return Err("The selected mod contains too many files.".into());
            }
            let size = entry.metadata().map_err(|error| error.to_string())?.len();
            *bytes = bytes.saturating_add(size);
            if *bytes > 8 * 1024 * 1024 * 1024 {
                return Err("The selected mod is larger than the 8 GiB install limit.".into());
            }
            std::fs::copy(&source, &target).map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

/// Active mod roots in stable order. The legacy title-ID root remains enabled; launcher-managed
/// child folders are included only when their marker is present. Later folders take priority.
pub fn active_dirs(data_dir: &Path, program_id: u64) -> Vec<PathBuf> {
    let root = dir(data_dir, program_id);
    let mut result = Vec::new();
    if has_mod_contents(&root) {
        result.push(root.clone());
    }
    let Ok(entries) = std::fs::read_dir(&root) else { return result };
    let mut managed: Vec<PathBuf> = entries.flatten().filter_map(|entry| {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !entry.file_type().ok()?.is_dir()
            || name.starts_with(".recomplauncher-")
            || !path.join(LAUNCHER_ENABLED).is_file()
            || !has_mod_contents(&path)
        {
            return None;
        }
        Some(path)
    }).collect();
    managed.sort();
    result.extend(managed);
    result
}

/// whether the title's mods folder holds an active mod.
pub fn present(data_dir: &Path, program_id: u64) -> bool {
    !active_dirs(data_dir, program_id).is_empty()
}

/// the exheader.bin of the title's mods, the 0x400 bytes that describe the
/// program and what they say, when it looks like the title's, its code
/// starting where the title's does, as an exheader still encrypted would
/// not. the code in the ExeFS is the game's own, so whether it is
/// compressed stays as the game's exheader says.
fn exheader_in(title: &Title, root: &Path) -> Option<(Vec<u8>, ExHeader)> {
    let path = find(root, EXHEADER)?;
    let mut bytes = std::fs::read(&path).ok()?;
    let Some(described) = bytes.get(..ExHeader::HASHED_SIZE) else {
        log::warn!("mods: {} is {} bytes, an exheader has {}", path.display(), bytes.len(), ExHeader::HASHED_SIZE);
        return None;
    };
    match ExHeader::parse(described) {
        Ok(mut exheader) if exheader.text.address == title.exheader.text.address => {
            exheader.compress_code = title.exheader.compress_code;
            bytes.truncate(ExHeader::HASHED_SIZE);
            bytes[0x0D] = bytes[0x0D] & !1 | title.exheader.compress_code as u8;
            Some((bytes, exheader))
        }
        Ok(_) => {
            log::warn!("mods: {} is not this game's exheader, or is still encrypted, it is left out", path.display());
            None
        }
        Err(error) => {
            log::warn!("mods: {}: {error}", path.display());
            None
        }
    }
}

/// The last active mod with a valid exheader wins.
pub fn exheader(title: &Title, data_dir: &Path) -> Option<(Vec<u8>, ExHeader)> {
    active_dirs(data_dir, title.program_id()).iter().rev().find_map(|root| exheader_in(title, root))
}

fn find(dir: &Path, name: &str) -> Option<PathBuf> {
    find_directory_case_insensitive(dir, "exefs")
        .and_then(|exefs| find_file_case_insensitive(&exefs, name))
        .or_else(|| find_file_case_insensitive(dir, name))
}

/// a patch format, applying a patch to data.
type Patch = fn(&[u8], &[u8]) -> Result<Vec<u8>, FsError>;

/// the title's code with its mods' changes to it, a code.bin in its place,
/// then a code.ips or code.bps patch over it, and whether there were any.
pub fn code(title: &Title, data_dir: Option<&Path>) -> Result<(Vec<u8>, bool), FsError> {
    let original = title.code()?;
    let Some(data_dir) = data_dir else {
        return Ok((original, false));
    };
    let roots = active_dirs(data_dir, title.program_id());
    if roots.is_empty() {
        return Ok((original, false));
    }
    let mut code = original.clone();
    let patches: [(&str, Patch); 2] = [("code.ips", patch::ips), ("code.bps", patch::bps)];
    for root in roots {
        if let Some(path) = find(&root, "code.bin") {
            match std::fs::read(&path) {
                Ok(bytes) => {
                    code = decompressed(bytes, title);
                    log::info!("mods: the game's code is {}", path.display());
                }
                Err(error) => log::warn!("mods: {}: {error}", path.display()),
            }
        }
        for (name, apply) in patches {
            let Some(path) = find(&root, name) else { continue };
            match std::fs::read(&path).map_err(FsError::from).and_then(|patch| apply(&patch, &code)) {
                Ok(patched) => {
                    code = patched;
                    log::info!("mods: {} patched the game's code", path.display());
                }
                Err(error) => log::warn!("mods: {}: {error}", path.display()),
            }
        }
    }
    let modded = code != original;
    Ok((code, modded))
}

/// a code.bin as the game runs it. most are kept decompressed, one that is
/// too short for the segments the exheader describes is still compressed.
fn decompressed(bytes: Vec<u8>, title: &Title) -> Vec<u8> {
    let exheader = &title.exheader;
    let needed = (exheader.text.num_pages + exheader.rodata.num_pages) * PAGE_SIZE + exheader.data.size;
    if bytes.len() >= needed as usize {
        return bytes;
    }
    lz77::decompress(&bytes).unwrap_or(bytes)
}

/// lays the title's mods over it, when data_dir is given and the title has
/// a mods folder there, and applies the selected music and sound-effect
/// muting options, saying in the log what changed.
pub fn lay(title: &mut Title, data_dir: Option<&Path>, mute_music: bool, mute_sound_effects: bool) {
    let roots = data_dir.map(|data| active_dirs(data, title.program_id())).unwrap_or_default();
    if roots.is_empty() && !mute_music && !mute_sound_effects {
        return;
    }
    for root in roots.iter().rev() {
        if let Some((_, exheader)) = exheader_in(title, root) {
            if let Some(path) = find(root, EXHEADER) {
                log::info!("mods: the game's exheader is {}", path.display());
            }
            title.exheader = exheader;
            break;
        }
    }
    let options = zakuro_fs::layered::Options { mute_music, mute_sound_effects };
    let from = if roots.is_empty() {
        "the game's own files".to_owned()
    } else {
        roots.iter().map(|root| root.display().to_string()).collect::<Vec<_>>().join(", ")
    };
    match title.lay_mod_layers(&roots, options) {
        Ok(Some(changes)) => log::info!(
            "mods from {from}: {} files replaced, {} added, {} patched, {} removed, {} audio assets muted",
            changes.replaced,
            changes.added,
            changes.patched,
            changes.removed,
            changes.silenced
        ),
        Ok(None) => log::info!("mods: {from} changes nothing in the game's files"),
        Err(error) => log::warn!("mods: {from} can't be laid over the game: {error}"),
    }
    // and over the update's files, which a game reads besides its own
    if let Some(update) = title.update_mut() {
        match update.title.lay_mod_layers(&roots, options) {
            Ok(Some(changes)) => log::info!(
                "mods over the update's files: {} replaced, {} added, {} patched, {} removed, {} audio assets muted",
                changes.replaced,
                changes.added,
                changes.patched,
                changes.removed,
                changes.silenced
            ),
            Ok(None) => {}
            Err(error) => log::warn!("mods: {from} can't be laid over the update: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("zakuro-layeredfs-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }




    #[test]
    fn gamebanana_category_browser_flattens_nested_categories_with_paths() {
        let tree = serde_json::json!({
            "_aChildren": [{
                "_idRow": 10,
                "_sName": "Skins",
                "_nItemCount": 24,
                "_aChildren": [
                    {
                        "_idRow": 11,
                        "_sName": "Custom Characters",
                        "_nItemCount": 12,
                        "_aChildren": [{
                            "_idRow": 12,
                            "_sName": "Characters",
                            "_nItemCount": 8
                        }]
                    },
                    {
                        "_idRow": 13,
                        "_sName": "Custom Karts",
                        "_nItemCount": 12
                    }
                ]
            }]
        });
        let mut categories = Vec::new();
        collect_gamebanana_category_tree(&tree, "", &mut categories);
        assert_eq!(
            categories.iter().map(|category| category.name.as_str()).collect::<Vec<_>>(),
            [
                "Skins",
                "Skins / Custom Characters",
                "Skins / Custom Characters / Characters",
                "Skins / Custom Karts",
            ]
        );
        assert_eq!(categories.iter().map(|category| category.id).collect::<Vec<_>>(), [10, 11, 12, 13]);
    }

    #[test]
    fn bulk_mod_switch_only_changes_launcher_managed_packages() {
        let data = temp("bulk-mod-switch");
        let program_id = 0x0004_0000_0003_0800;
        let root = dir(&data, program_id);
        let enabled = root.join("Enabled pack");
        let disabled = root.join("Disabled pack");
        let manual = root.join("Manual pack");
        for folder in [&enabled, &disabled, &manual] {
            std::fs::create_dir_all(folder.join("romfs")).unwrap();
            std::fs::write(folder.join("romfs/file.bin"), b"test").unwrap();
        }
        set_managed_mod_enabled(&data, program_id, "Enabled pack", true).unwrap();
        set_managed_mod_enabled(&data, program_id, "Disabled pack", false).unwrap();

        assert_eq!(set_all_managed_mods_enabled(&data, program_id, false).unwrap(), 1);
        assert!(managed_mods(&data, program_id).iter().all(|package| !package.enabled));
        assert!(!manual.join(LAUNCHER_MANAGED).exists());
        assert_eq!(set_all_managed_mods_enabled(&data, program_id, true).unwrap(), 2);
        assert!(managed_mods(&data, program_id).iter().all(|package| package.enabled));
        assert!(!manual.join(LAUNCHER_ENABLED).exists());
        let _ = std::fs::remove_dir_all(data);
    }

    #[test]
    fn gamebanana_ctgp_filter_only_marks_explicit_chpack_or_ctgp7_listings() {
        let chpack = serde_json::json!({
            "_aSubCategory": {"_sName": "Toad"},
            "_aCategory": {"_sName": "Chpacks"},
            "_aRootCategory": {"_sName": "Skins"}
        });
        let ordinary_skin = serde_json::json!({
            "_aSubCategory": {"_sName": "Custom Characters"},
            "_aCategory": {"_sName": "Skins"},
            "_aRootCategory": {"_sName": "Mods"}
        });
        assert!(gamebanana_mod_requires_ctgp7("Toad", &chpack));
        assert!(gamebanana_mod_requires_ctgp7("Fuwawa for CTGP-7", &ordinary_skin));
        assert!(!gamebanana_mod_requires_ctgp7("Custom HUD", &ordinary_skin));
    }

    #[test]
    fn ctgp_character_pack_manager_installs_lists_and_removes_chpacks() {
        use std::io::Write;
        let data = temp("ctgp-chpacks");
        let archive_path = temp("ctgp-chpacks-source").join("characters.zip");
        let file = std::fs::File::create(&archive_path).unwrap();
        let mut archive = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default();
        archive.start_file("Downloads/Ralsei.chpack", options).unwrap();
        archive.write_all(b"character pack").unwrap();
        archive.start_file("Another.chpack", options).unwrap();
        archive.write_all(b"another pack").unwrap();
        archive.start_file("../outside.chpack", options).unwrap();
        archive.write_all(b"must not escape").unwrap();
        archive.finish().unwrap();

        let installed = install_ctgp_chpacks(&data, &archive_path).unwrap();
        assert_eq!(installed, vec!["Ralsei.chpack", "Another.chpack"]);
        let listed = managed_chpacks(&data);
        assert_eq!(listed.len(), 2);
        assert!(ctgp_chpack_dir(&data).join("Ralsei.chpack").is_file());
        assert!(!data.join("user/sdmc/CTGP-7/MyStuff/outside.chpack").exists());

        remove_ctgp_chpack(&data, "Ralsei.chpack").unwrap();
        assert_eq!(managed_chpacks(&data).len(), 1);
        assert!(remove_ctgp_chpack(&data, "../outside.chpack").is_err());

        std::fs::remove_dir_all(data).unwrap();
        std::fs::remove_dir_all(archive_path.parent().unwrap()).unwrap();
    }

    #[test]
    fn ctgp_character_pack_manager_updates_existing_pack_without_losing_old_file_on_preflight_failure() {
        let data = temp("ctgp-chpack-update");
        let source = temp("ctgp-chpack-update-source").join("Ralsei.chpack");
        std::fs::write(&source, b"old version").unwrap();
        assert_eq!(install_ctgp_chpacks(&data, &source).unwrap(), vec!["Ralsei.chpack"]);
        std::fs::write(&source, b"updated version").unwrap();
        assert_eq!(install_ctgp_chpacks_inner(&data, &source, true).unwrap(), vec!["Ralsei.chpack"]);
        assert_eq!(std::fs::read(ctgp_chpack_dir(&data).join("Ralsei.chpack")).unwrap(), b"updated version");

        std::fs::remove_dir_all(data).unwrap();
        std::fs::remove_dir_all(source.parent().unwrap()).unwrap();
    }

    #[test]
    fn ctgp_character_pack_installs_reject_existing_names_without_overwriting() {
        let data = temp("ctgp-chpack-collision");
        let source = temp("ctgp-chpack-source-file").join("Ralsei.chpack");
        std::fs::write(&source, b"first").unwrap();
        assert_eq!(install_ctgp_chpacks(&data, &source).unwrap(), vec!["Ralsei.chpack"]);
        std::fs::write(&source, b"replacement").unwrap();
        assert!(install_ctgp_chpacks(&data, &source).is_err());
        assert_eq!(std::fs::read(ctgp_chpack_dir(&data).join("Ralsei.chpack")).unwrap(), b"first");

        std::fs::remove_dir_all(data).unwrap();
        std::fs::remove_dir_all(source.parent().unwrap()).unwrap();
    }

    #[test]
    fn gamebanana_install_state_tracks_files_and_drops_removed_packs() {
        const PROGRAM_ID: u64 = 0x0004_0000_0003_0800;
        let data = temp("gamebanana-install-state");
        let directory = ctgp_chpack_dir(&data);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("Ralsei.chpack"), b"pack").unwrap();
        record_gamebanana_chpack_install(&data, 12345, &["Ralsei.chpack".to_owned()]).unwrap();
        assert_eq!(installed_gamebanana_mod_ids(&data, PROGRAM_ID), vec![12345]);

        std::fs::remove_file(directory.join("Ralsei.chpack")).unwrap();
        assert!(installed_gamebanana_mod_ids(&data, PROGRAM_ID).is_empty());
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn gamebanana_installed_badges_track_character_and_layeredfs_content() {
        let data = temp("gamebanana-installed-badges");
        let character_dir = ctgp_chpack_dir(&data);
        std::fs::create_dir_all(&character_dir).unwrap();
        std::fs::write(character_dir.join("Ralsei.chpack"), b"pack").unwrap();
        record_gamebanana_chpack_install(&data, 111, &["Ralsei.chpack".to_owned()]).unwrap();

        let source = temp("gamebanana-installed-source");
        std::fs::create_dir_all(source.join("romfs/Data")).unwrap();
        std::fs::write(source.join("romfs/Data/model.bin"), b"model").unwrap();
        let program_id = 0x0004_0000_0003_0800;
        let folder = install_managed_mod(&data, program_id, &source).unwrap();
        record_gamebanana_layeredfs_install(&data, 222, &folder).unwrap();

        assert_eq!(installed_gamebanana_mod_ids(&data, program_id), vec![111, 222]);
        std::fs::remove_file(character_dir.join("Ralsei.chpack")).unwrap();
        assert_eq!(installed_gamebanana_mod_ids(&data, program_id), vec![222]);
        remove_managed_mod(&data, program_id, &folder).unwrap();
        assert!(installed_gamebanana_mod_ids(&data, program_id).is_empty());

        std::fs::remove_dir_all(data).unwrap();
        std::fs::remove_dir_all(source).unwrap();
    }

    #[test]
    fn refuses_to_install_a_folder_from_inside_its_own_mod_directory() {
        let data = temp("no-recursive-copy");
        let id = 0x0004_0000_0003_0800;
        let source = dir(&data, id).join("Existing Mod");
        std::fs::create_dir_all(source.join("romfs/Data")).unwrap();
        std::fs::write(source.join("romfs/Data/model.bin"), b"already installed").unwrap();

        assert!(install_managed_mod(&data, id, &source).is_err());
        assert_eq!(managed_mods(&data, id), Vec::<ManagedMod>::new());
        assert!(!source.join(LAUNCHER_MANAGED).exists());
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn zip_mod_import_normalizes_case_insensitive_romfs_directory_names() {
        use std::io::Write;
        let data = temp("zip-case-normalization");
        let archive_path = temp("zip-case-normalization-source").join("GCN Luigi Circuit.zip");
        let file = std::fs::File::create(&archive_path).unwrap();
        let mut archive = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default();
        archive.start_file("GCN Luigi Circuit/RomFS/Course/track.szs", options).unwrap();
        archive.write_all(b"track data").unwrap();
        archive.finish().unwrap();

        let id = 0x0004_0000_0003_0800;
        let name = install_managed_mod_archive(&data, id, &archive_path).unwrap();
        let installed = dir(&data, id).join(&name);
        assert!(installed.join("romfs/Course/track.szs").is_file());
        let romfs_names: Vec<String> = std::fs::read_dir(&installed)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.eq_ignore_ascii_case("romfs"))
            .collect();
        assert_eq!(romfs_names, vec!["romfs"]);

        std::fs::remove_dir_all(data).unwrap();
        std::fs::remove_dir_all(archive_path.parent().unwrap()).unwrap();
    }

    #[test]
    fn zip_mod_import_wraps_a_raw_course_folder_as_romfs() {
        use std::io::Write;
        let data = temp("zip-raw-course");
        let archive_path = temp("zip-raw-course-source").join("GCN Luigi Circuit.zip");
        let file = std::fs::File::create(&archive_path).unwrap();
        let mut archive = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default();
        archive.start_file("GCN Luigi Circuit/Course/track.szs", options).unwrap();
        archive.write_all(b"track data").unwrap();
        archive.finish().unwrap();

        let id = 0x0004_0000_0003_0800;
        let name = install_managed_mod_archive(&data, id, &archive_path).unwrap();
        let installed = dir(&data, id).join(&name);
        assert!(installed.join("romfs/Course/track.szs").is_file());
        assert_eq!(managed_mods(&data, id), vec![ManagedMod { folder: name, enabled: true }]);

        std::fs::remove_dir_all(data).unwrap();
        std::fs::remove_dir_all(archive_path.parent().unwrap()).unwrap();
    }

    #[test]
    fn zip_mod_import_wraps_loose_szs_files_as_course_and_deduplicates_copies() {
        use std::io::Write;
        let data = temp("zip-loose-szs-course");
        let archive_path = temp("zip-loose-szs-course-source").join("moonview_highway_7.zip");
        let file = std::fs::File::create(&archive_path).unwrap();
        let mut archive = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default();
        let course = [b'Y', b'a', b'z', b'0', 0, 0, 0, 8, 0x11, 0x22, 0x33, 0x44];
        archive.start_file("Moonview_Highway_7/CTGP-7 Cup/Gctr_RallyCourse.Wii Moonview Highway.szs", options).unwrap();
        archive.write_all(&course).unwrap();
        archive.start_file("Moonview_Highway_7/Gctr_RallyCourse.szs", options).unwrap();
        archive.write_all(&course).unwrap();
        archive.finish().unwrap();

        let id = 0x0004_0000_0003_0800;
        let name = install_managed_mod_archive(&data, id, &archive_path).unwrap();
        let installed = dir(&data, id).join(&name);
        let course_dir = installed.join("romfs/Course");
        assert_eq!(std::fs::read(course_dir.join("Gctr_RallyCourse.szs")).unwrap(), course);
        assert_eq!(std::fs::read_dir(&course_dir).unwrap().count(), 1);
        assert_eq!(managed_mods(&data, id), vec![ManagedMod { folder: name, enabled: true }]);

        std::fs::remove_dir_all(data).unwrap();
        std::fs::remove_dir_all(archive_path.parent().unwrap()).unwrap();
    }

    #[test]
    fn zip_mod_import_rejects_different_loose_szs_files_with_the_same_target_name() {
        use std::io::Write;
        let data = temp("zip-loose-szs-collision");
        let archive_path = temp("zip-loose-szs-collision-source").join("collision.zip");
        let file = std::fs::File::create(&archive_path).unwrap();
        let mut archive = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default();
        archive.start_file("One/track.szs", options).unwrap();
        archive.write_all(b"first course").unwrap();
        archive.start_file("Two/TRACK.SZS", options).unwrap();
        archive.write_all(b"different course").unwrap();
        archive.finish().unwrap();

        let id = 0x0004_0000_0003_0800;
        let error = install_managed_mod_archive(&data, id, &archive_path).unwrap_err();
        assert!(error.contains("same course filename"));
        assert!(managed_mods(&data, id).is_empty());

        let _ = std::fs::remove_dir_all(data);
        std::fs::remove_dir_all(archive_path.parent().unwrap()).unwrap();
    }

    #[test]
    fn zip_mod_import_installs_only_a_real_layeredfs_root() {
        use std::io::Write;
        let data = temp("zip-manager");
        let archive_path = temp("zip-manager-source").join("sample.zip");
        let file = std::fs::File::create(&archive_path).unwrap();
        let mut archive = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default();
        archive.start_file("Sample Mod/romfs/Data/model.bin", options).unwrap();
        archive.write_all(b"zip model").unwrap();
        archive.finish().unwrap();

        let id = 0x0004_0000_0003_0800;
        let name = install_managed_mod_archive(&data, id, &archive_path).unwrap();
        let path = dir(&data, id).join(&name);
        assert!(path.join("romfs/Data/model.bin").is_file());
        assert!(path.join(LAUNCHER_ENABLED).is_file());
        assert_eq!(managed_mods(&data, id).len(), 1);

        std::fs::remove_dir_all(data).unwrap();
        std::fs::remove_dir_all(archive_path.parent().unwrap()).unwrap();
    }

    #[test]
    fn in_app_mod_manager_installs_toggles_lists_and_removes_a_layeredfs_package() {
        let data = temp("manager");
        let source = temp("manager-source");
        std::fs::create_dir_all(source.join("romfs/Data")).unwrap();
        std::fs::write(source.join("romfs/Data/model.bin"), b"custom model").unwrap();
        let id = 0x0004_0000_0003_0800;

        let name = install_managed_mod(&data, id, &source).unwrap();
        let installed = managed_mods(&data, id);
        assert_eq!(installed, vec![ManagedMod { folder: name.clone(), enabled: true }]);
        assert!(active_dirs(&data, id).iter().any(|path| path.file_name().and_then(|part| part.to_str()) == Some(name.as_str())));

        set_managed_mod_enabled(&data, id, &name, false).unwrap();
        assert_eq!(managed_mods(&data, id), vec![ManagedMod { folder: name.clone(), enabled: false }]);
        assert!(!active_dirs(&data, id).iter().any(|path| path.file_name().and_then(|part| part.to_str()) == Some(name.as_str())));
        assert!(data.join("mods").join(format!("{id:016X}")).join(&name).join("romfs/Data/model.bin").is_file());

        set_managed_mod_enabled(&data, id, &name, true).unwrap();
        assert!(active_dirs(&data, id).iter().any(|path| path.file_name().and_then(|part| part.to_str()) == Some(name.as_str())));
        remove_managed_mod(&data, id, &name).unwrap();
        assert!(managed_mods(&data, id).is_empty());

        assert!(set_managed_mod_enabled(&data, id, "../outside", true).is_err());
        assert!(set_managed_mod_enabled(&data, id, "C:outside", true).is_err());
        assert!(set_managed_mod_enabled(&data, id, "CON", true).is_err());
        assert!(set_managed_mod_enabled(&data, id, "NUL.txt", true).is_err());
        std::fs::remove_dir_all(data).unwrap();
        std::fs::remove_dir_all(source).unwrap();
    }

    #[test]
    fn launcher_managed_mods_need_the_enabled_marker_and_legacy_mods_stay_active() {
        let data = temp("roots");
        let id = 0x0004_0000_0003_0800;
        let title = dir(&data, id);
        std::fs::create_dir_all(title.join("romfs/Data")).unwrap();
        std::fs::write(title.join("romfs/Data/legacy.bin"), b"legacy").unwrap();
        assert_eq!(active_dirs(&data, id), vec![title.clone()]);
        assert_eq!(unmanaged_mod_count(&data, id), 1);

        // A launcher-managed directory is not applied until its marker is present.
        let first = title.join("A Mod (1)");
        std::fs::create_dir_all(first.join("romfs/Data")).unwrap();
        std::fs::write(first.join("romfs/Data/a.bin"), b"a").unwrap();
        assert_eq!(active_dirs(&data, id), vec![title.clone()]);

        std::fs::write(first.join(LAUNCHER_ENABLED), b"enabled").unwrap();
        assert_eq!(active_dirs(&data, id), vec![title.clone(), first.clone()]);
        assert_eq!(unmanaged_mod_count(&data, id), 1);

        let second = title.join("B Mod (2)");
        std::fs::create_dir_all(second.join("romfs/Data")).unwrap();
        std::fs::write(second.join("romfs/Data/b.bin"), b"b").unwrap();
        std::fs::write(second.join(LAUNCHER_ENABLED), b"enabled").unwrap();
        assert_eq!(active_dirs(&data, id), vec![title.clone(), first.clone(), second.clone()]);
        assert_eq!(unmanaged_mod_count(&data, id), 1);

        std::fs::remove_file(second.join(LAUNCHER_ENABLED)).unwrap();
        assert_eq!(active_dirs(&data, id), vec![title.clone(), first.clone()]);
        assert_eq!(unmanaged_mod_count(&data, id), 2);

        // Turning off the remaining independent package leaves only the legacy root.
        std::fs::remove_file(first.join(LAUNCHER_ENABLED)).unwrap();
        assert_eq!(active_dirs(&data, id), vec![title]);
        assert_eq!(unmanaged_mod_count(&data, id), 3);
        std::fs::remove_dir_all(data).unwrap();
    }
}
