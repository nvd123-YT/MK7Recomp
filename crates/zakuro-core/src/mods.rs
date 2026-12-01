//! mods, kept in the data directory's mods folder under the title's id, laid
//! out the way Luma3DS and Citra take them.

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

fn has_entries(path: &Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_some())
}

/// Whether one LayeredFS root contains files the runtime knows how to apply.
fn has_mod_contents(root: &Path) -> bool {
    ["romfs", "romfs_ext"].iter().any(|part| has_entries(&root.join(part)))
        || CODE.iter().any(|name| find(root, name).is_some())
        || root.join(EXHEADER).is_file()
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
    let path = root.join(EXHEADER);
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
    [dir.join("exefs").join(name), dir.join(name)].into_iter().find(|path| path.is_file())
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
            log::info!("mods: the game's exheader is {}", root.join(EXHEADER).display());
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
    fn launcher_managed_mods_need_the_enabled_marker_and_legacy_mods_stay_active() {
        let data = temp("roots");
        let id = 0x0004_0000_0003_0800;
        let title = dir(&data, id);
        std::fs::create_dir_all(title.join("romfs/Data")).unwrap();
        std::fs::write(title.join("romfs/Data/legacy.bin"), b"legacy").unwrap();
        assert_eq!(active_dirs(&data, id), vec![title.clone()]);

        // A launcher-managed directory is not applied until its marker is present.
        let first = title.join("A Mod (1)");
        std::fs::create_dir_all(first.join("romfs/Data")).unwrap();
        std::fs::write(first.join("romfs/Data/a.bin"), b"a").unwrap();
        assert_eq!(active_dirs(&data, id), vec![title.clone()]);

        std::fs::write(first.join(LAUNCHER_ENABLED), b"enabled").unwrap();
        assert_eq!(active_dirs(&data, id), vec![title.clone(), first.clone()]);

        let second = title.join("B Mod (2)");
        std::fs::create_dir_all(second.join("romfs/Data")).unwrap();
        std::fs::write(second.join("romfs/Data/b.bin"), b"b").unwrap();
        std::fs::write(second.join(LAUNCHER_ENABLED), b"enabled").unwrap();
        assert_eq!(active_dirs(&data, id), vec![title.clone(), first, second.clone()]);

        std::fs::remove_file(second.join(LAUNCHER_ENABLED)).unwrap();
        assert_eq!(active_dirs(&data, id), vec![title]);
        std::fs::remove_dir_all(data).unwrap();
    }
}
