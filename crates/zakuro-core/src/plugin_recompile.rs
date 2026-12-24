//! native code for a loaded 3GX plugin, compiled from the plugin image after
//! the plugin's own startup code decrypted it in guest memory.

use std::path::{Path, PathBuf};

use recomp3ds::codegen::Unit;
use recomp3ds::compile::Compiler;
use recomp3ds::discover;
use recomp3ds::image::{Image, Segment};
use sha2::{Digest, Sha256};

use crate::plugin_3gx::PLUGIN_CODE_ADDRESS;
use crate::{Config, Memory};

/// the decrypted code, read-only data and data of a loaded plugin, at their
/// guest addresses.
#[derive(Clone)]
pub struct PluginImage {
    pub entry: u32,
    pub code: Vec<u8>,
    pub rodata: Vec<u8>,
    pub data: Vec<u8>,
}

impl PluginImage {
    /// reads the loaded plugin's decrypted image from guest memory. none when
    /// no plugin is loaded or its layout is unknown.
    pub fn read_loaded(memory: &mut Memory, code_size: u32, rodata_size: u32, data_size: u32) -> Option<PluginImage> {
        if code_size == 0 {
            return None;
        }
        let code_base = PLUGIN_CODE_ADDRESS;
        let rodata_base = code_base.checked_add(code_size)?;
        let data_base = rodata_base.checked_add(rodata_size)?;
        if data_base.checked_add(data_size).is_none() {
            return None;
        }
        let mut bytes = vec![0u8; code_size as usize + rodata_size as usize + data_size as usize];
        memory.read_bytes(code_base, &mut bytes);
        let code_end = code_size as usize;
        let rodata_end = code_end + rodata_size as usize;
        Some(PluginImage {
            entry: code_base,
            code: bytes[..code_end].to_vec(),
            rodata: bytes[code_end..rodata_end].to_vec(),
            data: bytes[rodata_end..].to_vec(),
        })
    }

    /// the hash that names this plugin image's cached library. the data
    /// section holds runtime state that changes during startup, so only the
    /// code and read-only data identify the compiled code.
    pub fn hash(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(&self.code);
        hash.update(&self.rodata);
        hash.finalize().iter().take(8).map(|byte| format!("{byte:02x}")).collect()
    }
}

/// where the native library for image sits beside the game's library.
pub fn library_path(game_library: &Path, program_id: u64, image: &PluginImage) -> PathBuf {
    let extension = std::env::consts::DLL_EXTENSION;
    let folder = game_library.parent().unwrap_or_else(|| Path::new("."));
    folder.join(format!("{program_id:016X}-plugin-{}.{extension}", image.hash()))
}

/// opens the game without recompiled code only far enough for the plugin's
/// startup code to decrypt itself, and returns its image.
pub fn decrypt_plugin_for_game(rom: &Path, mut config: Config) -> Result<PluginImage, String> {
    config.recompiled = None;
    config.linked = None;
    config.find_recompiled = false;
    config.plugins_3gx_enabled = true;
    config.hardware_renderer = false;
    let mut system = crate::loader::load(rom, config).map_err(|error| format!("could not open {}: {error}", rom.display()))?;
    if !system.services.plgldr.plugin_loaded {
        let detail = system.services.plgldr.load_error.clone().unwrap_or_else(|| "no compatible 3GX plugin was found".to_owned());
        return Err(format!("CTGP-7 plugin was not loaded: {detail}"));
    }
    let mut frames = 0u64;
    while !system.plugin_code_ready() {
        if system.exited || system.broke {
            return Err("the game stopped before the plugin finished decrypting its code".to_owned());
        }
        let outcome = system.run_frame();
        if outcome != crate::FrameOutcome::Completed {
            return Err("the game stopped before the plugin finished decrypting its code".to_owned());
        }
        frames += 1;
        if frames > 240 {
            return Err("the plugin did not finish decrypting its code during game startup".to_owned());
        }
    }
    let state = &system.services.plgldr;
    PluginImage::read_loaded(&mut system.memory, state.code_size, state.rodata_size, state.data_size)
        .ok_or_else(|| "the loaded plugin did not expose a decodable image".to_owned())
}

/// what a plugin recompile produced.
#[derive(Debug, Clone)]
pub struct PluginBuild {
    pub path: PathBuf,
    pub functions: usize,
    pub hash: String,
}

/// compiles the decrypted plugin image into a shared library at path, using
/// 3dsrecomp's code generator and compiler.
pub fn compile(
    image: &PluginImage,
    library: &Path,
    compiler: &Compiler,
    progress: &(dyn Fn(usize, usize) -> bool + Sync),
    background: bool,
) -> Result<PluginBuild, String> {
    let folder = library.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(folder).map_err(|error| format!("could not create {}: {error}", folder.display()))?;
    let hash = image.hash();
    let work = folder.join(format!(".plugin-build-{}-{}", hash, std::process::id()));
    let result = (|| {
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).map_err(|error| format!("could not create {}: {error}", work.display()))?;
        let code_base = image.entry;
        let rodata_base = code_base
            .checked_add(image.code.len() as u32)
            .ok_or_else(|| "plugin image is too large".to_owned())?;
        let data_base = rodata_base
            .checked_add(image.rodata.len() as u32)
            .ok_or_else(|| "plugin image is too large".to_owned())?;
        let image = Image {
            entry: image.entry,
            text: Segment { base: code_base, bytes: image.code.clone() },
            rodata: Segment { base: rodata_base, bytes: image.rodata.clone() },
            data: Segment { base: data_base, bytes: image.data.clone() },
        };
        let program = image.into_program(&[], &[]);
        let analysis = discover::analyze(&program);
        let functions = analysis
            .functions
            .iter()
            .filter(|&(&entry, function)| recomp3ds::codegen::recompiles(entry, function))
            .count();
        let files = recomp3ds::codegen::generate(
            &[Unit { module: None, program: &program, analysis: &analysis }],
            &[],
        );
        let mut sources = Vec::new();
        for (name, contents) in &files {
            std::fs::write(work.join(name), contents)
                .map_err(|error| format!("could not write {name}: {error}"))?;
            if name.ends_with(".c") {
                sources.push(name.clone());
            }
        }
        let built = work.join(library.file_name().unwrap_or_else(|| std::ffi::OsStr::new("plugin.dylib")));
        recomp3ds::compile::compile(compiler, &work, &sources, &built, progress, background)?;
        if library.exists() {
            std::fs::remove_file(library)
                .map_err(|error| format!("could not replace {}: {error}", library.display()))?;
        }
        std::fs::rename(&built, library).map_err(|error| format!("could not install {}: {error}", library.display()))?;
        Ok(PluginBuild { path: library.to_path_buf(), functions, hash: hash.clone() })
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

/// builds the plugin library for image beside game_library unless that cache
/// is already present and current.
pub fn prepare(
    image: &PluginImage,
    game_library: &Path,
    program_id: u64,
    compiler: &Compiler,
    progress: &(dyn Fn(usize, usize) -> bool + Sync),
    background: bool,
) -> Result<PluginBuild, String> {
    let path = library_path(game_library, program_id, image);
    if path.is_file() && !crate::recompiled::outdated(&path) {
        return Ok(PluginBuild { path, functions: 0, hash: image.hash() });
    }
    compile(image, &path, compiler, progress, background)
}
