//! Zakuro's frontend, a window showing the library of games or a game with
//! a menu over it, and the loop that drives the emulated console one frame
//! at a time.

mod audio;
mod camera;
mod capture;
mod cli;
mod gamepad;
mod gui;
mod input;
mod library;
mod menus;
mod microphone;
mod present;
mod playtime;
mod pro_controller;
mod recompile;
mod report;
mod settings;
mod zig;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use winit::application::ApplicationHandler;
use winit::event::{ElementState, KeyEvent, MouseButton, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::keyboard::{KeyCode, ModifiersState, PhysicalKey};
use winit::window::{Fullscreen, Window, WindowId};

use zakuro_common::Screen;
use zakuro_core::{loader, Config, FrameOutcome, System};
use zakuro_gpu::{layout, GpuScreen, Overlay, PresentError, RendererKind, ScreenImage};

use gui::Gui;
use input::Keyboard;
use library::Library;
use menus::{Action, CompilerOffer, Menus};
use present::Backend;
use recompile::{Job, JobKind, Stage, Toolchain, Wanted};
use settings::{CameraSource, MicrophoneSource, PadKey, RawPadBinding, Renderer, Screens, Settings};

enum GameBananaTaskMessage {
    Categories {
        result: Result<Vec<zakuro_core::mods::GameBananaCategory>, String>,
    },
    Search {
        query: String,
        category: Option<u64>,
        page: usize,
        result: Result<zakuro_core::mods::GameBananaModFeed, String>,
    },
    Install {
        name: String,
        result: Result<zakuro_core::mods::GameBananaInstallReport, String>,
    },
}

pub use zakuro_core::memory::Memory;
pub use zakuro_core::recompiled::Linked;

use crate::settings::Orientation;

/// what a program built on Zakuro shows over its game, worked out from the
/// game's memory: a line kept in a corner, and a notice shown for a moment.
/// a recompiled game can show what the game keeps hidden this way, its
/// alignment, a timer, without drawing into the game's own screens.
pub trait GameOverlay {
    /// called after each frame the game runs, with its memory.
    fn frame(&mut self, memory: &mut Memory) -> OverlayText;
}

/// what a GameOverlay shows after a frame.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct OverlayText {
    /// a line in the bottom right corner while it is some.
    pub corner: Option<String>,
    /// a notice at the top for a moment, as a saved state's.
    pub notice: Option<String>,
}

/// runs the emulator as the command line says, on recompiled code linked
/// into the program when there is some.
pub fn run(linked: Option<Linked>) {
    run_with(linked, None)
}

/// runs the emulator as run does, with an overlay over the game.
pub fn run_with(linked: Option<Linked>, overlay: Option<Box<dyn GameOverlay>>) {
    report::init();

    let options = match cli::parse() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("Mario Kart 7: {message}");
            std::process::exit(2);
        }
    };
    // RecompLauncher and --data use one portable root for saves, settings,
    // downloaded tools and recompiled libraries. Set it before any workers start.
    let portable_data = options.data.clone().map(PathBuf::from)
        .or_else(|| std::env::var_os("RECOMPLAUNCHER_DATA").map(PathBuf::from));
    configure_data_root(portable_data.as_deref());

    // --prepare recompiles the game as the library's Recompile button does,
    // without a window; --prepare-plugin builds only CTGP-7's native plugin
    // code.
    if options.prepare || options.prepare_plugin {
        let rom = options.rom.as_deref().map(Path::new).unwrap_or(Path::new(""));
        // Use the same persistent application-data directory as a normal
        // launch, including the downloaded compiler and prepared code.
        let data_dir = portable_data.clone().or_else(default_data_dir);
        if options.prepare_plugin {
            match recompile::prepare_plugin(rom, data_dir.as_deref(), options.ctgp.as_deref().map(Path::new), options.new3ds) {
                Ok(()) => std::process::exit(0),
                Err(error) => {
                    eprintln!("Mario Kart 7: {error}");
                    std::process::exit(1);
                }
            }
        }
        match recompile::prepare(rom, data_dir.as_deref()) {
            Ok(()) => {
                let compile_plugin = options.ctgp.is_some()
                    || data_dir.as_deref().is_some_and(zakuro_core::mods::ctgp_plugin_available);
                if compile_plugin {
                    if let Err(error) = recompile::prepare_plugin(rom, data_dir.as_deref(), options.ctgp.as_deref().map(Path::new), options.new3ds) {
                        eprintln!("Mario Kart 7: {error}");
                        std::process::exit(1);
                    }
                }
                if let Some(dir) = &data_dir {
                    let marker = dir.join(format!("prepared-{}", env!("CARGO_PKG_VERSION")));
                    if let Err(error) = std::fs::create_dir_all(dir).and_then(|()| std::fs::write(&marker, b"Mario Kart 7 recompiled successfully")) {
                        eprintln!("Mario Kart 7: the build finished, but its preparation marker could not be written to {}: {error}", marker.display());
                        std::process::exit(1);
                    }
                }
                std::process::exit(0);
            },
            Err(error) => {
                eprintln!("Mario Kart 7: {error}");
                std::process::exit(1);
            }
        }
    }
    let mut settings = Settings::load();
    // the console's own number, made the first time and kept, which tells
    // it apart from others over local wireless
    if settings.console_id == 0 {
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |time| time.as_nanos()));
        settings.console_id = hasher.finish() | 1;
        settings.save();
    }

    let data_dir = portable_data.or_else(default_data_dir);
    if let Some(dir) = &data_dir {
        report::to_file(dir);
        bring_saves(dir);
        if settings.mii.record_hex.is_none() {
            if let Some(console_mii) = zakuro_core::services::mii_selector::load_personal_mii_from_shared_extdata(dir) {
                if !console_mii.uses_virtual_console_identity() {
                    log::info!("loaded the console's personal Mii from shared extdata CFL_DB.dat");
                    settings.mii = console_mii;
                    settings.save();
                }
            }
        }
    }

    let playtime = playtime::Tracker::load(data_dir.as_deref());
    let (gamebanana_task_tx, gamebanana_task_rx) = std::sync::mpsc::channel();
    let mut app = App {
        keyboard: Keyboard::new(settings.keys.clone()),
        gamepads: gamepad::Gamepads::new(settings.pad.clone()),
        scale: options.scale.unwrap_or(settings.scale).max(1),
        layout: settings.layout,
        orientation: settings.orientation,
        top_shape: settings.top_shape,
        options,
        active: settings.clone(),
        settings,
        linked,
        overlay,
        overlay_corner: None,
        library: Library::new(data_dir.clone()),
        data_dir,
        playtime,
        game: None,
        clip_capture: None,
        modifiers: ModifiersState::default(),
        menus: {
            let mut menus = Menus::default();
            menus.slot = 1;
            menus
        },
        jobs: Vec::new(),
        waiting: Vec::new(),
        download_compiler: false,
        gamebanana_task_tx,
        gamebanana_task_rx,
        gamebanana_categories: Vec::new(),
        gamebanana_categories_loading: false,
        gamebanana_feed: Vec::new(),
        gamebanana_feed_total: 0,
        gamebanana_feed_per_page: 50,
        gamebanana_feed_page: 1,
        gamebanana_feed_loading: false,
        gamebanana_feed_error: None,
        gamebanana_installing: None,
        gui: None,
        backend: None,
        window: None,
        audio: None,
        mouse_down: false,
        tilting_from: None,
        cursor: (0.0, 0.0),
        last_title_update: Instant::now(),
        next_frame: Instant::now(),
        skipped: 0,
        shown: 0,
        spent: Spent::default(),
        paused: false,
        fast_forward_key: false,
        fast_forward_toggle: false,
        fast_forwarding: false,
        next_shown: Instant::now(),
        stop: false,
        camera: None,
        microphone: None,
        blowing: std::sync::Arc::default(),
        room_server: None,
        room: None,
        dlp_guest: None,
        dlp_own: None,
        wireless_reboot: None,
        maximized_before_full_screen: false,
        resize_after_full_screen: false,
    };

    if let Some(frames) = app.options.headless {
        app.start();
        if let Some(game) = &mut app.game {
            run_headless(&mut game.system, frames);
        }
        return;
    }

    if let Some(folder) = app.settings.games.clone() {
        app.library.scan(&folder);
    }
    app.audio = if app.options.mute {
        None
    } else {
        audio::Audio::open(zakuro_core::AUDIO_SAMPLE_RATE).inspect_err(|error| log::warn!("no sound, {error}")).ok()
    };
    app.apply_volume();

    let event_loop = EventLoop::new().expect("create an event loop");
    event_loop.set_control_flow(ControlFlow::Poll);
    if let Err(error) = event_loop.run_app(&mut app) {
        eprintln!("Mario Kart 7: {error}");
    }
}

/// the host folder containing a title's save archive.
fn game_save_data_dir(data_dir: &Path, program_id: u64) -> PathBuf {
    data_dir.join("user").join("savedata").join(format!("{program_id:016X}"))
}

/// the folder containing a title's numbered save states.
fn game_state_dir(data_dir: &Path, program_id: u64) -> PathBuf {
    data_dir.join("states").join(format!("{program_id:016X}"))
}

/// backs up an existing numbered state before its contents are replaced.
fn backup_state(path: &Path, slot: u8) -> Result<Option<PathBuf>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = std::fs::read(path).map_err(|error| format!("could not read the previous save state: {error}"))?;
    write_state_backup(path, slot, &bytes).map(Some)
}

/// writes one timestamped backup, then caps the history for this slot.
fn write_state_backup(path: &Path, slot: u8, bytes: &[u8]) -> Result<PathBuf, String> {
    let folder = path.parent().ok_or_else(|| "the save-state path has no parent folder".to_owned())?.join("backups");
    std::fs::create_dir_all(&folder).map_err(|error| format!("could not create the save-backup folder: {error}"))?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut backup = folder.join(format!("slot-{slot}-{timestamp:039}.state"));
    let mut suffix = 1u32;
    while backup.exists() {
        backup = folder.join(format!("slot-{slot}-{timestamp:039}-{suffix:04}.state"));
        suffix += 1;
    }
    std::fs::write(&backup, bytes).map_err(|error| format!("could not write the save backup: {error}"))?;
    trim_state_backups(path, slot, 10);
    Ok(backup)
}

/// lists a slot's backups in timestamp order.
fn state_backups(path: &Path, slot: u8) -> Vec<PathBuf> {
    let Some(parent) = path.parent() else { return Vec::new() };
    let folder = parent.join("backups");
    let prefix = format!("slot-{slot}-");
    let Ok(entries) = std::fs::read_dir(folder) else { return Vec::new() };
    let mut backups: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|candidate| {
            candidate.is_file()
                && candidate.extension().and_then(|extension| extension.to_str()) == Some("state")
                && candidate.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.starts_with(&prefix))
        })
        .collect();
    backups.sort_by(|left, right| left.file_name().cmp(&right.file_name()));
    backups
}

/// keeps the ten newest recovery copies for a slot.
fn trim_state_backups(path: &Path, slot: u8, keep: usize) {
    let backups = state_backups(path, slot);
    let remove = backups.len().saturating_sub(keep);
    for backup in backups.into_iter().take(remove) {
        if let Err(error) = std::fs::remove_file(&backup) {
            log::warn!("could not remove old save backup {}: {error}", backup.display());
        }
    }
}

/// returns the newest backup belonging to the selected save-state slot.
fn latest_state_backup(path: &Path, slot: u8) -> Option<PathBuf> {
    state_backups(path, slot).pop()
}

/// writes a complete state beside its destination before replacing the slot.
fn write_state_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| "the save-state path has no parent folder".to_owned())?;
    std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let partial = path.with_extension("state.new");
    std::fs::write(&partial, bytes).map_err(|error| error.to_string())?;
    if let Err(error) = std::fs::rename(&partial, path) {
        if cfg!(windows) && path.exists() {
            // Windows rename does not replace an existing destination. The
            // previous bytes were backed up before this helper was called.
            std::fs::remove_file(path).map_err(|remove_error| {
                format!("could not replace the existing save state ({error}); removing it also failed: {remove_error}")
            })?;
            std::fs::rename(&partial, path).map_err(|replace_error| replace_error.to_string())?;
        } else {
            return Err(error.to_string());
        }
    }
    Ok(())
}

/// Open a trusted GameBanana page in the operating system's default browser.
fn open_browser_url(url: &str) -> Result<(), String> {
    if !url.starts_with("https://gamebanana.com/") {
        return Err("Refusing to open a URL outside https://gamebanana.com/.".into());
    }
    let mut child = if cfg!(windows) {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
            .map_err(|error| error.to_string())?
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|error| error.to_string())?
    } else {
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|error| error.to_string())?
    };
    drop(std::thread::spawn(move || child.wait()));
    Ok(())
}

/// opens a folder in the system's file manager.
fn show_folder(folder: &Path) {
    let program = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    match std::process::Command::new(program).arg(folder).spawn() {
        // waited for so it leaves nothing behind when it closes
        Ok(mut child) => drop(std::thread::spawn(move || child.wait())),
        Err(error) => log::warn!("showing {}: {error}", folder.display()),
    }
}

/// Direct the recompiler's shared library directory into the portable data
/// root. This runs before any worker threads, and only when the user/launcher
/// explicitly supplied a portable root.
fn configure_data_root(data_dir: Option<&Path>) {
    let Some(data_dir) = data_dir else { return };
    if cfg!(windows) {
        if let Some(previous) = std::env::var_os("APPDATA") {
            std::env::set_var("MARIO_KART_7_LEGACY_APPDATA", previous);
        }
        std::env::set_var("APPDATA", data_dir);
    } else if cfg!(target_os = "macos") {
        if let Some(previous) = std::env::var_os("HOME") {
            std::env::set_var("MARIO_KART_7_LEGACY_HOME", previous);
        }
        std::env::set_var("HOME", data_dir);
    } else {
        std::env::set_var("XDG_DATA_HOME", data_dir);
    }
}

/// the system's place for a program's data.
fn default_data_dir() -> Option<PathBuf> {
    let var = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from);
    // RecompLauncher creates and supplies this folder for the installed game.
    if let Some(dir) = var("RECOMPLAUNCHER_DATA") {
        return Some(dir);
    }
    let dir = if cfg!(windows) {
        var("APPDATA")
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|home| home.join("Library/Application Support"))
    } else {
        var("XDG_DATA_HOME").or_else(|| var("HOME").map(|home| home.join(".local/share")))
    };
    dir.map(|dir| dir.join("mario-kart-7"))
}

/// how long ago a state was saved, as a person would say it.
fn ago(time: std::time::SystemTime) -> String {
    let seconds = time.elapsed().map_or(0, |elapsed| elapsed.as_secs());
    match seconds {
        0..60 => "saved just now".into(),
        60..120 => "saved a minute ago".into(),
        120..3600 => format!("saved {} minutes ago", seconds / 60),
        3600..7200 => "saved an hour ago".into(),
        7200..86400 => format!("saved {} hours ago", seconds / 3600),
        86400..172800 => "saved yesterday".into(),
        _ => format!("saved {} days ago", seconds / 86400),
    }
}

/// saves Zakuro kept in the working directory before it had a place for
/// them, copied there the first time. the old ones stay as they were.
fn bring_saves(data: &Path) {
    let (old, new) = (Path::new("user"), data.join("user"));
    if new.exists() || !old.is_dir() {
        return;
    }
    // a copy cut short is left under another name, and tried again
    let partial = data.join("user.copying");
    let copied = std::fs::remove_dir_all(&partial)
        .or_else(|error| if error.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(error) })
        .and_then(|()| copy_dir(old, &partial))
        .and_then(|()| std::fs::rename(&partial, &new));
    match copied {
        Ok(()) => log::info!("copied the saves in ./user to {}, the old ones stay as they were", new.display()),
        Err(error) => log::warn!("could not copy the saves in ./user to {}, {error}", new.display()),
    }
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// builds a System with no title loaded and both screens filled with a
/// solid color, to check the presentation path (framebuffer config -> guest
/// memory -> window) in isolation from any title's boot logic, and that the
/// GPU starts, which a packed release is tried with.
fn paint_test_pattern(config: Config) -> System {
    use zakuro_core::memory::{MemoryRegion, MemoryState, Permission};

    let mut system = System::new(config);
    if system.config.hardware_renderer {
        match system.gpu.enable_hardware_renderer(system.config.resolution, system.config.device.clone(), None, system.config.gpu_vertex_shaders) {
            Ok(name) => log::info!("the 3D draws on {name}"),
            Err(error) => log::warn!("the 3D can't draw on the GPU, {error}"),
        }
    }

    // ABGR in memory for format 0 (Rgba8), red = 00 00 00 FF?
    let paint = |system: &mut System, screen: Screen, rgba: [u8; 4]| {
        let width = screen.width();
        let height = screen.height();
        let stride = height * 4;
        let size = stride * width;

        let block = system
            .memory
            .phys
            .allocate(MemoryRegion::Base, size)
            .expect("allocate test pattern framebuffer");

        let vaddr = zakuro_core::services::gsp::physical_to_virtual(system, block.addr);
        system.memory.map(
            vaddr,
            block.addr,
            size,
            Permission::READ | Permission::WRITE,
            MemoryState::Shared,
        );

        let mut pixel = [0u8; 4];
        pixel[3] = rgba[0]; // r
        pixel[2] = rgba[1]; // g
        pixel[1] = rgba[2]; // b
        pixel[0] = rgba[3]; // a
        let mut data = Vec::with_capacity(size as usize);
        for _ in 0..(size / 4) {
            data.extend_from_slice(&pixel);
        }
        system.memory.write_physical(block.addr, &data);

        let index = match screen {
            Screen::Top => 0,
            Screen::Bottom => 1,
        };
        system.set_framebuffer(index, 0, block.addr, block.addr, stride, 0);
    };

    paint(&mut system, Screen::Top, [220, 40, 40, 255]); // red
    paint(&mut system, Screen::Bottom, [40, 90, 220, 255]); // blue
    system
}

fn run_headless(system: &mut System, frames: u64) {
    let start = Instant::now();
    let mut outcome = FrameOutcome::Completed;
    let mut ran = 0;
    for _ in 0..frames {
        outcome = system.run_frame();
        ran += 1;
        if outcome != FrameOutcome::Completed {
            break;
        }
    }
    let elapsed = start.elapsed();
    println!("{outcome:?} after {ran} frames in {elapsed:.2?}");
    println!(
        "{:.1} MIPS, {}",
        system.cpu.cycles as f64 / elapsed.as_secs_f64() / 1e6,
        system.status_line()
    );
    if !system.fatal_errors.is_empty() {
        println!("fatal errors: {}", system.fatal_errors.join("; "));
    }
    for (thread, pc, hits) in system.hot_spots(10) {
        println!("  hot {thread:<8} 0x{pc:08X} {hits}");
    }
}

/// a game being played.
struct Running {
    system: System,
    path: PathBuf,
    name: String,
    /// the inputs written down, ZAKURO_RECORD=file, for playing the run
    /// back.
    recorder: Option<zakuro_core::replay::Recorder>,
    /// the inputs a recording wrote down, ZAKURO_REPLAY=file, played back in
    /// place of the keyboard's and the controllers', and the frames run.
    replay: Option<zakuro_core::replay::Replay>,
    /// file being written by the active interactive or command-line recording.
    recording_path: Option<PathBuf>,
    /// the source file of the active playback, empty for live input.
    replay_path: Option<PathBuf>,
    frame: u64,
    frames: u32,
    counting_since: Instant,
    last_frame_at: Instant,
    frame_times_ms: VecDeque<f32>,
    emulation_time: Duration,
    sampled_draw_calls: u64,
    sampled_vertices: u64,
    sampled_gpu_busy: Duration,
    last_draw_calls: u64,
    last_vertices: u64,
    last_gpu_busy: Duration,
    performance: menus::Performance,
}

impl Running {
    fn new(system: System, path: PathBuf, name: String) -> Running {
        let now = Instant::now();
        let last_draw_calls = system.gpu.draw_calls;
        let last_vertices = system.gpu.vertices_drawn;
        let last_gpu_busy = system.gpu.busy;
        let performance = menus::Performance {
            gpu_vertex_shaders: system.gpu.vertex_shading_on_gpu(),
            ..menus::Performance::default()
        };
        Running {
            system,
            path,
            name,
            recorder: None,
            replay: None,
            recording_path: None,
            replay_path: None,
            frame: 0,
            frames: 0,
            counting_since: now,
            last_frame_at: now,
            frame_times_ms: VecDeque::with_capacity(120),
            emulation_time: Duration::ZERO,
            sampled_draw_calls: 0,
            sampled_vertices: 0,
            sampled_gpu_busy: Duration::ZERO,
            last_draw_calls,
            last_vertices,
            last_gpu_busy,
            performance,
        }
    }

    fn count_frame(&mut self, emulation_time: Duration) {
        let now = Instant::now();
        let frame_ms = now.saturating_duration_since(self.last_frame_at).as_secs_f32() * 1000.0;
        self.last_frame_at = now;
        if frame_ms.is_finite() {
            self.frame_times_ms.push_back(frame_ms);
            while self.frame_times_ms.len() > 120 {
                self.frame_times_ms.pop_front();
            }
        }

        self.emulation_time += emulation_time;
        self.sampled_draw_calls = self.sampled_draw_calls.saturating_add(self.system.gpu.draw_calls.saturating_sub(self.last_draw_calls));
        self.sampled_vertices = self.sampled_vertices.saturating_add(self.system.gpu.vertices_drawn.saturating_sub(self.last_vertices));
        self.sampled_gpu_busy += self.system.gpu.busy.saturating_sub(self.last_gpu_busy);
        self.last_draw_calls = self.system.gpu.draw_calls;
        self.last_vertices = self.system.gpu.vertices_drawn;
        self.last_gpu_busy = self.system.gpu.busy;

        self.frames += 1;
        let elapsed = self.counting_since.elapsed();
        if elapsed >= Duration::from_millis(500) {
            let mut times: Vec<f32> = self.frame_times_ms.iter().copied().collect();
            times.sort_by(f32::total_cmp);
            let average_frame_ms = if times.is_empty() { 0.0 } else { times.iter().sum::<f32>() / times.len() as f32 };
            let percentile_index = times.len().saturating_mul(95).div_ceil(100).saturating_sub(1);
            let p95_ms = times.get(percentile_index).copied().unwrap_or(0.0);
            let worst_ms = times.last().copied().unwrap_or(0.0);
            let frames = self.frames.max(1) as f32;
            let mut frame_times_ms = [0.0; 120];
            for (slot, sample) in frame_times_ms.iter_mut().zip(self.frame_times_ms.iter()) {
                *slot = *sample;
            }
            let frame_times_len = self.frame_times_ms.len();
            self.performance = menus::Performance {
                fps: self.frames as f32 / elapsed.as_secs_f32(),
                presented_fps: self.performance.presented_fps,
                frame_ms: average_frame_ms,
                p95_ms,
                worst_ms,
                emulation_ms: self.emulation_time.as_secs_f32() * 1000.0 / frames,
                gpu_host_ms: self.sampled_gpu_busy.as_secs_f32() * 1000.0 / frames,
                draws_per_frame: self.sampled_draw_calls as f32 / frames,
                vertices_per_frame: self.sampled_vertices as f32 / frames,
                gpu_vertex_shaders: self.system.gpu.vertex_shading_on_gpu(),
                frame_times_ms,
                frame_times_len,
            };
            self.frames = 0;
            self.counting_since = now;
            self.emulation_time = Duration::ZERO;
            self.sampled_draw_calls = 0;
            self.sampled_vertices = 0;
            self.sampled_gpu_busy = Duration::ZERO;
        }
    }
}

struct App {
    options: cli::Options,
    /// the settings as the user left them, which get saved.
    settings: Settings,
    /// the settings in force, what the running game has of its own over
    /// the general ones, which is all there is without a game.
    active: Settings,
    linked: Option<Linked>,
    /// what the program built on Zakuro shows over the game, and the line it
    /// keeps in the corner now.
    overlay: Option<Box<dyn GameOverlay>>,
    overlay_corner: Option<String>,
    data_dir: Option<PathBuf>,
    playtime: playtime::Tracker,
    game: Option<Running>,
    /// the active MP4 gameplay clip, including captured emulator audio.
    clip_capture: Option<capture::Capture>,
    /// key modifiers used to keep capture shortcuts separate from existing F-keys.
    modifiers: ModifiersState,
    library: Library,
    menus: Menus,
    jobs: Vec<Job>,
    /// the games waiting for their turn to recompile, the next one first.
    waiting: Vec<Wanted>,
    /// the player said yes to downloading a compiler for the next recompile.
    download_compiler: bool,
    gamebanana_task_tx: std::sync::mpsc::Sender<GameBananaTaskMessage>,
    gamebanana_task_rx: std::sync::mpsc::Receiver<GameBananaTaskMessage>,
    gamebanana_categories: Vec<zakuro_core::mods::GameBananaCategory>,
    gamebanana_categories_loading: bool,
    gamebanana_feed: Vec<zakuro_core::mods::GameBananaMod>,
    gamebanana_feed_total: usize,
    gamebanana_feed_per_page: usize,
    gamebanana_feed_page: usize,
    gamebanana_feed_loading: bool,
    gamebanana_feed_error: Option<String>,
    gamebanana_installing: Option<u64>,
    gui: Option<Gui>,
    // backend must be declared (and therefore dropped) before window, Rust
    // drops struct fields in declaration order, and the GL surface's Drop
    // calls eglDestroySurface, which on Wayland does a protocol round-trip
    // against the window's wl_surface.
    backend: Option<Backend>,
    window: Option<Window>,
    keyboard: Keyboard,
    gamepads: gamepad::Gamepads,
    audio: Option<audio::Audio>,
    /// the window's size, times the console's.
    scale: u32,
    /// how the screens are arranged.
    layout: Screens,
    orientation: Orientation,
    /// how wide the top screen shows.
    top_shape: settings::TopShape,
    /// the left button is down, and where the pointer is, in window pixels.
    mouse_down: bool,
    /// where the pointer was when the right button went down, which tilts
    /// the console while held.
    tilting_from: Option<(f32, f32)>,
    cursor: (f32, f32),
    last_title_update: Instant,
    /// when the next frame is due. frames run to a schedule rather than one
    /// after another, so that a slow one is made up by those after it and
    /// the sound, made as the console runs, keeps up.
    next_frame: Instant,
    /// frames in a row not shown while catching up.
    skipped: u32,
    /// frames shown since the title was last updated.
    shown: u32,
    /// how long emulating and showing frames took since the title was last
    /// updated, for the frame rate's log.
    spent: Spent,
    /// stopped with F1, without the menu.
    paused: bool,
    /// Tab is held down, for fast forward.
    fast_forward_key: bool,
    /// F4 toggles fast forward without having to hold a key or trigger.
    fast_forward_toggle: bool,
    /// the game runs as fast as it can, its sound left out.
    fast_forwarding: bool,
    /// when fast forward shows its next frame, on a grid at the console's
    /// frame rate.
    next_shown: Instant,
    stop: bool,
    /// what the running game's cameras were given to see, to give them
    /// another only when the settings change it.
    camera: Option<(CameraSource, Option<PathBuf>)>,
    /// what the running game's microphone was given to hear, the same way.
    microphone: Option<MicrophoneSource>,
    /// set while the blowing key is held, which the microphone hears.
    blowing: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// the room this program holds open, and the one it is in.
    room_server: Option<zakuro_core::room::Server>,
    room: Option<zakuro_core::room::Connection>,
    /// Download Play as a guest, while in a room with no game running.
    dlp_guest: Option<zakuro_core::download_play::Guest>,
    /// the player's own copy of the child joined for, played in place of
    /// one sent.
    dlp_own: Option<PathBuf>,
    /// the network the next game joins as it starts, the host's of a
    /// Download Play child.
    wireless_reboot: Option<[u8; 16]>,
    /// the window was maximized when it went full screen, which leaving
    /// full screen brings back.
    maximized_before_full_screen: bool,
    /// the layout or the scale changed while the window was full screen,
    /// which kept its size, so leaving full screen fits the window to them.
    resize_after_full_screen: bool,
}

/// how long each step of the loop took, its mean and its longest.
#[derive(Default)]
struct Spent {
    emulating: Times,
    showing: Times,
}

#[derive(Default)]
struct Times {
    total: Duration,
    longest: Duration,
    count: u32,
}

impl Times {
    fn add(&mut self, time: Duration) {
        self.total += time;
        self.longest = self.longest.max(time);
        self.count += 1;
    }
}

impl std::fmt::Display for Times {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mean = self.total.as_secs_f64() * 1e3 / self.count.max(1) as f64;
        write!(f, "{mean:.1} ms, at most {:.1}", self.longest.as_secs_f64() * 1e3)
    }
}

/// one 3DS frame, about 16.71 ms.
const FRAME_TIME: Duration =
    Duration::from_nanos(zakuro_core::CYCLES_PER_FRAME * 1_000_000_000 / zakuro_core::kernel::thread::CPU_CLOCK_HZ);
/// how far behind the schedule may fall before it starts over instead of
/// running fast to catch up, after a pause say.
const CATCH_UP_LIMIT: Duration = Duration::from_millis(200);
/// frames that may go unshown in a row while catching up.
const MAX_SKIPPED: u32 = 4;

/// whether a frame goes unshown, the game running behind the schedule with
/// a presenter that waits for the display, and fewer than MAX_SKIPPED
/// unshown before it.
fn skips_showing(playing: bool, behind: bool, waits: bool, skipped: u32) -> bool {
    playing && behind && waits && skipped < MAX_SKIPPED
}

/// advance the guest at its normal 3DS frame deadline, or faster only for
/// the explicit fast-forward control. Unlocked presentation never advances
/// guest time by itself.
fn should_emulate(playing: bool, fast_forwarding: bool, frame_due: bool) -> bool {
    playing && (fast_forwarding || frame_due)
}

/// whether the frontend should wait for the next guest-frame deadline after
/// presenting. With unlocked presentation, VSync (when enabled) is the only
/// pacing mechanism for host presents.
fn uncapped_presentation(unlocked_fps: bool, fast_forwarding: bool) -> bool {
    unlocked_fps && !fast_forwarding
}

/// whether the frontend should wait for the next guest-frame deadline after
/// presenting. With unlocked presentation, VSync (when enabled) is the only
/// pacing mechanism for host presents.
fn should_wait_for_frame(unlocked_fps: bool, frame_not_due: bool) -> bool {
    !unlocked_fps && frame_not_due
}

/// what the player is told when the 3D can't be drawn on the GPU.
const GPU_FALLBACK: &str = "The 3D can't be drawn on the GPU, as Vulkan isn't working on this computer, so it's drawn in software. \
Games run much slower that way, and texture packs are left out. Updating the graphics driver usually fixes it; the log says \
what went wrong. To draw in software without this message, turn off \"Draw the 3D on the GPU\" in Settings, Graphics.";

impl ApplicationHandler for App {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.window.is_some() {
            return;
        }

        let size = self.initial_window_size(event_loop);
        let attributes = Window::default_attributes().with_title("Mario Kart 7").with_inner_size(size);
        let renderer = self.options.renderer.unwrap_or(match self.settings.renderer {
            Renderer::Vulkan => RendererKind::Vulkan,
            Renderer::OpenGl => RendererKind::OpenGl,
        });

        let backend = Backend::create(event_loop, attributes.clone(), renderer, self.settings.vsync).or_else(|error| {
            if renderer != RendererKind::Vulkan {
                return Err(error);
            }
            // a machine without a working Vulkan driver still gets a window
            log::warn!("could not start the Vulkan backend, {error}, presenting with OpenGL instead");
            Backend::create(event_loop, attributes, RendererKind::OpenGl, self.settings.vsync)
        });
        match backend {
            Ok((window, mut backend)) => {
                log::info!("presenting with the {} backend", backend.name());
                backend.set_layout(self.layout.screens());
                backend.set_orientation(self.orientation.screen_orientation());
                backend.set_top_width(self.active.top_shape.width());
                backend.set_scaling(self.active.filter.screens(), self.active.integer_scale);
                backend.set_stereo(self.active.stereo());
                let big_picture = std::env::var("RECOMPLAUNCHER_MODE").is_ok_and(|mode| mode == "bigpicture");
                if self.options.fullscreen || big_picture {
                    window.set_fullscreen(Some(Fullscreen::Borderless(None)));
                }
                self.gui = Some(Gui::new(&window));
                self.window = Some(window);
                self.backend = Some(backend);
                // the game the command line names starts on the device the
                // presenter may lend the renderer, once there is one
                self.start();
            }
            Err(error) => {
                eprintln!("Mario Kart 7: could not start the {renderer:?} backend: {error}");
                event_loop.exit();
            }
        }
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        // Tab is fast forward while a game runs, not a key for moving the
        // interface's focus around
        let (tab, repeat) = match &event {
            WindowEvent::KeyboardInput { event, .. } => (event.physical_key == PhysicalKey::Code(KeyCode::Tab), event.repeat),
            _ => (false, false),
        };
        let in_game = self.game.as_ref().is_some_and(|game| game.system.keyboard_request().is_none())
            && !self.menus.over_game();
        // a Tab held down keeps repeating over a message too
        let withheld = tab && (in_game || (repeat && self.game.is_some()));
        let consumed = match (&mut self.gui, &self.window) {
            (Some(gui), Some(window)) if !withheld => gui.event(window, &event),
            _ => false,
        };
        match event {
            WindowEvent::CloseRequested => {
                self.playtime.end_session();
                if self.clip_capture.is_some() {
                    if let Err(error) = self.stop_clip_capture() { self.menus.message = Some(error); }
                }
                event_loop.exit();
            }
            WindowEvent::ModifiersChanged(modifiers) => self.modifiers = modifiers.state(),
            // keys let go while another window has the keyboard never come
            // Windows Gaming Input needs an in-focus window when gilrs
            // is created. Initialize the controller backend here, not before
            // the winit window exists.
            WindowEvent::Focused(true) => self.gamepads.initialize(),
            WindowEvent::Focused(false) => {
                self.fast_forward_key = false;
                self.blow(false);
                self.keyboard.release();
            }
            WindowEvent::Resized(size) => {
                if let Some(backend) = &mut self.backend {
                    backend.resize(size.width, size.height);
                }
            }
            WindowEvent::KeyboardInput { event, .. } => self.key(event, consumed),
            WindowEvent::MouseInput { state, button, .. } => {
                if button == MouseButton::Left || matches!(button, MouseButton::Other(272)) {
                    self.mouse_down = state == ElementState::Pressed && !self.pointer_taken(consumed);
                    self.touch();
                }
                if button == MouseButton::Right {
                    let pressed = state == ElementState::Pressed && !self.pointer_taken(consumed);
                    self.tilting_from = pressed.then_some(self.cursor);
                    self.tilt();
                }
            }
            WindowEvent::CursorMoved { position, .. } => {
                self.cursor = (position.x as f32, position.y as f32);
                self.touch();
                self.tilt();
            }
            WindowEvent::RedrawRequested => self.step(event_loop),
            _ => {}
        }
    }

    fn about_to_wait(&mut self, _event_loop: &ActiveEventLoop) {
        if let Some(window) = &self.window {
            window.request_redraw();
        }
    }
}

impl App {
    /// restarts the current title and begins recording from its first frame.
    /// Rebooting is essential: a replay only reproduces a run when its input
    /// stream begins at the same deterministic game state as the playback.
    fn start_recording(&mut self) -> Result<PathBuf, String> {
        let data_dir = self.data_dir.as_ref()
            .ok_or_else(|| "The application data folder isn't available on this system.".to_owned())?;
        let (game_path, game_name, replay_active, recording_active) = self.game.as_ref()
            .map(|game| (game.path.clone(), game.name.clone(), game.replay.is_some(), game.recorder.is_some()))
            .ok_or_else(|| "Start a game before recording input.".to_owned())?;
        if game_path.as_os_str().is_empty() {
            return Err("Input recording is only available while a game is running.".to_owned());
        }
        if replay_active {
            return Err("Stop replay playback before starting a new recording.".to_owned());
        }
        if recording_active {
            return Err("An input recording is already active.".to_owned());
        }

        let directory = data_dir.join("replays");
        std::fs::create_dir_all(&directory)
            .map_err(|error| format!("Could not create the recordings folder: {error}"))?;
        let safe_name: String = game_name.chars()
            .map(|ch| if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') { ch } else { '_' })
            .take(48)
            .collect();
        let safe_name = safe_name.trim_matches('_');
        let safe_name = if safe_name.is_empty() { "Mario-Kart-7" } else { safe_name };
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| format!("Could not read the system clock: {error}"))?
            .as_secs();
        let mut path = directory.join(format!("{safe_name}-{stamp}.zkr"));
        let mut suffix = 1u32;
        while path.exists() {
            path = directory.join(format!("{safe_name}-{stamp}-{suffix:02}.zkr"));
            suffix = suffix.saturating_add(1);
        }

        // Start the emulator again with the recorder attached before frame 0.
        // This preserves the replay format's deterministic clock/input contract.
        self.play_with_session(&game_path, Some(path.clone()), None)?;
        if !self.game.as_ref().is_some_and(|game| game.recorder.is_some()) {
            return Err("The game restarted, but its input recorder could not be started. Check the application log.".to_owned());
        }
        self.menus.toast = Some((format!("Recording from game start: {}", path.file_name().unwrap_or_default().to_string_lossy()), Instant::now()));
        Ok(path)
    }

    /// flushes and closes the current input recording.
    fn stop_recording(&mut self) -> Result<(), String> {
        let Some(game) = &mut self.game else {
            return Err("There is no game running.".to_owned());
        };
        let Some(path) = game.recording_path.take() else {
            return Err("There is no active recording.".to_owned());
        };
        let Some(recorder) = game.recorder.take() else {
            return Err("There is no active recording.".to_owned());
        };
        drop(recorder);
        self.menus.toast = Some((format!("Recording saved: {}", path.file_name().unwrap_or_default().to_string_lossy()), Instant::now()));
        Ok(())
    }

    /// restarts the current ROM and replays a selected input file from its saved clock.
    fn play_recording(&mut self, replay_path: &Path) -> Result<(), String> {
        let game_path = self.game.as_ref()
            .ok_or_else(|| "Load Mario Kart 7 before playing an input recording.".to_owned())?
            .path.clone();
        if game_path.as_os_str().is_empty() {
            return Err("Load a game title before playing an input recording.".to_owned());
        }
        if self.game.as_ref().is_some_and(|game| game.recorder.is_some()) {
            return Err("Stop the active input recording before starting replay playback.".to_owned());
        }
        // Validate the file before the current game is torn down.
        zakuro_core::replay::Replay::open(replay_path)
            .map_err(|error| format!("Could not open recording {}: {error}", replay_path.display()))?;
        self.play_with_session(&game_path, None, Some(replay_path.to_owned()))?;
        self.menus.toast = Some((format!("Playing recording: {}", replay_path.file_name().unwrap_or_default().to_string_lossy()), Instant::now()));
        Ok(())
    }

    /// newest-first list of validated recording files in the local recordings folder.

    /// begins an MP4 capture of the currently running game's screens and audio.
    fn start_clip_capture(&mut self) -> Result<PathBuf, String> {
        if self.clip_capture.is_some() {
            return Err("An MP4 clip is already recording. Stop it before starting another.".into());
        }
        let data_dir = self.data_dir.as_ref()
            .ok_or_else(|| "The application data folder isn't available on this system.".to_owned())?;
        let game = self.game.as_ref()
            .filter(|game| !game.path.as_os_str().is_empty())
            .ok_or_else(|| "Start Mario Kart 7 before recording a gameplay clip.".to_owned())?;
        let capture = capture::Capture::start(&data_dir.join("clips"), &game.name)?;
        let path = capture.output_path().to_owned();
        self.clip_capture = Some(capture);
        self.menus.toast = Some(("MP4 clip recording started · Ctrl/Cmd+F12 to stop".into(), Instant::now()));
        Ok(path)
    }

    /// finalizes the active clip to an H.264/AAC MP4 file.
    fn stop_clip_capture(&mut self) -> Result<PathBuf, String> {
        let capture = self.clip_capture.take()
            .ok_or_else(|| "There is no MP4 clip recording active.".to_owned())?;
        let path = capture.finish()?;
        self.menus.toast = Some((format!("Saved gameplay clip: {}", path.file_name().unwrap_or_default().to_string_lossy()), Instant::now()));
        Ok(path)
    }

    /// saves both emulated screens as one lossless PNG without the desktop UI.
    fn save_screenshot(&mut self) -> Result<PathBuf, String> {
        let data_dir = self.data_dir.as_ref()
            .ok_or_else(|| "The application data folder isn't available on this system.".to_owned())?;
        let game = self.game.as_mut()
            .filter(|game| !game.path.as_os_str().is_empty())
            .ok_or_else(|| "Start Mario Kart 7 before taking a screenshot.".to_owned())?;
        let top = game.system.upright_screen(Screen::Top, false)
            .unwrap_or_else(|| game.system.read_screen_scaled(Screen::Top));
        let bottom = game.system.upright_screen(Screen::Bottom, false)
            .unwrap_or_else(|| game.system.read_screen_scaled(Screen::Bottom));
        let path = capture::screenshot(&data_dir.join("screenshots"), &game.name, &top, &bottom)?;
        self.menus.toast = Some((format!("Screenshot saved: {}", path.file_name().unwrap_or_default().to_string_lossy()), Instant::now()));
        Ok(path)
    }

    /// opens the folder containing finalized MP4 clips.
    fn open_clips_folder(&mut self) {
        match self.data_dir.as_deref() {
            Some(data_dir) => {
                let folder = data_dir.join("clips");
                match std::fs::create_dir_all(&folder) {
                    Ok(()) => show_folder(&folder),
                    Err(error) => self.menus.message = Some(format!("The clips folder can't be opened: {error}")),
                }
            }
            None => self.menus.message = Some("The application data folder isn't available on this system.".into()),
        }
    }



    /// opens the folder containing lossless two-screen screenshots.
    fn open_screenshots_folder(&mut self) {
        match self.data_dir.as_deref() {
            Some(data_dir) => {
                let folder = data_dir.join("screenshots");
                match std::fs::create_dir_all(&folder) {
                    Ok(()) => show_folder(&folder),
                    Err(error) => self.menus.message = Some(format!("The screenshots folder can't be opened: {error}")),
                }
            }
            None => self.menus.message = Some("The application data folder isn't available on this system.".into()),
        }
    }

    /// opens only a completed MP4 inside the app-owned clips folder.
    fn play_media(&mut self, path: &Path) -> Result<(), String> {
        let data_dir = self.data_dir.as_ref()
            .ok_or_else(|| "The application data folder isn't available on this system.".to_owned())?;
        let folder = data_dir.join("clips").canonicalize()
            .map_err(|error| format!("Could not locate the clips folder: {error}"))?;
        let selected = path.canonicalize()
            .map_err(|error| format!("Could not locate the selected MP4 clip: {error}"))?;
        let valid_extension = selected.extension().and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("mp4"));
        if selected.parent() != Some(folder.as_path()) || !selected.is_file() || !valid_extension {
            return Err("For safety, only MP4 files directly inside the application's clips folder can be opened here.".into());
        }
        let mut child = if cfg!(windows) {
            std::process::Command::new("explorer.exe")
                .arg(&selected)
                .spawn()
                .map_err(|error| format!("Could not open the MP4 clip: {error}"))?
        } else if cfg!(target_os = "macos") {
            std::process::Command::new("open")
                .arg(&selected)
                .spawn()
                .map_err(|error| format!("Could not open the MP4 clip: {error}"))?
        } else {
            std::process::Command::new("xdg-open")
                .arg(&selected)
                .spawn()
                .map_err(|error| format!("Could not open the MP4 clip: {error}"))?
        };
        drop(std::thread::spawn(move || child.wait()));
        self.menus.toast = Some((format!("Opening clip: {}", selected.file_name().unwrap_or_default().to_string_lossy()), Instant::now()));
        Ok(())
    }

    /// removes only PNG screenshots or completed MP4 clips inside their app-owned folders.
    fn delete_media(&mut self, path: &Path) -> Result<(), String> {
        let data_dir = self.data_dir.as_ref()
            .ok_or_else(|| "The application data folder isn't available on this system.".to_owned())?;
        let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or_default();
        let (directory_name, label, valid_extension) = if extension.eq_ignore_ascii_case("png") {
            ("screenshots", "screenshot", true)
        } else if extension.eq_ignore_ascii_case("mp4") {
            ("clips", "MP4 clip", true)
        } else {
            ("", "media", false)
        };
        if !valid_extension {
            return Err("Only PNG screenshots and MP4 clips can be deleted from the Media Gallery.".into());
        }
        let folder = data_dir.join(directory_name).canonicalize()
            .map_err(|error| format!("Could not locate the {directory_name} folder: {error}"))?;
        let selected = path.canonicalize()
            .map_err(|error| format!("Could not locate the selected media file: {error}"))?;
        if selected.parent() != Some(folder.as_path()) || !selected.is_file() {
            return Err(format!("For safety, only {label} files directly inside the application's {directory_name} folder can be deleted here."));
        }
        std::fs::remove_file(&selected)
            .map_err(|error| format!("Could not delete the {label}: {error}"))?;
        let preview_is_deleted = self.menus.selected_media_path.as_ref()
            .and_then(|preview| preview.canonicalize().ok())
            .as_ref() == Some(&selected);
        if preview_is_deleted {
            self.menus.selected_media_path = None;
            self.menus.media_preview_texture = None;
            self.menus.media_preview_loading = None;
            self.menus.media_preview_error = None;
        }
        self.menus.toast = Some((
            format!("Deleted {label}: {}", selected.file_name().unwrap_or_default().to_string_lossy()),
            Instant::now(),
        ));
        Ok(())
    }

    /// newest-first list of PNG screenshots and MP4 clips in their app-owned folders.
    fn media_entries(&self) -> Vec<menus::MediaEntry> {
        let Some(data_dir) = &self.data_dir else { return Vec::new() };
        let mut found = Vec::new();
        for (folder_name, kind) in [
            ("screenshots", menus::MediaKind::Screenshot),
            ("clips", menus::MediaKind::Clip),
        ] {
            let directory = data_dir.join(folder_name);
            let Ok(entries) = std::fs::read_dir(directory) else { continue };
            for entry in entries.flatten() {
                let path = entry.path();
                let valid = match kind {
                    menus::MediaKind::Screenshot => path.extension().and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("png")),
                    menus::MediaKind::Clip => path.extension().and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("mp4")),
                };
                if !entry.file_type().is_ok_and(|file_type| file_type.is_file()) || !valid {
                    continue;
                }
                let Ok(metadata) = entry.metadata() else { continue };
                let modified_at = metadata.modified().ok();
                let bytes = metadata.len();
                let size = if bytes < 1024 {
                    format!("{bytes} B")
                } else if bytes < 1024 * 1024 {
                    format!("{:.1} KiB", bytes as f64 / 1024.0)
                } else {
                    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
                };
                let modified = modified_at.map(ago).unwrap_or_else(|| "date unavailable".to_owned());
                let name = path.file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
                    .unwrap_or_else(|| match kind {
                        menus::MediaKind::Screenshot => "Screenshot".to_owned(),
                        menus::MediaKind::Clip => "Gameplay clip".to_owned(),
                    });
                found.push((modified_at, menus::MediaEntry { path, name, size, modified, kind }));
            }
        }
        found.sort_by(|left, right| right.0.cmp(&left.0));
        found.into_iter().map(|(_, entry)| entry).collect()
    }

    /// removes only an inactive .zkr/.txt recording inside the app-owned replay folder.
    fn delete_recording(&mut self, path: &Path) -> Result<(), String> {
        let data_dir = self.data_dir.as_ref()
            .ok_or_else(|| "The application data folder isn't available on this system.".to_owned())?;
        if self.game.as_ref().is_some_and(|game| {
            game.recording_path.as_deref() == Some(path) || game.replay_path.as_deref() == Some(path)
        }) {
            return Err("Stop the active input recording or replay before deleting its file.".into());
        }
        let folder = data_dir.join("replays").canonicalize()
            .map_err(|error| format!("Could not locate the recordings folder: {error}"))?;
        let selected = path.canonicalize()
            .map_err(|error| format!("Could not locate the selected recording: {error}"))?;
        let valid_extension = matches!(selected.extension().and_then(|ext| ext.to_str()), Some("zkr" | "txt"));
        if selected.parent() != Some(folder.as_path()) || !selected.is_file() || !valid_extension {
            return Err("For safety, only .zkr or .txt files directly inside the application's recordings folder can be deleted here.".into());
        }
        std::fs::remove_file(&selected).map_err(|error| format!("Could not delete the input recording: {error}"))?;
        self.menus.toast = Some((format!("Deleted input recording: {}", selected.file_name().unwrap_or_default().to_string_lossy()), Instant::now()));
        Ok(())
    }

    fn recording_entries(&self) -> Vec<menus::RecordingEntry> {
        let Some(data_dir) = &self.data_dir else { return Vec::new() };
        let directory = data_dir.join("replays");
        let Ok(entries) = std::fs::read_dir(directory) else { return Vec::new() };
        let mut found = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() || !path.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("zkr") || ext.eq_ignore_ascii_case("txt")) {
                continue;
            }
            let Ok(metadata) = entry.metadata() else { continue };
            let modified = metadata.modified().ok();
            let size = metadata.len();
            let size_text = if size < 1024 {
                format!("{size} B")
            } else if size < 1024 * 1024 {
                format!("{:.1} KiB", size as f64 / 1024.0)
            } else {
                format!("{:.1} MiB", size as f64 / (1024.0 * 1024.0))
            };
            let modified_text = modified.map(ago).unwrap_or_else(|| "date unavailable".to_owned());
            let name = path.file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_else(|| "Input recording".to_owned());
            found.push((modified, menus::RecordingEntry { path, name, size: size_text, modified: modified_text }));
        }
        found.sort_by(|a, b| b.0.cmp(&a.0));
        found.into_iter().map(|(_, entry)| entry).collect()
    }

    /// the id of the running game, none without one, or with the test
    /// pattern.
    fn program_id(&self) -> Option<u64> {
        Some(self.game.as_ref()?.system.title.as_ref()?.program_id())
    }

    /// Refresh the library's independent LayeredFS package list after a user action.
    fn refresh_managed_mods(&mut self, program_id: u64) {
        self.menus.managed_mods = self.data_dir.as_deref()
            .map(|data| zakuro_core::mods::managed_mods(data, program_id))
            .unwrap_or_default();
        self.menus.installed_gamebanana_ids = self.data_dir.as_deref()
            .map(|data| zakuro_core::mods::installed_gamebanana_mod_ids(data, program_id))
            .unwrap_or_default();
    }

    /// Refresh the CTGP-7 character-pack list and GameBanana install badges.
    fn refresh_managed_chpacks(&mut self) {
        self.menus.managed_chpacks = self.data_dir.as_deref()
            .map(zakuro_core::mods::managed_chpacks)
            .unwrap_or_default();
        let program_id = self.menus.mods_game.as_ref()
            .map(|(id, _)| *id)
            .unwrap_or(0x0004_0000_0003_0800);
        self.menus.installed_gamebanana_ids = self.data_dir.as_deref()
            .map(|data| zakuro_core::mods::installed_gamebanana_mod_ids(data, program_id))
            .unwrap_or_default();
    }

    fn load_gamebanana_categories(&mut self) {
        if self.gamebanana_categories_loading || !self.gamebanana_categories.is_empty() {
            return;
        }
        self.gamebanana_categories_loading = true;
        let sender = self.gamebanana_task_tx.clone();
        std::thread::spawn(move || {
            let result = zakuro_core::mods::gamebanana_mod_categories();
            let _ = sender.send(GameBananaTaskMessage::Categories { result });
        });
    }

    fn search_gamebanana_mods(&mut self, query: String, category: Option<u64>, page: usize) {
        if self.gamebanana_feed_loading {
            return;
        }
        self.gamebanana_feed_loading = true;
        self.gamebanana_feed_error = None;
        let sender = self.gamebanana_task_tx.clone();
        std::thread::spawn(move || {
            let result = zakuro_core::mods::search_gamebanana_mods(&query, category, page);
            let _ = sender.send(GameBananaTaskMessage::Search { query, category, page, result });
        });
    }

    fn download_gamebanana_mod(&mut self, id: u64, name: String) {
        if self.gamebanana_installing.is_some() {
            return;
        }
        let Some(data_dir) = self.data_dir.clone() else {
            self.menus.message = Some("The application data folder isn't available on this system.".into());
            return;
        };
        let program_id = self.menus.mods_game.as_ref()
            .map(|(id, _)| *id)
            .unwrap_or(0x0004_0000_0003_0800);
        self.gamebanana_installing = Some(id);
        let sender = self.gamebanana_task_tx.clone();
        std::thread::spawn(move || {
            let result = zakuro_core::mods::download_install_gamebanana_mod(&data_dir, program_id, id);
            let _ = sender.send(GameBananaTaskMessage::Install { name, result });
        });
    }

    fn poll_gamebanana_tasks(&mut self) {
        while let Ok(message) = self.gamebanana_task_rx.try_recv() {
            match message {
                GameBananaTaskMessage::Categories { result } => {
                    self.gamebanana_categories_loading = false;
                    match result {
                        Ok(categories) => self.gamebanana_categories = categories,
                        Err(error) => {
                            self.gamebanana_feed_error = Some(format!("Could not load GameBanana categories: {error}"));
                        }
                    }
                }
                GameBananaTaskMessage::Search { query: _, category: _, page, result } => {
                    self.gamebanana_feed_loading = false;
                    match result {
                        Ok(feed) => {
                            self.gamebanana_feed = feed.items;
                            self.gamebanana_feed_total = feed.total_count;
                            self.gamebanana_feed_per_page = feed.per_page;
                            self.gamebanana_feed_page = feed.page;
                            self.gamebanana_feed_error = None;
                        }
                        Err(error) => {
                            self.gamebanana_feed.clear();
                            self.gamebanana_feed_error = Some(error);
                            self.gamebanana_feed_page = page;
                        }
                    }
                }
                GameBananaTaskMessage::Install { name, result } => {
                    self.gamebanana_installing = None;
                    match result {
                        Ok(report) => {
                            if let Some((program_id, _)) = self.menus.mods_game.clone() {
                                self.refresh_managed_mods(program_id);
                            }
                            self.refresh_managed_chpacks();
                            let is_character_pack = report.kind == zakuro_core::mods::GameBananaInstallKind::CharacterPacks;
                            let location = match report.kind {
                                zakuro_core::mods::GameBananaInstallKind::LayeredFs =>
                                    "LayeredFS mods folder".to_owned(),
                                zakuro_core::mods::GameBananaInstallKind::CharacterPacks =>
                                    "CTGP-7 Characters folder".to_owned(),
                            };
                            let plugin_available = is_character_pack && self.data_dir.as_deref()
                                .is_some_and(zakuro_core::mods::ctgp_plugin_available);
                            let plugin_enabled = is_character_pack && self.settings.plugins_3gx_enabled;
                            let next_step = if !is_character_pack {
                                "The mod takes effect next time the game starts."
                            } else if !plugin_available {
                                "CTGP-7.3gx was not found, so the pack is stored but cannot be loaded until the CTGP-7 plugin/resources are installed."
                            } else if !plugin_enabled {
                                "3GX loading was left disabled. Enable it manually in Compatibility settings only if you want to test CTGP-7."
                            } else {
                                "Your existing 3GX setting is already enabled; restart the game to load the character."
                            };
                            self.menus.toast = Some((
                                format!("Installed or updated {} file(s) from {name} in {location}. {next_step}", report.installed.len()),
                                Instant::now(),
                            ));
                        }
                        Err(error) => self.menus.message = Some(format!("Could not install {name}: {error}")),
                    }
                }
            }
        }
    }

    /// the console's settings for a game, from the command line and the
    /// settings it plays with.
    fn config(&self, settings: &Settings) -> Config {
        let interpret = self.options.interpreter || !settings.recompiled;
        Config {
            new3ds: self.options.new3ds,
            data_dir: self.data_dir.clone(),
            language: settings.language.code(),
            network_provider: settings.network_provider,
            auto_repair_uidhmac: settings.auto_repair_uidhmac,
            recompiled: self.options.recompiled.clone().filter(|_| !interpret).map(Into::into),
            linked: self.linked.filter(|_| !interpret),
            find_recompiled: !interpret,
            hardware_renderer: self.options.hardware_rasterizer.unwrap_or(settings.hardware_rasterizer),
            gpu_vertex_shaders: settings.vertex_shading.gpu_override(),
            mods_enabled: settings.mods_enabled,
            mute_music: settings.mute_music,
            mute_sound_effects: settings.mute_sound_effects,
            plugins_3gx_enabled: settings.plugins_3gx_enabled,
            texture_packs: settings.texture_packs,
            interpolate: settings.frame_interpolation,
            enhancements: settings
                .enhancements
                .iter()
                .filter_map(|(id, names)| Some((u64::from_str_radix(id, 16).ok()?, names.clone())))
                .collect(),
            resolution: settings.resolution,
            device: self.backend.as_ref().and_then(Backend::shared_device),
            username: self.nickname(),
            console_id: settings.console_id,
            mii: settings.mii.clone(),
            slider_3d: settings.slider_3d(),
            ..Config::default()
        }
    }

    /// starts what the command line asks for, the test pattern or a game.
    fn start(&mut self) {
        if self.options.test_pattern {
            // the test pattern has no CPU program to run, paused keeps just
            // presenting what is there
            let system = paint_test_pattern(self.config(&self.settings));
            self.game = Some(Running::new(system, PathBuf::new(), "test pattern".to_owned()));
            self.paused = true;
        } else if let Some(rom) = self.options.rom.clone() {
            if let Err(error) = self.play(Path::new(&rom)) {
                eprintln!("Mario Kart 7 Recomp: {error}");
                std::process::exit(1);
            }
        }
        if self.options.profile {
            if let Some(game) = &mut self.game {
                game.system.enable_profiler();
            }
        }
    }

    /// starts the game at path, retaining the environment-variable interface for automation.
    fn play(&mut self, path: &Path) -> Result<(), String> {
        let record = std::env::var_os("ZAKURO_RECORD").map(PathBuf::from);
        let replay = std::env::var_os("ZAKURO_REPLAY").map(PathBuf::from);
        self.play_with_session(path, record, replay)
    }

    /// starts a game normally or with an explicitly selected input session.
    fn play_with_session(
        &mut self,
        path: &Path,
        record: Option<PathBuf>,
        replay: Option<PathBuf>,
    ) -> Result<(), String> {
        // Finish the previous session before replacing its game, so an MP4
        // can never contain frames or audio from two different titles.
        if self.clip_capture.is_some() {
            self.stop_clip_capture().map_err(|error| format!("Could not finalize the previous gameplay clip: {error}"))?;
        }
        self.playtime.end_session();
        // the old game and what it holds on the GPU go first, its sound too,
        // and the overlay's line about it
        self.game = None;
        self.overlay_corner = None;
        if let Some(audio) = &self.audio {
            audio.clear();
        }
        // a Download Play guest goes with the game
        self.dlp_guest = None;
        // one from the command line isn't in the library, or not yet, and
        // a Download Play child listed apart from its game is there with no id
        let known = self.library.games.iter().find(|game| game.path == path && game.problem.is_none()).map(|game| game.program_id);
        let program_id = known.or_else(|| Some(zakuro_fs::Title::load(path).ok()?.program_id()));
        if program_id.is_some_and(|id| !library::supports_game(id)) {
            return Err("This build only supports Mario Kart 7 (Japan, Europe, USA, Korea and Taiwan releases).".to_owned());
        }
        self.active = self.settings.for_game(program_id);
        if self.active.unlocked_fps && self.active.vsync {
            self.active.frame_interpolation = true;
        }
        let started = self.start_game_with_session(path, record, replay);
        if started.is_err() {
            self.active = self.settings.clone();
        }
        self.apply_layout();
        started
    }

    /// loads the game with the optional input recording or replay session.
    fn start_game_with_session(
        &mut self,
        path: &Path,
        record: Option<PathBuf>,
        replay_path: Option<PathBuf>,
    ) -> Result<(), String> {
        let mut config = self.config(&self.active);
        config.wireless_reboot = self.wireless_reboot.take();
        // the update, DLC and Download Play child found with the game in
        // the library
        if let Some(game) = self.library.games.iter().find(|game| game.path == path) {
            config.update = game.update.as_ref().map(|update| update.path.clone());
            config.dlc = game.dlc.iter().map(|dlc| dlc.path.clone()).collect();
            config.dlp_child = game.dlp_child.as_ref().map(|child| child.path.clone());
        } else if let Some((update, dlc, dlp_child)) = library::addons_beside(path) {
            // one from the command line starts before the library's scan is
            // in, or isn't in its folder: what's next to it goes with it
            config.update = update.map(|update| update.path);
            config.dlc = dlc.into_iter().map(|dlc| dlc.path).collect();
            config.dlp_child = dlp_child.map(|child| child.path);
        }
        // A recording starts at a known clock; playback restores that clock.
        let clock = zakuro_core::memory::config::host_clock();
        if record.is_some() {
            config.clock = Some(clock);
        }
        let replay = match replay_path.as_ref() {
            Some(file) => {
                let replay = zakuro_core::replay::Replay::open(file)
                    .map_err(|error| format!("could not read {}, {error}", file.display()))?;
                log::info!("playing back the inputs in {}", file.display());
                config.clock = Some(replay.clock());
                Some(replay)
            }
            None => None,
        };
        let system = loader::load(path, config).map_err(|error| format!("could not open {}, {error}", path.display()))?;
        let outdated = system.recompiled.as_ref().is_some_and(|code| code.outdated());
        let character_pack_count = self.data_dir.as_deref()
            .map(zakuro_core::mods::managed_chpacks)
            .unwrap_or_default()
            .len();
        let ctgp_plugin_available = self.data_dir.as_deref()
            .is_some_and(zakuro_core::mods::ctgp_plugin_available);
        let plugin_load_note = if character_pack_count > 0 && !ctgp_plugin_available {
            Some("CTGP-7 character packs are installed, but CTGP-7.3gx is missing from the application's guest SD-card folder. The packs will not appear until the complete CTGP-7 resources are installed.".to_owned())
        } else if character_pack_count > 0 && !system.config.plugins_3gx_enabled {
            Some("CTGP-7 character packs are installed, but 3GX plugin loading is disabled. Enable it in Compatibility settings and restart Mario Kart 7.".to_owned())
        } else if let Some(error) = system.services.plgldr.load_error.clone() {
            Some(format!("3GX plugin loading failed: {error}"))
        } else if character_pack_count > 0 && !system.services.plgldr.plugin_loaded {
            Some("CTGP-7 character packs are installed and the plugin file is present, but the 3GX loader did not start it. Check the matching regional v1.2 update and the zakuro.log diagnostics.".to_owned())
        } else {
            None
        };
        // the settings ask for the 3D on the GPU, but Vulkan didn't start:
        // only the log said so, while the game ran slowly
        let in_software = system.config.hardware_renderer && !system.gpu.draws_on_gpu();
        let name = self
            .library
            .games
            .iter()
            .find(|game| game.path == path)
            .map(|game| game.name.clone())
            .or_else(|| Some(library::Smdh::parse(system.title.as_ref()?.exefs_file("icon")?)?.name).filter(|name| !name.is_empty()))
            .or_else(|| path.file_stem().map(|stem| stem.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let mut game = Running::new(system, path.to_owned(), name);
        game.replay = replay;
        game.replay_path = replay_path;
        game.recording_path = record.clone();
        if let Some(record) = record {
            match zakuro_core::replay::Recorder::create(&record, clock) {
                Ok(recorder) => {
                    log::info!("recording the inputs to {}", record.display());
                    game.recorder = Some(recorder);
                }
                Err(error) => log::warn!("could not record to {}, {error}", record.display()),
            }
        }
        // both can be so, and the GPU's is what explains a slow game
        let notes: Vec<String> = [
            in_software.then(|| GPU_FALLBACK.to_owned()),
            outdated.then(|| {
                format!(
                    "{} was recompiled by an older version of Mario Kart 7 Recomp. Recompile it again from the library to get the newest improvements.",
                    game.name
                )
            }),
            plugin_load_note,
        ]
        .into_iter()
        .flatten()
        .collect();
        if !notes.is_empty() {
            self.menus.message = Some(notes.join("\n\n"));
        }
        self.game = Some(game);
        if !path.as_os_str().is_empty() {
            self.playtime.begin_session();
        }
        // the new game's cameras see what the settings say, and it plays
        // in the room the player is in
        self.camera = None;
        self.apply_camera();
        self.microphone = None;
        self.apply_microphone();
        self.link_room();
        // nothing left open holds the game back
        self.menus.menu_open = false;
        self.menus.settings_open = false;
        self.menus.game_settings = None;
        self.menus.recordings_open = false;
        self.keyboard.release();
        self.paused = false;
        self.next_frame = Instant::now();
        Ok(())
    }

    fn back_to_library(&mut self) {
        self.playtime.end_session();
        if self.clip_capture.is_some() {
            if let Err(error) = self.stop_clip_capture() { self.menus.message = Some(error); }
        }
        self.game = None;
        self.overlay_corner = None;
        if let Some(room) = &self.room {
            room.playing("");
        }
        if let Some(audio) = &self.audio {
            audio.clear();
        }
        self.menus.menu_open = false;
        self.keyboard.release();
        // what the game had of its own goes with it
        self.active = self.settings.clone();
        self.apply_layout();
    }

    /// arranges the screens another way, for the running game alone when it
    /// has an arrangement of its own.
    fn set_layout(&mut self, layout: Screens) {
        let own = self.program_id().and_then(|id| self.settings.per_game.get_mut(&settings::game_key(id)));
        match own.filter(|own| own.layout.is_some()) {
            Some(own) => own.layout = Some(layout),
            None => self.settings.layout = layout,
        }
        self.settings.save();
        self.active = self.settings.for_game(self.program_id());
        self.apply_layout();
    }

    fn key(&mut self, event: KeyEvent, consumed: bool) {
        let pressed = event.state == ElementState::Pressed;
        let PhysicalKey::Code(code) = event.physical_key else { return };
        // Escape leaves a controller binding waiting for a button as it was
        if pressed && code == KeyCode::Escape && self.menus.rebinding_pad.take().is_some() {
            return;
        }
        // a binding waiting for a key takes it, Escape leaves it as it was
        if let (true, Some(index)) = (pressed, self.menus.rebinding) {
            self.menus.rebinding = None;
            if code != KeyCode::Escape {
                if let Some((_, key)) = self.settings.keys.all_mut().into_iter().nth(index) {
                    *key = code;
                }
                self.apply_settings();
            }
            return;
        }
        if code == KeyCode::Tab && !event.repeat && !self.settings.keys.binds(KeyCode::Tab) {
            // fast forward while it is held
            self.fast_forward_key = pressed && self.game.is_some();
        }
        if pressed && !event.repeat {
            match code {
                KeyCode::Escape if self.game.is_some() => {
                    self.menus.menu_open = !self.menus.menu_open;
                    self.keyboard.release();
                    return;
                }
                KeyCode::F2 => {
                    self.settings.mute = !self.settings.mute;
                    self.settings.save();
                    self.apply_volume();
                    self.menus.toast = Some((
                        format!("Sound {}", if self.settings.mute { "muted" } else { "unmuted" }),
                        Instant::now(),
                    ));
                }
                KeyCode::F4 if self.game.is_some() => {
                    self.fast_forward_toggle = !self.fast_forward_toggle;
                    self.menus.toast = Some((
                        format!("Fast forward {}", if self.fast_forward_toggle { "on" } else { "off" }),
                        Instant::now(),
                    ));
                    return;
                }
                KeyCode::F3 => {
                    self.settings.show_fps = !self.settings.show_fps;
                    self.settings.save();
                    self.menus.toast = Some((
                        format!("Performance HUD {}", if self.settings.show_fps { "on" } else { "off" }),
                        Instant::now(),
                    ));
                }
                KeyCode::F1 => {
                    self.paused = !self.paused;
                    log::info!("{}", if self.paused { "paused" } else { "resumed" });
                }
                KeyCode::F9 => self.set_layout(self.active.layout.next()),
                KeyCode::F10 if self.active.layout.other_screen() != self.active.layout => self.set_layout(self.active.layout.other_screen()),
                KeyCode::F11 if (self.modifiers.control_key() || self.modifiers.super_key()) && self.game.is_some() => {
                    if let Err(error) = self.save_screenshot() { self.menus.message = Some(error); }
                    return;
                }
                KeyCode::F11 => self.toggle_fullscreen(),
                KeyCode::F12 if (self.modifiers.control_key() || self.modifiers.super_key()) && self.game.is_some() => {
                    if self.clip_capture.is_some() {
                        if let Err(error) = self.stop_clip_capture() { self.menus.message = Some(error); }
                    } else if let Err(error) = self.start_clip_capture() {
                        self.menus.message = Some(error);
                    }
                    return;
                }
                KeyCode::F12 if self.game.is_some() => {
                    if self.game.as_ref().is_some_and(|game| game.recorder.is_some()) {
                        if let Err(error) = self.stop_recording() {
                            self.menus.message = Some(error);
                        }
                    } else if let Err(error) = self.start_recording() {
                        self.menus.message = Some(error);
                    }
                    return;
                }
                KeyCode::F5 if self.game.is_some() => self.save_state(),
                KeyCode::F6 if self.game.is_some() => {
                    self.menus.slot = if self.menus.slot <= 1 { 9 } else { self.menus.slot - 1 };
                    self.menus.toast = Some((format!("Save slot {}", self.menus.slot), Instant::now()));
                }
                KeyCode::F7 if self.game.is_some() => {
                    self.menus.slot = self.menus.slot % 9 + 1;
                    self.menus.toast = Some((format!("Save slot {}", self.menus.slot), Instant::now()));
                }
                KeyCode::F8 if self.game.is_some() => self.load_state(),
                _ => {}
            }
        }
        let to_game = self.game.is_some()
            && !self.menus.over_game()
            && !consumed
            && !self.gui.as_ref().is_some_and(Gui::wants_keyboard);
        // blowing into the microphone while M is held
        if code == KeyCode::KeyM && !event.repeat && !self.settings.keys.binds(KeyCode::KeyM) && (to_game || !pressed) {
            self.blow(pressed);
        }
        // letting go always gets through, so that no button stays held
        if to_game || !pressed {
            self.keyboard.key(event.physical_key, pressed);
        }
    }

    /// takes in the controllers' buttons, a binding waiting for one takes
    /// it, and Home opens and closes the menu over the game.
    fn poll_gamepads(&mut self) {
        let pressed = self.gamepads.poll();

        // Unknown controls still have a stable raw HID code and device UUID.
        // Store that binding directly instead of trying to turn it into a
        // standard gilrs::Button.
        if let Some(raw) = self.gamepads.take_raw_button() {
            if let Some(index) = self.menus.rebinding_pad.take() {
                if let Some(key) = PadKey::from_index(index) {
                    if let Some((_, bound)) = self.settings.pad.all_mut().into_iter().nth(index) {
                        *bound = gilrs::Button::Unknown;
                    }
                    self.settings.pad.raw.retain(|binding| binding.key != key);
                    self.settings.pad.raw.push(RawPadBinding {
                        key,
                        device_id: raw.device_id,
                        device_name: raw.device_name.clone(),
                        code: raw.code,
                        axis_direction: None,
                    });
                    self.menus.rebinding_wheel = None;
                    self.menus.toast = Some((
                        format!("Bound {} to {} (raw HID)", key.name(), raw.device_name),
                        Instant::now(),
                    ));
                    self.apply_settings();
                }
            }
        }

        if let Some(raw) = self.gamepads.take_raw_axis() {
            if let Some(index) = self.menus.rebinding_pad.take() {
                if let Some(key) = PadKey::from_index(index) {
                    if let Some((_, bound)) = self.settings.pad.all_mut().into_iter().nth(index) {
                        *bound = gilrs::Button::Unknown;
                    }
                    self.settings.pad.raw.retain(|binding| binding.key != key);
                    self.settings.pad.raw.push(RawPadBinding {
                        key,
                        device_id: raw.device_id,
                        device_name: raw.device_name.clone(),
                        code: raw.code,
                        axis_direction: Some(raw.direction),
                    });
                    self.menus.rebinding_wheel = None;
                    self.menus.toast = Some((
                        format!("Bound {} to {} (raw axis {})", key.name(), raw.device_name, if raw.direction > 0 { "+" } else { "-" }),
                        Instant::now(),
                    ));
                    self.apply_settings();
                }
            }
        }

        for button in pressed {
            if let Some(index) = self.menus.rebinding_pad.take() {
                if let Some(key) = PadKey::from_index(index) {
                    if let Some((_, bound)) = self.settings.pad.all_mut().into_iter().nth(index) {
                        *bound = button;
                    }
                    self.settings.pad.raw.retain(|binding| binding.key != key);
                }
                self.menus.rebinding_wheel = None;
                self.apply_settings();
            } else if button == gilrs::Button::Mode && self.game.is_some() {
                self.menus.menu_open = !self.menus.menu_open;
                self.keyboard.release();
            }
        }

        if let (Some(index), Some(axis)) = (self.menus.rebinding_wheel, self.gamepads.take_axis()) {
            let device_id = axis.device_id;
            let device_name = axis.device_name.clone();
            self.settings.wheel.device_id = Some(device_id);
            self.settings.wheel.device_name = Some(device_name.clone());
            self.settings.wheel.enabled = true;
            match index {
                0 => {
                    self.settings.wheel.steering = Some(axis.code);
                    self.settings.wheel.steering_device_id = Some(device_id);
                    self.settings.wheel.steering_device_name = Some(device_name.clone());
                }
                1 => {
                    self.settings.wheel.accelerator = Some(axis.code);
                    self.settings.wheel.accelerator_device_id = Some(device_id);
                    self.settings.wheel.accelerator_device_name = Some(device_name.clone());
                }
                2 => {
                    self.settings.wheel.brake = Some(axis.code);
                    self.settings.wheel.brake_device_id = Some(device_id);
                    self.settings.wheel.brake_device_name = Some(device_name.clone());
                }
                _ => {}
            }
            self.menus.rebinding_wheel = None;
            self.menus.toast = Some((format!("Bound {} to {}", ["steering", "accelerator", "brake"].get(index).copied().unwrap_or("wheel"), axis.device_name), Instant::now()));
            self.apply_settings();
        }
    }

    /// whether the pointer is busy with something other than the game.
    fn pointer_taken(&self, consumed: bool) -> bool {
        consumed || self.game.is_none() || self.menus.menu_open || self.gui.as_ref().is_some_and(Gui::wants_pointer)
    }

    /// touches the bottom screen while the button is down over it.
    fn touch(&mut self) {
        let Some(window) = &self.window else { return };
        let size = window.inner_size();
        let (_, bottom) = layout(size.width, size.height, self.layout.screens(), self.orientation.screen_orientation(), self.top_shape.width(), self.active.integer_scale);
        // with the top screen alone there is nothing to touch
        let Some(bottom) = bottom else {
            self.keyboard.touch(None);
            return;
        };
        let x = self.cursor.0 - bottom.x;
        let y = self.cursor.1 - bottom.y;
        let inside = x >= 0.0 && y >= 0.0 && x < bottom.width && y < bottom.height;
        self.keyboard.touch((self.mouse_down && inside).then(|| {
            let (u, v) = (x / bottom.width, y / bottom.height);
            let (u, v) = match self.orientation {
                Orientation::North => (u, v),
                Orientation::East => (v, 1.0 - u),
                Orientation::South => (1.0 - u, 1.0 - v),
                Orientation::West => (1.0 - v, u),
            };
            (((u * 320.0) as u16).min(319), ((v * 240.0) as u16).min(239))
        }));
    }

    /// tilts the console while the right button is held, toward where the
    /// pointer went and by how far, as Citra's motion emulation does,
    /// which titles were tried with. letting go stands it upright again.
    fn tilt(&mut self) {
        // radians a pixel, and the furthest it goes, a quarter turn
        const PER_PIXEL: f32 = 0.01;
        let tilt = match (self.tilting_from, &self.window) {
            (Some((x, y)), Some(window)) => {
                let scale = window.scale_factor() as f32;
                let (dx, dy) = ((self.cursor.0 - x) / scale, (self.cursor.1 - y) / scale);
                let distance = dx.hypot(dy);
                let angle = (distance * PER_PIXEL).min(std::f32::consts::FRAC_PI_2);
                if distance > 0.0 { [dx / distance * angle, dy / distance * angle] } else { [0.0; 2] }
            }
            _ => [0.0; 2],
        };
        self.keyboard.tilt(tilt);
    }

    fn toggle_fullscreen(&mut self) {
        if let Some(window) = &self.window {
            let full = window.fullscreen().is_some();
            if !full {
                self.maximized_before_full_screen = window.is_maximized();
                self.resize_after_full_screen = false;
            }
            window.set_fullscreen((!full).then_some(Fullscreen::Borderless(None)));
            // the layout may have changed meanwhile, which full screen kept
            // the window's size through. a window maximized before comes
            // back maximized, resizing it would take it out of that
            if full && self.resize_after_full_screen && !self.maximized_before_full_screen {
                let _ = window.request_inner_size(self.window_size());
            }
        }
    }

    fn apply_volume(&self) {
        if let Some(audio) = &self.audio {
            audio.set_volume(if self.settings.mute { 0.0 } else { self.settings.volume });
        }
    }

    /// the current monitor can present 60Hz guest frames with one
    /// interpolated image between them only at roughly 120Hz or faster.
    fn high_refresh_display(&self) -> bool {
        self.window.as_ref()
            .and_then(|window| window.current_monitor())
            .and_then(|monitor| monitor.refresh_rate_millihertz())
            .is_some_and(|refresh| refresh >= 115_000)
    }

    /// saves the settings and puts to use what can change right away.
    fn apply_settings(&mut self) {
        self.settings.save();
        self.active = self.settings.for_game(self.program_id());
        if self.active.unlocked_fps && self.active.vsync {
            // Keep guest time at 59.83Hz and let supported GPU interpolation
            // fill the extra VSync refreshes on high-refresh displays.
            self.active.frame_interpolation = true;
        }
        if let Some(backend) = &mut self.backend {
            if let Err(error) = backend.set_vsync(self.settings.vsync) {
                log::warn!("could not apply unlocked frame pacing: {error}");
                self.menus.message = Some(format!("The display could not change its frame-pacing mode: {error}"));
            }
        }
        if let Some(game) = &mut self.game {
            game.system.config.mii = self.settings.mii.clone();
            if game.system.gpu.interpolates() != self.active.frame_interpolation {
                let on = game.system.set_interpolation(self.active.frame_interpolation);
                log::info!("frame interpolation {}", if on { "on" } else { "off" });
            }
            // games read the 3D slider every frame
            let slider = self.active.slider_3d();
            if game.system.config.slider_3d != slider {
                game.system.set_slider_3d(slider);
            }
        }
        self.apply_camera();
        self.apply_microphone();
        self.keyboard.set_keys(self.settings.keys.clone());
        self.gamepads.set_buttons(self.settings.pad.clone());
        self.apply_volume();
        self.apply_layout();
    }

    /// gives the running game's cameras what the settings say they see,
    /// when it is not what they have.
    fn apply_camera(&mut self) {
        let wanted = (self.settings.camera, self.settings.camera_picture.clone());
        let Some(game) = &mut self.game else { return };
        if self.camera.as_ref() == Some(&wanted) {
            return;
        }
        game.system.camera = match &wanted {
            (CameraSource::Webcam, _) => Some(Box::new(camera::Webcam::default())),
            (CameraSource::Picture, Some(path)) => match camera::picture(path) {
                Ok(picture) => {
                    log::info!("the cameras see {}", path.display());
                    Some(Box::new(picture))
                }
                Err(error) => {
                    self.menus.message = Some(error);
                    None
                }
            },
            _ => None,
        };
        self.camera = Some(wanted);
    }

    /// gives the running game's microphone what the settings say it hears,
    /// when it is not what it has.
    fn apply_microphone(&mut self) {
        let wanted = self.settings.microphone;
        let Some(game) = &mut self.game else { return };
        if self.microphone == Some(wanted) {
            return;
        }
        let device = wanted == MicrophoneSource::Computer;
        let mut microphone = microphone::HostMicrophone::new(device, self.blowing.clone());
        // a game listening already goes on listening to the new one
        if game.system.services.mic.is_sampling() {
            zakuro_core::microphone::Microphone::sampling(&mut microphone, true);
        }
        game.system.microphone = Some(Box::new(microphone));
        self.microphone = Some(wanted);
    }

    /// starts or stops blowing into the microphone.
    fn blow(&mut self, on: bool) {
        if self.blowing.swap(on, std::sync::atomic::Ordering::Relaxed) != on {
            log::debug!("{} into the microphone", if on { "blowing" } else { "no longer blowing" });
        }
    }

    /// puts the screens' arrangement and the window scale to use, sizing
    /// the window to them.
    fn apply_layout(&mut self) {
        if let Some(backend) = &mut self.backend {
            backend.set_top_width(self.active.top_shape.width());
            backend.set_scaling(self.active.filter.screens(), self.active.integer_scale);
            backend.set_stereo(self.active.stereo());
        }
        let scale = if self.options.scale.is_none() { self.active.scale.max(1) } else { self.scale };
        if scale != self.scale || self.active.layout != self.layout || self.active.orientation != self.orientation || self.active.top_shape != self.top_shape {
            self.scale = scale;
            self.layout = self.active.layout;
            self.orientation = self.active.orientation;
            self.top_shape = self.active.top_shape;
            if let Some(backend) = &mut self.backend {
                backend.set_layout(self.layout.screens());
                backend.set_orientation(self.orientation.screen_orientation());
            }
            // a full screen or maximized window keeps its size, resizing
            // it would take it out of that, full screen fits it on leaving
            match &self.window {
                Some(window) if window.fullscreen().is_some() => self.resize_after_full_screen = true,
                Some(window) if !window.is_maximized() => {
                    let _ = window.request_inner_size(self.window_size());
                }
                _ => {}
            }
        }
    }

    /// the window size that fits the screens at the chosen scale.
    fn window_size(&self) -> winit::dpi::Size {
        let (width, height) = self.layout.screens().size(self.top_shape.width());
        let (width, height) = match self.orientation.screen_orientation().is_portrait() {
            true => (height, width),
            false => (width, height)
        };
        // scaled by whole numbers, a desktop scaled by 125% say would leave a
        // border, so the window gets whole multiples of the screens' pixels
        if let (true, Some(window)) = (self.active.integer_scale, &self.window) {
            let times = (self.scale as f64 * window.scale_factor()).round().max(1.0) as u32;
            return winit::dpi::PhysicalSize::new(width * times, height * times).into();
        }
        winit::dpi::LogicalSize::new(width * self.scale, height * self.scale).into()
    }

    /// The first window fits the monitor, so a screen shorter than the default
    /// stacked layout still shows the whole application including the library bar.
    fn initial_window_size(&self, event_loop: &ActiveEventLoop) -> winit::dpi::LogicalSize<f64> {
        let (width, height) = self.layout.screens().size(self.top_shape.width());
        let (width, height) = match self.orientation.screen_orientation().is_portrait() {
            true => (height, width),
            false => (width, height)
        };
        let width = f64::from(width) * f64::from(self.scale);
        let height = f64::from(height) * f64::from(self.scale);
        let monitor = event_loop.primary_monitor().or_else(|| event_loop.available_monitors().next());
        let Some(monitor) = monitor else {
            return winit::dpi::LogicalSize::new(width, height);
        };
        let logical = monitor.size().to_logical::<f64>(monitor.scale_factor());
        winit::dpi::LogicalSize::new(
            width.min((logical.width - 24.0).max(320.0)),
            height.min((logical.height - 96.0).max(240.0)),
        )
    }

    /// what to recompile with: the computer's C compiler, or the Zig Zakuro
    /// downloaded, or else, when the player said yes to it, Zig downloaded
    /// first. with none of those there is none, it asks whether to download
    /// Zig for games, or says what is missing.
    fn toolchain(&mut self, games: &[Wanted]) -> Option<Toolchain> {
        self.toolchain_for(CompilerOffer::Games(games.to_vec()))
    }

    /// resolves the compiler, or offers to download Zig for what wants to
    /// build.
    fn toolchain_for(&mut self, offer: CompilerOffer) -> Option<Toolchain> {
        let tools = zig::tools_dir(self.data_dir.as_deref());
        let error = match recomp3ds::compile::check(None) {
            Ok(compiler) => return Some(Toolchain::Ready(compiler)),
            Err(error) => error,
        };
        if let Some(compiler) = tools.as_deref().and_then(zig::installed) {
            return Some(Toolchain::Ready(compiler));
        }
        match tools {
            Some(tools) if self.download_compiler && zig::download_size().is_some() && zig::can_download() => return Some(Toolchain::Download(tools)),
            Some(_) if zig::download_size().is_some() && zig::can_download() => self.menus.compiler_offer = Some(offer),
            Some(_) if zig::download_size().is_some() => {
                self.menus.message = Some(format!("Recompiling needs a C compiler, gcc or clang, or curl or wget for Mario Kart 7 Recomp to download one: {error}."));
            }
            _ => self.menus.message = Some(format!("Recompiling needs a C compiler: {error}.")),
        }
        None
    }

    /// puts games in line to recompile, after those there are, each with
    /// its turn once the one before it is done. download says the player
    /// agreed to download a compiler should there be none.
    fn recompile(&mut self, games: Vec<Wanted>, download: bool) {
        self.download_compiler = download;
        if self.toolchain(&games).is_none() {
            return;
        }
        for game in games {
            let running = self.jobs.iter().any(|job| job.kind == JobKind::Game && job.program_id == game.program_id && !job.stage().finished());
            if !running && !self.waiting.iter().any(|waiting| waiting.program_id == game.program_id) {
                self.waiting.push(game);
            }
        }
        self.next_recompile();
    }

    /// queues native code for the loaded CTGP-7 plugin, or offers a compiler
    /// download first when there is none.
    fn recompile_ctgp_plugin(&mut self, program_id: u64, download: bool) {
        let Some(data_dir) = self.data_dir.clone() else {
            self.menus.message = Some("The application data folder isn't available on this system.".into());
            return;
        };
        if !zakuro_core::mods::ctgp_plugin_available(&data_dir) {
            self.menus.message = Some("CTGP-7 plugin files were not found. Put the complete CTGP-7 folder at user/sdmc/CTGP-7 inside the application's data folder first.".into());
            return;
        }
        let Some((game_path, game_name, update)) = self.library.games.iter().find(|game| game.program_id == program_id && game.problem.is_none()).map(|game| {
            (game.path.clone(), game.name.clone(), game.update.as_ref().map(|update| update.path.clone()))
        }) else {
            self.menus.message = Some("That game is no longer in the library. Refresh the game list and try again.".into());
            return;
        };
        if zakuro_core::recompiled::installed(program_id).is_none() {
            self.menus.message = Some("Recompile Mario Kart 7's code first, then recompile the CTGP-7 plugin.".into());
            return;
        }
        if self.jobs.iter().any(|job| job.kind == JobKind::Plugin && job.program_id == program_id && !job.stage().finished()) {
            self.menus.message = Some("The CTGP-7 plugin is already recompiling.".into());
            return;
        }
        self.download_compiler = download;
        let Some(toolchain) = self.toolchain_for(CompilerOffer::Plugin(program_id)) else {
            return;
        };
        self.download_compiler = false;
        self.jobs.retain(|job| !(job.kind == JobKind::Plugin && job.program_id == program_id && job.stage().finished()));
        self.jobs.push(Job::start_plugin(
            &game_path,
            update.as_deref(),
            program_id,
            &game_name,
            Some(&data_dir),
            self.options.new3ds,
            toolchain,
        ));
    }

    /// starts the game next in line, when none is recompiling.
    fn next_recompile(&mut self) {
        if self.waiting.is_empty() || self.jobs.iter().any(|job| job.kind == JobKind::Game && !job.stage().finished()) {
            return;
        }
        // a compiler can have stopped being there, its download failing or
        // being cancelled, and it asks again for those left
        let Some(toolchain) = self.toolchain(&self.waiting.clone()) else {
            self.waiting.clear();
            return;
        };
        self.download_compiler = false;
        let wanted = self.waiting.remove(0);
        self.jobs.retain(|job| job.program_id != wanted.program_id);
        // a scan may have taken it out of the library meanwhile
        if let Some(game) = self.library.games.iter().find(|game| game.path == wanted.path) {
            let update = game.update.as_ref().map(|update| update.path.as_path());
            self.jobs.push(Job::start(&game.path, update, game.program_id, &game.name, self.data_dir.as_deref().filter(|_| self.settings.mods_enabled), toolchain));
        }
    }

    /// tells about recompiles as they finish, and starts the next.
    fn poll_jobs(&mut self) {
        let mut finished = Vec::new();
        for job in &mut self.jobs {
            if !job.announced && job.stage().finished() {
                job.announced = true;
                finished.push((job.kind, job.program_id, job.name.clone(), job.stage()));
            }
        }
        for (kind, program_id, name, stage) in finished {
            match (kind, stage) {
                (JobKind::Plugin, Stage::Done) => {
                    self.menus.toast = Some(("CTGP-7 plugin native code is ready. Restart the game to use it.".into(), Instant::now()));
                }
                (JobKind::Plugin, Stage::Failed(error)) if error != "cancelled" => {
                    self.menus.message = Some(format!("Recompiling the CTGP-7 plugin failed, {error}"));
                }
                (JobKind::Game, Stage::Done) => {
                    self.library.recompiled(program_id);
                    // a game told to run on the interpreter stays on it
                    let playing = self.game.as_ref().is_some_and(|game| {
                        game.system.config.find_recompiled && game.system.title.as_ref().is_some_and(|title| title.program_id() == program_id)
                    });
                    let installed = zakuro_core::recompiled::installed(program_id);
                    if let (true, Some(game), Some(path)) = (playing, self.game.as_mut(), installed) {
                        // from here on the game runs on the new code, no reset needed
                        match zakuro_core::loader::swap_recompiled(&mut game.system, &path) {
                            Ok(()) => self.menus.message = Some(format!("{name} is recompiled, and it runs on the new code now.")),
                            Err(error) => {
                                log::warn!("could not switch {name} to its new code, {error}");
                                self.menus.message = Some(format!("{name} is recompiled. Reset it from the menu, Esc, to run it on the new code."));
                            }
                        }
                    }
                }
                // others can fail before anyone reads this, in a long line
                (JobKind::Game, Stage::Failed(error)) if error != "cancelled" => {
                    let failed = format!("Recompiling {name} failed, {error}");
                    self.menus.message = Some(self.menus.message.take().map_or(failed.clone(), |earlier| format!("{earlier}\n\n{failed}")));
                }
                _ => {}
            }
        }
        self.next_recompile();
    }

    fn act(&mut self, action: Action, event_loop: &ActiveEventLoop) {
        match action {
            Action::Play(path) => {
                if let Err(error) = self.play(&path) {
                    self.menus.message = Some(error);
                }
            }
            Action::Recompile(games) => self.recompile(games, false),
            Action::DownloadCompiler(games) => self.recompile(games, true),
            Action::RecompileCtgpPlugin(program_id) => self.recompile_ctgp_plugin(program_id, false),
            Action::DownloadCompilerForPlugin(program_id) => self.recompile_ctgp_plugin(program_id, true),
            Action::CancelCtgpPluginRecompile(program_id) => {
                for job in self.jobs.iter().filter(|job| job.kind == JobKind::Plugin && job.program_id == program_id) {
                    job.cancel();
                }
            }
            Action::Mods(program_id) => {
                if let Some(game) = self.library.games.iter().find(|game| game.program_id == program_id) {
                    self.menus.mods_game = Some((program_id, game.name.clone()));
                    self.refresh_managed_mods(program_id);
                    self.refresh_managed_chpacks();
                    self.load_gamebanana_categories();
                    self.search_gamebanana_mods(self.menus.gamebanana_search.clone(), self.menus.gamebanana_category, 1);
                } else {
                    self.menus.message = Some("That game is no longer in the library. Refresh the game list and try again.".into());
                }
            }
            Action::OpenModsFolder(program_id) => {
                if let Some(data_dir) = &self.data_dir {
                    let folder = zakuro_core::mods::dir(data_dir, program_id);
                    match std::fs::create_dir_all(folder.join("romfs")).and_then(|()| std::fs::create_dir_all(folder.join("textures"))) {
                        Ok(()) => show_folder(&folder),
                        Err(error) => self.menus.message = Some(format!("The mods folder can't be opened: {error}")),
                    }
                } else {
                    self.menus.message = Some("The application data folder isn't available on this system.".into());
                }
            }
            Action::InstallManagedMod(program_id) => {
                let selected = rfd::FileDialog::new()
                    .set_title("Select an extracted Mario Kart 7 LayeredFS mod folder")
                    .pick_folder();
                if let Some(source) = selected {
                    let result = self.data_dir.as_deref()
                        .map(|data_dir| zakuro_core::mods::install_managed_mod(data_dir, program_id, &source));
                    match result {
                        Some(Ok(name)) => {
                            self.refresh_managed_mods(program_id);
                            self.menus.toast = Some((format!("Installed {name}. It will be applied next time the game starts."), Instant::now()));
                        }
                        Some(Err(error)) => self.menus.message = Some(format!("The mod could not be installed: {error}")),
                        None => self.menus.message = Some("The application data folder isn't available on this system.".into()),
                    }
                }
            }
            Action::InstallManagedModArchive(program_id) => {
                let selected = rfd::FileDialog::new()
                    .set_title("Select a Mario Kart 7 LayeredFS mod ZIP")
                    .add_filter("LayeredFS mod archive", &["zip"])
                    .pick_file();
                if let Some(archive) = selected {
                    let result = self.data_dir.as_deref()
                        .map(|data_dir| zakuro_core::mods::install_managed_mod_archive(data_dir, program_id, &archive));
                    match result {
                        Some(Ok(name)) => {
                            self.refresh_managed_mods(program_id);
                            self.menus.toast = Some((format!("Installed {name}. It will be applied next time the game starts."), Instant::now()));
                        }
                        Some(Err(error)) => self.menus.message = Some(format!("The mod archive could not be installed: {error}")),
                        None => self.menus.message = Some("The application data folder isn't available on this system.".into()),
                    }
                }
            }
            Action::ToggleManagedMod(program_id, folder, enabled) => {
                let result = self.data_dir.as_deref()
                    .map(|data_dir| zakuro_core::mods::set_managed_mod_enabled(data_dir, program_id, &folder, enabled));
                match result {
                    Some(Ok(())) => {
                        self.refresh_managed_mods(program_id);
                        self.menus.toast = Some((format!("{} {folder}. The change applies next time the game starts.", if enabled { "Enabled" } else { "Disabled" }), Instant::now()));
                    }
                    Some(Err(error)) => self.menus.message = Some(format!("The mod could not be switched: {error}")),
                    None => self.menus.message = Some("The application data folder isn't available on this system.".into()),
                }
            }
            Action::SetAllManagedModsEnabled(program_id, enabled) => {
                let result = self.data_dir.as_deref()
                    .map(|data_dir| zakuro_core::mods::set_all_managed_mods_enabled(data_dir, program_id, enabled));
                match result {
                    Some(Ok(changed)) => {
                        self.refresh_managed_mods(program_id);
                        self.menus.toast = Some((
                            format!("{} {changed} managed mod package(s). Changes apply next time the game starts.", if enabled { "Enabled" } else { "Disabled" }),
                            Instant::now(),
                        ));
                    }
                    Some(Err(error)) => {
                        self.refresh_managed_mods(program_id);
                        self.menus.message = Some(format!("Could not update all managed mods: {error}"));
                    }
                    None => self.menus.message = Some("The application data folder isn't available on this system.".into()),
                }
            }
            Action::RemoveManagedMod(program_id, folder) => {
                let result = self.data_dir.as_deref()
                    .map(|data_dir| zakuro_core::mods::remove_managed_mod(data_dir, program_id, &folder));
                match result {
                    Some(Ok(())) => {
                        self.refresh_managed_mods(program_id);
                        self.menus.toast = Some((format!("Removed {folder}."), Instant::now()));
                    }
                    Some(Err(error)) => self.menus.message = Some(format!("The mod could not be removed: {error}")),
                    None => self.menus.message = Some("The application data folder isn't available on this system.".into()),
                }
            }
            Action::InstallCtgpChpacks => {
                let selected = rfd::FileDialog::new()
                    .set_title("Select a CTGP-7 .chpack or ZIP containing character packs")
                    .add_filter("CTGP-7 character packs", &["chpack", "zip"])
                    .pick_file();
                if let Some(source) = selected {
                    let result = self.data_dir.as_deref()
                        .map(|data_dir| zakuro_core::mods::install_ctgp_chpacks(data_dir, &source));
                    match result {
                        Some(Ok(names)) => {

                            self.refresh_managed_chpacks();

                            let plugin_available = self.data_dir.as_deref()

                                .is_some_and(zakuro_core::mods::ctgp_plugin_available);

                            let next_step = if !plugin_available {
                                "CTGP-7.3gx was not found, so the packs cannot load until the CTGP-7 plugin/resources are installed."
                            } else if !self.settings.plugins_3gx_enabled {
                                "3GX loading was left disabled. Enable it manually in Compatibility settings only if you want to test CTGP-7."
                            } else {
                                "Your existing 3GX setting is already enabled; restart the game to load the packs."
                            };

                            self.menus.toast = Some((format!("Installed {} CTGP-7 character pack(s). {next_step}", names.len()), Instant::now()));

                        }
                        Some(Err(error)) => self.menus.message = Some(format!("The CTGP-7 character pack could not be installed: {error}")),
                        None => self.menus.message = Some("The application data folder isn't available on this system.".into()),
                    }
                }
            }
            Action::Enable3gxPlugins => {
                let plugin_available = self.data_dir.as_deref()
                    .is_some_and(zakuro_core::mods::ctgp_plugin_available);
                if !plugin_available {
                    self.menus.message = Some("CTGP-7.3gx was not found in the application's SD-card data folder. Install the complete CTGP-7 resources folder first.".into());
                } else {
                    self.settings.plugins_3gx_enabled = true;
                    self.settings.save();
                    self.menus.toast = Some(("Enabled 3GX plugin loading for CTGP-7. Restart Mario Kart 7 to load its character packs.".into(), Instant::now()));
                }
            }
            Action::OpenSdCardFolder => {
                match self.data_dir.as_deref() {
                    Some(data_dir) => {
                        let folder = data_dir.join("user").join("sdmc");
                        match std::fs::create_dir_all(&folder) {
                            Ok(()) => show_folder(&folder),
                            Err(error) => self.menus.message = Some(format!("The SD-card folder can't be opened: {error}")),
                        }
                    }
                    None => self.menus.message = Some("The application data folder isn't available on this system.".into()),
                }
            }
            Action::OpenCtgpChpackFolder => {
                match self.data_dir.as_deref() {
                    Some(data_dir) => {
                        let folder = zakuro_core::mods::ctgp_chpack_dir(data_dir);
                        match std::fs::create_dir_all(&folder) {
                            Ok(()) => show_folder(&folder),
                            Err(error) => self.menus.message = Some(format!("CTGP-7's character-pack folder can't be opened: {error}")),
                        }
                    }
                    None => self.menus.message = Some("The application data folder isn't available on this system.".into()),
                }
            }
            Action::RemoveCtgpChpack(filename) => {
                let result = self.data_dir.as_deref()
                    .map(|data_dir| zakuro_core::mods::remove_ctgp_chpack(data_dir, &filename));
                match result {
                    Some(Ok(())) => {
                        self.refresh_managed_chpacks();
                        self.menus.toast = Some((format!("Removed {filename} from CTGP-7."), Instant::now()));
                    }
                    Some(Err(error)) => self.menus.message = Some(format!("The CTGP-7 character pack could not be removed: {error}")),
                    None => self.menus.message = Some("The application data folder isn't available on this system.".into()),
                }
            }
            Action::SearchGameBananaMods(query, category, page) => self.search_gamebanana_mods(query, category, page),
            Action::LoadGameBananaCategories => {
                self.gamebanana_categories.clear();
                self.load_gamebanana_categories();
            }
            Action::DownloadGameBananaMod(id, name) => self.download_gamebanana_mod(id, name),
            Action::OpenGameBanana(url) => {
                if let Err(error) = open_browser_url(&url) {
                    self.menus.message = Some(format!("Could not open the GameBanana page: {error}"));
                }
            }
            Action::CancelRecompile(program_id) => {
                self.waiting.retain(|waiting| waiting.program_id != program_id);
                for job in self.jobs.iter().filter(|job| job.kind == JobKind::Game && job.program_id == program_id) {
                    job.cancel();
                }
            }
            Action::CancelWaiting => self.waiting.clear(),
            Action::ChooseFolder => {
                if let Some(folder) = rfd::FileDialog::new().set_title("Where your games are").pick_folder() {
                    self.settings.games = Some(folder.clone());
                    self.settings.save();
                    self.library.scan(&folder);
                }
            }
            Action::ImportNand => {
                let selected = rfd::FileDialog::new()
                    .set_title("Select your own GodMode9 NAND.zip or NAND.bin backup")
                    .add_filter("3DS NAND backup", &["zip", "bin"])
                    .pick_file();
                if let Some(path) = selected {
                    let data_dir = self.data_dir.clone();
                    match data_dir {
                        Some(data_dir) => match zakuro_core::nand_import::import_nand_backup(&path, &data_dir) {
                            Ok(report) => {
                                let mut extracted = String::from("Device identity was extracted locally.");
                                if report.boot9_decryption_used {
                                    extracted.push_str(" CTRNAND was decrypted locally with your Boot9 dump.");
                                }
                                if !report.friend_code_seed_signature_valid {
                                    extracted.push_str(" WARNING: the LocalFriendCodeSeed_B RSA signature could not be verified.");
                                }
                                if report.friends_save_imported {
                                    extracted.push_str(" The Friends account/mydata records were extracted.");
                                }
                                if report.mii_resources_imported {
                                    extracted.push_str(" The Mii component resource CFL_Res.dat was extracted.");
                                }
                                if report.mii_database_imported {
                                    extracted.push_str(" Your personal Mii and shared Mii database CFL_DB.dat were imported.");
                                } else if zakuro_core::services::mii_selector::load_personal_mii_from_shared_extdata(&data_dir)
                                    .is_some_and(|mii| !mii.uses_virtual_console_identity())
                                {
                                    extracted.push_str(" The existing personal Mii database was kept.");
                                } else if report.mii_resources_imported {
                                    extracted.push_str(" The personal Mii database was not imported; include the matching console's nand.fat16.xorpad, a Boot9 dump (Old 3DS only), or CFL_DB.dat in the ZIP.");
                                } else {
                                    extracted.push_str(" To extract Friends, Mii resources, and the personal Mii automatically, put the matching console's nand.fat16.xorpad (generated on that 3DS), an Old 3DS Boot9 dump, or CFL_DB.dat inside the same ZIP and import it again.");
                                }
                                if report.mii_database_imported {
                                    if let Some(console_mii) = zakuro_core::services::mii_selector::load_personal_mii_from_shared_extdata(&data_dir) {
                                        if !console_mii.uses_virtual_console_identity() {
                                            self.settings.mii = console_mii;
                                            self.apply_settings();
                                        }
                                    }
                                }
                                self.menus.message = Some(format!(
                                    "NAND import completed: {} · {} · {}. {extracted} This completes the local import only; Pretendo must still accept the signed device identity and a real NEX session must establish before a race is considered ready.",
                                    report.console_model, report.region, report.image_name
                                ));
                            }
                            Err(error) => {
                                self.menus.message = Some(format!("NAND import failed: {error}"));
                            }
                        },
                        None => {
                            self.menus.message = Some("The application data directory is unavailable; the NAND backup was not imported.".to_owned());
                        }
                    }
                }
            }
            Action::OpenDataFolder => {
                match &self.data_dir {
                    Some(folder) => match std::fs::create_dir_all(folder) {
                        Ok(()) => show_folder(folder),
                        Err(error) => self.menus.message = Some(format!("The data folder can't be opened: {error}")),
                    },
                    None => self.menus.message = Some("The application data folder isn't available on this system.".to_owned()),
                }
            }
            Action::OpenGameSaves(program_id) => {
                match &self.data_dir {
                    Some(data_dir) => {
                        let folder = game_save_data_dir(data_dir, program_id);
                        match std::fs::create_dir_all(&folder) {
                            Ok(()) => show_folder(&folder),
                            Err(error) => self.menus.message = Some(format!("Mario Kart 7's save-data folder can't be opened: {error}")),
                        }
                    }
                    None => self.menus.message = Some("The application data folder isn't available on this system.".to_owned()),
                }
            }
            Action::OpenGameStates(program_id) => {
                match &self.data_dir {
                    Some(data_dir) => {
                        let folder = game_state_dir(data_dir, program_id);
                        match std::fs::create_dir_all(&folder) {
                            Ok(()) => show_folder(&folder),
                            Err(error) => self.menus.message = Some(format!("Mario Kart 7's save-state folder can't be opened: {error}")),
                        }
                    }
                    None => self.menus.message = Some("The application data folder isn't available on this system.".to_owned()),
                }
            }
            Action::OpenStateBackups(program_id) => {
                match &self.data_dir {
                    Some(data_dir) => {
                        let folder = game_state_dir(data_dir, program_id).join("backups");
                        match std::fs::create_dir_all(&folder) {
                            Ok(()) => show_folder(&folder),
                            Err(error) => self.menus.message = Some(format!("Mario Kart 7's save-backup folder can't be opened: {error}")),
                        }
                    }
                    None => self.menus.message = Some("The application data folder isn't available on this system.".to_owned()),
                }
            }
            Action::StartRecording => {
                if let Err(error) = self.start_recording() {
                    self.menus.message = Some(error);
                }
            }
            Action::StopRecording => {
                if let Err(error) = self.stop_recording() {
                    self.menus.message = Some(error);
                }
            }
            Action::OpenRecordings => {
                match self.data_dir.as_deref() {
                    Some(data_dir) => {
                        let folder = data_dir.join("replays");
                        match std::fs::create_dir_all(&folder) {
                            Ok(()) => show_folder(&folder),
                            Err(error) => self.menus.message = Some(format!("The recordings folder can't be opened: {error}")),
                        }
                    }
                    None => self.menus.message = Some("The application data folder isn't available on this system.".to_owned()),
                }
            }
            Action::PickRecording => {
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Choose a Mario Kart 7 input recording")
                    .add_filter("Zakuro input recordings", &["zkr", "txt"])
                    .pick_file()
                {
                    if let Err(error) = self.play_recording(&path) {
                        self.menus.message = Some(error);
                    }
                }
            }
            Action::PlayRecording(path) => {
                if let Err(error) = self.play_recording(&path) {
                    self.menus.message = Some(error);
                }
            }
            Action::DeleteRecording(path) => {
                if let Err(error) = self.delete_recording(&path) {
                    self.menus.message = Some(error);
                }
            }
            Action::PlayMedia(path) => {
                if let Err(error) = self.play_media(&path) {
                    self.menus.message = Some(error);
                }
            }
            Action::DeleteMedia(path) => {
                if let Err(error) = self.delete_media(&path) {
                    self.menus.message = Some(error);
                }
            }
            Action::StopReplay => {
                let stopped = if let Some(game) = self.game.as_mut() {
                    if game.replay.take().is_some() {
                        game.replay_path = None;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if stopped {
                    self.menus.toast = Some(("Replay stopped; live input resumed".to_owned(), Instant::now()));
                } else {
                    self.menus.message = Some("There is no replay playing.".to_owned());
                }
            }
            Action::StartClipCapture => {
                if let Err(error) = self.start_clip_capture() { self.menus.message = Some(error); }
            }
            Action::StopClipCapture => {
                if let Err(error) = self.stop_clip_capture() { self.menus.message = Some(error); }
            }
            Action::SaveScreenshot => {
                if let Err(error) = self.save_screenshot() { self.menus.message = Some(error); }
            }
            Action::OpenClipsFolder => self.open_clips_folder(),
            Action::OpenScreenshotsFolder => self.open_screenshots_folder(),
            Action::SaveState => self.save_state(),
            Action::LoadState => self.load_state(),
            Action::RestoreStateBackup => self.restore_state_backup(),
            Action::HostRoom => self.host_room(),
            Action::JoinRoom => {
                let address = self.settings.room_address.clone();
                self.join_room(&address);
            }
            Action::LeaveRoom => self.leave_room(),
            Action::DlpJoin(index) => self.join_download_play(index),
            Action::DlpLeave => {
                if let Some(guest) = &mut self.dlp_guest {
                    guest.leave();
                }
                self.dlp_own = None;
            }
            Action::ChooseCameraPicture => {
                let picked = rfd::FileDialog::new()
                    .set_title("A picture for the cameras")
                    .add_filter("Pictures", &["png", "jpg", "jpeg", "webp", "bmp"])
                    .pick_file();
                if let Some(file) = picked {
                    self.settings.camera = CameraSource::Picture;
                    self.settings.camera_picture = Some(file);
                    self.apply_settings();
                }
            }
            Action::ChooseBackground => {
                let picked = rfd::FileDialog::new()
                    .set_title("A picture for the library")
                    .add_filter("Pictures", &["png", "jpg", "jpeg", "webp", "bmp"])
                    .pick_file();
                if let Some(file) = picked {
                    self.settings.background = Some(file);
                    self.settings.save();
                }
            }
            Action::Rescan => {
                if let Some(folder) = self.settings.games.clone() {
                    self.library.scan(&folder);
                }
            }
            Action::Resume => {
                self.menus.menu_open = false;
                self.keyboard.release();
            }
            Action::Reset => {
                if let Some((path, replay_path)) = self.game.as_ref().map(|game| (game.path.clone(), game.replay_path.clone())) {
                    let result = match replay_path {
                        Some(replay) => self.play_with_session(&path, None, Some(replay)),
                        None => self.play(&path),
                    };
                    if let Err(error) = result {
                        self.menus.message = Some(error);
                    }
                }
            }
            Action::Library => self.back_to_library(),
            Action::Fullscreen => self.toggle_fullscreen(),
            Action::CopyReport => {
                if let (Some(game), Some(gui)) = (&self.game, &self.gui) {
                    gui.ctx.copy_text(report::text(&game.name, &game.system));
                    self.menus.message = Some("The game's details and the end of the log are copied. Paste them in your report and fill in what happens.".into());
                }
            }
            Action::Cheat(index, on) => {
                let Some(game) = &mut self.game else { return };
                let program_id = game.system.title.as_ref().map_or(0, |title| title.program_id());
                let Some(cheat) = game.system.cheats.get_mut(index) else { return };
                cheat.enabled = on;
                log::info!("{} {} {}", if cheat.builtin { "enhancement" } else { "cheat" }, cheat.name, if on { "on" } else { "off" });
                if cheat.builtin {
                    // an enhancement stays on for the game in the settings
                    let names = self.settings.enhancements.entry(format!("{program_id:016X}")).or_default();
                    names.retain(|name| *name != cheat.name);
                    if on {
                        names.push(cheat.name.clone());
                    }
                    self.settings.save();
                } else {
                    self.save_cheats();
                }
            }
            Action::AddCheat(name, code) => {
                let lines: Vec<String> = code.lines().map(str::trim).filter(|line| !line.is_empty()).map(str::to_owned).collect();
                if lines.iter().any(|line| !zakuro_core::cheats::is_code(line)) {
                    self.menus.message = Some("Some of those lines aren't codes like 00000000 00000000, the cheat skips them.".into());
                }
                if let Some(game) = &mut self.game {
                    let name = match name.trim() {
                        "" => format!("Cheat {}", game.system.cheats.len() + 1),
                        name => name.to_owned(),
                    };
                    let mut cheat = zakuro_core::cheats::Cheat::new(&name, lines, Vec::new());
                    cheat.enabled = true;
                    game.system.cheats.push(cheat);
                }
                self.save_cheats();
            }
            Action::ReloadCheats => {
                if let (Some(path), Some(game)) = (self.cheats_path(), &mut self.game) {
                    let enhancements: Vec<_> = game.system.cheats.drain(..).filter(|cheat| cheat.builtin).collect();
                    game.system.cheats = zakuro_core::cheats::load(&path);
                    game.system.cheats.extend(enhancements);
                }
            }
            Action::CheatsFolder => {
                if let Some(folder) = self.cheats_path().and_then(|path| path.parent().map(Path::to_owned)) {
                    match std::fs::create_dir_all(&folder) {
                        Ok(()) => show_folder(&folder),
                        Err(error) => self.menus.message = Some(format!("The cheats folder can't be made: {error}")),
                    }
                }
            }
            Action::ImportMii => {
                let selected = rfd::FileDialog::new()
                    .set_title("Import a Nintendo 3DS Mii record")
                    .add_filter("3DS Mii record", &["mii", "bin"])
                    .pick_file();
                if let Some(path) = selected {
                    match std::fs::read(&path).map_err(|error| error.to_string())
                        .and_then(|bytes| zakuro_core::services::mii_selector::Mii::from_store_data(&bytes))
                    {
                        Ok(mii) => {
                            let name = mii.name.clone();
                            self.settings.mii = mii;
                            self.apply_settings();
                            self.menus.toast = Some((format!("Imported Mii: {name}"), Instant::now()));
                        }
                        Err(error) => self.menus.message = Some(format!("Could not import {}: {error}", path.display())),
                    }
                }
            }
            Action::ExportMii => {
                let selected = rfd::FileDialog::new()
                    .set_title("Export Nintendo 3DS Mii record")
                    .add_filter("3DS Mii record", &["mii"])
                    .save_file();
                if let Some(path) = selected {
                    match std::fs::write(&path, self.settings.mii.store_data()) {
                        Ok(()) => self.menus.toast = Some((format!("Exported Mii to {}", path.display()), Instant::now())),
                        Err(error) => self.menus.message = Some(format!("Could not export the Mii: {error}")),
                    }
                }
            }
            Action::Quit => {
                self.playtime.end_session();
                event_loop.exit();
            }
            Action::Settings => self.apply_settings(),
            Action::Keyboard(text, button) => {
                if let Some(game) = &mut self.game {
                    game.system.answer_keyboard(&text, button);
                }
            }
        }
    }

    fn step(&mut self, event_loop: &ActiveEventLoop) {
        if self.stop {
            event_loop.exit();
            return;
        }
        let now = Instant::now();
        if now > self.next_frame + CATCH_UP_LIMIT {
            self.next_frame = now;
        }
        self.library.poll();
        self.poll_jobs();
        self.poll_gamebanana_tasks();
        self.poll_gamepads();
        // a room that went away takes the game's local wireless with it
        if self.room.as_ref().is_some_and(|room| !room.open()) {
            self.leave_room();
            self.menus.message = Some("The room closed, or the connection to it was lost.".into());
        }
        self.download_play();

        // a game waiting on its keyboard waits for the user, not running
        let typing = self.game.as_ref().is_some_and(|game| game.system.keyboard_request().is_some());
        let playing = self.game.is_some() && !self.paused && !self.menus.over_game() && !typing;
        let high_refresh_display = self.high_refresh_display();
        let interpolate_full_rate = self.settings.unlocked_fps && self.settings.vsync && high_refresh_display;
        if let Some(game) = &mut self.game {
            game.system.set_high_refresh_interpolation(interpolate_full_rate);
        }
        self.playtime.tick(playing);
        // Tab or a controller's right trigger, or the right stick's click
        // while ZR has the trigger, whichever no button of the console's is on
        let free = |button: gilrs::Button| self.settings.pad.map().iter().all(|&(_, bound)| bound != button);
        let trigger = [gilrs::Button::RightTrigger2, gilrs::Button::RightThumb].into_iter().find(|&button| free(button));
        let fast = playing && (self.fast_forward_toggle || self.fast_forward_key || trigger.is_some_and(|trigger| self.gamepads.holding(trigger)));
        if fast {
            // the output waits out fast forward rather than run dry
            if let Some(audio) = &self.audio {
                audio.hold();
            }
        }
        if fast != self.fast_forwarding {
            self.fast_forwarding = fast;
            if !fast {
                // back at the normal audio rate, with no sound piled up
                if let Some(audio) = &self.audio {
                    audio.clear();
                }
                self.next_frame = Instant::now();
            }
        }
        let unlocked_presentation = uncapped_presentation(self.settings.unlocked_fps, fast);
        let emulated = should_emulate(playing, fast, Instant::now() >= self.next_frame);
        if emulated {
            let start = Instant::now();
            self.emulate();
            self.spent.emulating.add(start.elapsed());
            if fast {
                // Explicit fast-forward is the only mode that bypasses
                // the normal 3DS frame deadline.
                self.next_frame = Instant::now();
            } else {
                self.next_frame += FRAME_TIME;
            }
        } else if !playing {
            // Do not accumulate a backlog while paused, in menus, or waiting
            // for the software keyboard.
            self.next_frame = Instant::now() + FRAME_TIME;
            if let Some(audio) = &self.audio {
                audio.hold();
            }
        }
        // behind the schedule, showing the frame would wait on the display,
        // so it goes unshown, a few at most. a presenter that does not wait,
        // in mailbox mode, shows them all, a game that could not keep up
        // showed a fifth of its frames. fast forward shows them at the
        // console's frame rate, waiting on the display for no more
        let behind = Instant::now() > self.next_frame;
        let waits = self.backend.as_ref().is_some_and(Backend::waits_for_display);
        let unshown = if unlocked_presentation {
            false
        } else if fast {
            Instant::now() < self.next_shown
        } else {
            skips_showing(playing, behind, waits, self.skipped)
        };
        if unshown {
            self.skipped += 1;
        } else {
            self.skipped = 0;
            let start = Instant::now();
            self.present(event_loop);
            // the next one a frame later, or right away after falling
            // behind, at the console's rate on average
            self.next_shown = if unlocked_presentation {
                Instant::now()
            } else {
                (self.next_shown + FRAME_TIME).max(Instant::now() - FRAME_TIME)
            };
            self.spent.showing.add(start.elapsed());
            self.shown += 1;
        }

        if self.last_title_update.elapsed() >= Duration::from_millis(500) {
            let shown = self.shown as f32 / self.last_title_update.elapsed().as_secs_f32();
            self.shown = 0;
            self.last_title_update = Instant::now();
            if let Some(game) = &mut self.game {
                game.performance.presented_fps = shown;
                let Spent { emulating, showing } = std::mem::take(&mut self.spent);
                log::debug!(
                    target: "zakuro::fps",
                    "{:.1} frames emulated and {shown:.1} presented a second, emulating took {emulating}, showing {showing}",
                    game.performance.fps
                );
            }
            if let Some(window) = &self.window {
                let title = match &self.game {
                    Some(game) => format!("Mario Kart 7 Recomp - {} - {}", game.name, game.system.status_line()),
                    None => "Mario Kart 7 Recomp".to_owned(),
                };
                window.set_title(&title);
            }
            let underruns = self.audio.as_ref().map_or(0, |audio| audio.take_underruns());
            if underruns > 0 && playing {
                log::warn!("the sound ran dry {underruns} times, the emulation is falling behind");
            }
        }

        let now = Instant::now();
        if should_wait_for_frame(unlocked_presentation, now < self.next_frame) {
            std::thread::sleep(self.next_frame - now);
        }
    }

    /// runs one frame of the game.
    fn emulate(&mut self) {
        let Some(game) = &mut self.game else { return };
        let input = match &mut game.replay {
            Some(replay) => replay.input(game.frame),
            None => {
                let keyboard = self.keyboard.state();
                self.gamepads.apply(keyboard, &self.settings.wheel)
            }
        };
        game.frame += 1;
        if let Some(recorder) = &mut game.recorder {
            recorder.record(input);
        }
        game.system.set_input(input);
        let emulation_started = Instant::now();
        let outcome = game.system.run_frame();
        let emulation_elapsed = emulation_started.elapsed();
        for achievement in game.system.take_achievement_notifications() {
            self.menus.achievement_unlocked(achievement.title, achievement.points);
        }
        // the overlay reads the game the program was built on, not another
        // one its library opened
        let ours = self.linked.as_ref().is_none_or(|linked| game.system.title.as_ref().is_some_and(|title| title.program_id() == linked.program_id()));
        if let Some(overlay) = self.overlay.as_mut().filter(|_| ours) {
            let text = overlay.frame(&mut game.system.memory);
            self.overlay_corner = text.corner;
            if let Some(notice) = text.notice {
                self.menus.toast = Some((notice, Instant::now()));
            }
        }
        game.count_frame(emulation_elapsed);
        if outcome == FrameOutcome::Completed {
            let frame_result = if let Some(capture) = self.clip_capture.as_mut() {
                let top = game.system.upright_screen(Screen::Top, false)
                    .unwrap_or_else(|| game.system.read_screen_scaled(Screen::Top));
                let bottom = game.system.upright_screen(Screen::Bottom, false)
                    .unwrap_or_else(|| game.system.read_screen_scaled(Screen::Bottom));
                Some(capture.push_frame(&top, &bottom))
            } else { None };
            if let Some(Err(error)) = frame_result {
                self.clip_capture.take();
                self.menus.message = Some(format!("MP4 clip capture stopped: {error}"));
            }
        }
        let sound = game.system.take_audio();
        let audio_result = self.clip_capture.as_mut().and_then(|capture| capture.push_audio(&sound).err());
        if let Some(error) = audio_result {
            self.clip_capture.take();
            self.menus.message = Some(format!("MP4 clip capture stopped: {error}"));
        }
        // fast forward plays no sound, there is too much of it too soon
        if let (Some(audio), false) = (&self.audio, self.fast_forwarding) {
            audio.push(&sound);
        }
        match outcome {
            FrameOutcome::Completed => {}
            FrameOutcome::Exited => {
                log::info!("the title exited");
                self.back_to_library();
            }
            FrameOutcome::Faulted => {
                log::error!("the title stopped on a fault");
                let errors = game.system.fatal_errors.join("; ");
                if !errors.is_empty() {
                    log::error!("{errors}");
                }
                let message = format!("The game stopped on a fault. {errors}");
                self.menus.report = Some((message.clone(), report::text(&game.name, &game.system)));
                self.menus.message = Some(message);
                self.back_to_library();
            }
        }
    }

    /// the name the player goes by, the console's too.
    fn nickname(&self) -> String {
        match self.settings.nickname.trim() {
            "" => "Player".into(),
            name => name.chars().take(10).collect(),
        }
    }

    /// gives the running game the room the player is in, and tells the room
    /// the game.
    fn link_room(&mut self) {
        let Some(game) = &mut self.game else { return };
        game.system.room = self.room.as_ref().map(|room| room.link());
        if let Some(room) = &self.room {
            room.playing(&game.name);
        }
    }

    /// opens a room on the port chosen, and joins it.
    fn host_room(&mut self) {
        let name = match self.settings.room_name.trim() {
            "" => format!("{}'s room", self.nickname()),
            name => name.to_owned(),
        };
        let password = self.menus.room_password.clone();
        match zakuro_core::room::Server::start(self.settings.room_port, &name, &password, 16) {
            Ok(server) => {
                let address = format!("127.0.0.1:{}", server.port());
                self.room_server = Some(server);
                self.join_room(&address);
                if self.room.is_none() {
                    self.room_server = None;
                }
            }
            Err(error) => self.menus.message = Some(format!("The room could not be opened on port {}, {error}", self.settings.room_port)),
        }
    }

    /// joins the room at address.
    fn join_room(&mut self, address: &str) {
        let password = self.menus.room_password.clone();
        match zakuro_core::room::Connection::join(address.trim(), &self.nickname(), &password) {
            Ok(room) => {
                self.room = Some(room);
                self.link_room();
            }
            Err(error) => self.menus.message = Some(format!("Could not join the room, {error}.")),
        }
    }

    /// leaves the room, and closes it when it is this program's.
    fn leave_room(&mut self) {
        self.dlp_guest = None;
        self.room = None;
        self.room_server = None;
        if let Some(game) = &mut self.game {
            game.system.room = None;
        }
    }

    /// Download Play as a guest: hears the offers in the room while no game
    /// runs, and starts the child once the host's game begins.
    fn download_play(&mut self) {
        let Some(room) = self.room.as_ref().filter(|_| self.game.is_none()) else {
            self.dlp_guest = None;
            return;
        };
        let guest = self.dlp_guest.get_or_insert_with(|| zakuro_core::download_play::Guest::new(room.link()));
        guest.poll();
        match guest.end() {
            Some(zakuro_core::download_play::Phase::Begun { child, reboot }) => {
                let own = self.dlp_own.take();
                let path = match child {
                    Some(child) => self.keep_child(&child),
                    None => own.ok_or_else(|| "the game to download went missing".to_owned()),
                };
                let started = path.and_then(|path| {
                    self.wireless_reboot = Some(reboot);
                    self.play(&path)
                });
                if let Err(error) = started {
                    self.wireless_reboot = None;
                    self.menus.message = Some(format!("Download Play could not start the game, {error}."));
                }
            }
            Some(zakuro_core::download_play::Phase::Failed(why)) => {
                self.dlp_own = None;
                self.menus.message = Some(format!("Download Play stopped, {why}."));
            }
            _ => {}
        }
    }

    /// takes part in the Download Play offer at index, with the player's own
    /// copy of the child when the folder has one.
    fn join_download_play(&mut self, index: usize) {
        let node = zakuro_core::download_play::node(self.settings.console_id, &self.nickname());
        let Some(guest) = &mut self.dlp_guest else { return };
        let Some(heard) = guest.offers().get(index) else { return };
        let (host, child) = (heard.host, heard.offer.child);
        self.dlp_own = self.library.children.iter().find(|own| own.title_id == child).map(|own| own.path.clone());
        guest.join(host, node, self.dlp_own.is_some());
    }

    /// keeps a child the host sent, for it to run from.
    fn keep_child(&self, child: &[u8]) -> Result<PathBuf, String> {
        let cia = zakuro_fs::Cia::read(child).map_err(|_| "the host sent something that isn't a game".to_owned())?;
        let folder = self.data_dir.clone().unwrap_or_else(std::env::temp_dir).join("dlp");
        let path = folder.join(format!("{:016X}.cia", cia.title_id));
        std::fs::create_dir_all(&folder).and_then(|()| std::fs::write(&path, child)).map_err(|error| error.to_string())?;
        Ok(path)
    }

    /// the file of a slot of the running game's saved states.
    fn state_path(&self, slot: u8) -> Option<PathBuf> {
        let program_id = self.game.as_ref()?.system.title.as_ref()?.program_id();
        Some(self.data_dir.as_ref()?.join("states").join(format!("{program_id:016X}")).join(format!("{slot}.state")))
    }

    /// saves the running game's state to the slot chosen.
    fn save_state(&mut self) {
        let slot = self.menus.slot;
        let Some(path) = self.state_path(slot) else { return };
        let Some(game) = &mut self.game else { return };
        let started = Instant::now();
        let saved = game.system.save_state().and_then(|bytes| {
            let backup = backup_state(&path, slot)?;
            write_state_file(&path, &bytes)?;
            Ok(backup)
        });
        match saved {
            Ok(backup) => {
                log::info!("saved the state to {} in {:?}", path.display(), started.elapsed());
                let message = if backup.is_some() {
                    format!("Saved to slot {slot}; previous save backed up")
                } else {
                    format!("Saved to slot {slot}")
                };
                self.menus.toast = Some((message, Instant::now()));
            }
            Err(error) => self.menus.message = Some(format!("The state could not be saved, {error}")),
        }
        // the time it took is not the game's to make up
        self.next_frame = Instant::now();
    }

    /// restores the newest recovery copy into both the selected slot and the running game.
    fn restore_state_backup(&mut self) {
        let slot = self.menus.slot;
        let Some(path) = self.state_path(slot) else { return };
        let Some(backup) = latest_state_backup(&path, slot) else {
            self.menus.message = Some(format!("No backup exists for save slot {slot}."));
            return;
        };
        let bytes = match std::fs::read(&backup) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.menus.message = Some(format!("The backup could not be read: {error}"));
                return;
            }
        };
        let Some(game) = &mut self.game else { return };
        let restored = (|| -> Result<(), String> {
            let current = game.system.save_state()?;
            write_state_backup(&path, slot, &current)?;
            write_state_file(&path, &bytes)?;
            game.system.load_state(&bytes).map_err(|error| format!("The backup could not be loaded: {error}"))?;
            Ok(())
        })();
        match restored {
            Ok(()) => {
                log::info!("restored save slot {slot} from {}", backup.display());
                self.menus.toast = Some((format!("Restored backup to slot {slot}"), Instant::now()));
                self.menus.menu_open = false;
                self.overlay_corner = None;
                if let Some(audio) = &self.audio {
                    audio.clear();
                }
            }
            Err(error) => self.menus.message = Some(error),
        }
        self.next_frame = Instant::now();
    }

    /// loads the running game's state from the slot chosen.
    fn load_state(&mut self) {
        let slot = self.menus.slot;
        let Some(path) = self.state_path(slot) else { return };
        let Some(game) = &mut self.game else { return };
        let loaded = std::fs::read(&path)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => format!("Slot {slot} has no state saved."),
                _ => format!("The state could not be read, {error}"),
            })
            .and_then(|bytes| game.system.load_state(&bytes).map_err(|error| format!("The state could not be loaded, {error}.")));
        match loaded {
            Ok(()) => {
                log::info!("loaded the state from {}", path.display());
                self.menus.toast = Some((format!("Loaded slot {slot}"), Instant::now()));
                self.menus.menu_open = false;
                // the overlay's line was about the memory before, the next
                // frame gives the one about the state
                self.overlay_corner = None;
                if let Some(audio) = &self.audio {
                    audio.clear();
                }
            }
            Err(error) => self.menus.message = Some(error),
        }
        self.next_frame = Instant::now();
    }

    /// the file of the running game's cheats.
    fn cheats_path(&self) -> Option<PathBuf> {
        let program_id = self.game.as_ref()?.system.title.as_ref()?.program_id();
        Some(zakuro_core::cheats::path(self.data_dir.as_ref()?, program_id))
    }

    /// writes the running game's cheats to their file.
    fn save_cheats(&mut self) {
        let (Some(path), Some(game)) = (self.cheats_path(), &self.game) else { return };
        if let Err(error) = zakuro_core::cheats::save(&path, &game.system.cheats) {
            self.menus.message = Some(format!("The cheats can't be saved: {error}"));
        }
    }

    /// the menus, and the actions they asked for, done.
    fn interface(&mut self, event_loop: &ActiveEventLoop) -> Overlay {
        // when the slot chosen was saved to, while the menu shows it
        let saved = self
            .menus
            .menu_open
            .then(|| self.state_path(self.menus.slot))
            .flatten()
            .and_then(|path| std::fs::metadata(path).ok()?.modified().ok())
            .map(ago);
        let backup_available = self.menus.menu_open
            && self.state_path(self.menus.slot).is_some_and(|path| latest_state_backup(&path, self.menus.slot).is_some());
        let program_id = self.program_id();
        let recording_active = self.game.as_ref().is_some_and(|game| game.recorder.is_some());
        let playback_active = self.game.as_ref().is_some_and(|game| game.replay.is_some());
        let clip_capture_elapsed = self.clip_capture.as_ref().map(|capture| capture.elapsed().as_secs());
        let game_available = self.game.as_ref().is_some_and(|game| !game.path.as_os_str().is_empty());
        let recording_entries = if self.menus.recordings_open { self.recording_entries() } else { Vec::new() };
        let media_entries = if self.menus.media_gallery_open { self.media_entries() } else { Vec::new() };
        let achievement_progress = if self.menus.achievements_open {
            let user_dir = self.data_dir.as_deref()
                .map(|directory| directory.join("user"))
                .unwrap_or_else(|| PathBuf::from("user"));
            zakuro_core::achievements::load(&user_dir)
        } else {
            Vec::new()
        };
        let (Some(gui), Some(window)) = (&mut self.gui, &self.window) else { return Overlay::default() };
        let show_fps = self.settings.show_fps;
        let game = self.game.as_ref().map(|game| (game.name.clone(), game.performance, game.system.recompiled.is_some()));
        let fast = self.fast_forwarding;
        let keyboard = self.game.as_ref().and_then(|game| game.system.keyboard_request().cloned());
        let room = self.room.as_ref().filter(|_| self.menus.multiplayer_open).map(|connection| {
            let members = connection.members();
            menus::RoomView {
                name: connection.room().to_owned(),
                download_play: self.dlp_guest.as_ref().map(|guest| download_play_view(guest, &members, &self.library)),
                members: members.into_iter().map(|member| (member.nickname, member.game)).collect(),
                port: self.room_server.as_ref().map(|server| server.port()),
            }
        });
        let cheats = self.game.as_ref().filter(|_| self.menus.cheats_open).map(|game| {
            game.system.cheats.iter().map(|cheat| (cheat.name.clone(), cheat.enabled, cheat.notes.join("\n"), cheat.builtin)).collect::<Vec<_>>()
        });
        let corner = self.overlay_corner.clone().filter(|_| game.is_some());
        let managed_mods = self.menus.managed_mods.clone();
        let managed_chpacks = self.menus.managed_chpacks.clone();
        let installed_gamebanana_ids = self.menus.installed_gamebanana_ids.clone();
        let gamebanana_categories = self.gamebanana_categories.clone();
        let gamebanana_categories_loading = self.gamebanana_categories_loading;
        let gamebanana_feed = self.gamebanana_feed.clone();
        let gamebanana_feed_total = self.gamebanana_feed_total;
        let gamebanana_feed_per_page = self.gamebanana_feed_per_page;
        let gamebanana_feed_page = self.gamebanana_feed_page;
        let gamebanana_feed_loading = self.gamebanana_feed_loading;
        let gamebanana_feed_error = self.gamebanana_feed_error.clone();
        let gamebanana_installing = self.gamebanana_installing;
        let mods_program_id = self.menus.mods_game.as_ref().map(|(id, _)| *id);
        let manual_mod_count = self.data_dir.as_deref().zip(mods_program_id)
            .map(|(data, id)| zakuro_core::mods::unmanaged_mod_count(data, id))
            .unwrap_or(0);
        let ctgp_plugin_available = self.data_dir.as_deref()
            .is_some_and(zakuro_core::mods::ctgp_plugin_available);
        let plugins_enabled = self.settings.plugins_3gx_enabled;
        let mods_globally_enabled = mods_program_id
            .map(|id| self.settings.for_game(Some(id)).mods_enabled)
            .unwrap_or(self.settings.mods_enabled);
        // Never expose install, toggle, or remove actions while the runtime may be reading mod files.
        let show_mod_manager = game.is_none() && self.menus.mods_game.is_some();
        let playtime_summary = self.playtime.summary();
        let (menus, library, settings, jobs, waiting) = (&mut self.menus, &self.library, &mut self.settings, &self.jobs, &self.waiting);
        let mut actions = Vec::new();
        let overlay = gui.frame(window, |ui| {
            match &game {
                Some((name, performance, recompiled)) => {
                    actions.extend(menus.game(ui, name, program_id, show_fps.then_some(*performance), *recompiled, fast, jobs, waiting.len(), saved.as_deref(), backup_available, recording_active, playback_active, clip_capture_elapsed));
                    if let Some(text) = &corner {
                        menus::corner(ui.ctx(), text);
                    }
                }
                None => actions.extend(menus.library(ui, library, settings, jobs, waiting, &playtime_summary)),
            }
            let own = program_id.is_some_and(|id| settings.has_own(id));
            actions.extend(menus.settings(ui.ctx(), settings, own));
            let (mii_changed, mii_action) = menus.mii_editor(ui.ctx(), &mut settings.mii);
            if mii_changed { actions.push(Action::Settings); }
            if let Some(action) = mii_action { actions.push(action); }
            actions.extend(menus.game_settings(ui.ctx(), settings));
            if show_mod_manager {
                actions.extend(menus.mods(
                    ui.ctx(),
                    &managed_mods,
                    &managed_chpacks,
                    &installed_gamebanana_ids,
                    &gamebanana_categories,
                    gamebanana_categories_loading,
                    &gamebanana_feed,
                    gamebanana_feed_total,
                    gamebanana_feed_per_page,
                    gamebanana_feed_page,
                    gamebanana_feed_loading,
                    gamebanana_feed_error.as_deref(),
                    gamebanana_installing,
                    mods_globally_enabled,
                    plugins_enabled,
                    ctgp_plugin_available,
                    manual_mod_count,
                    jobs,
                ));
            }
            if menus.multiplayer_open {
                actions.extend(menus.multiplayer(ui.ctx(), settings, room.as_ref()));
            }
            if let Some(cheats) = &cheats {
                actions.extend(menus.cheats(ui.ctx(), cheats));
            }
            menus.achievements(ui.ctx(), &achievement_progress);
            actions.extend(menus.recordings(ui.ctx(), &recording_entries, game_available, recording_active, playback_active));
            actions.extend(menus.media_gallery(ui.ctx(), &media_entries));
            menus.achievement_notifications(ui.ctx());
            if let Some(request) = &keyboard {
                actions.extend(menus.keyboard(ui.ctx(), request));
            }
            actions.extend(menus.compiler_offer(ui.ctx()));
            menus.message(ui.ctx());
        });
        self.library.changed = false;
        for action in actions {
            self.act(action, event_loop);
        }
        overlay
    }

    fn present(&mut self, event_loop: &ActiveEventLoop) {
        let overlay = self.interface(event_loop);
        let blank = |screen: Screen| ((std::sync::Arc::new(Vec::new()), screen.width(), screen.height()), None);
        // the right eye's picture only while the 3D shows
        let stereo = self.active.stereo != settings::Stereo3d::Off;
        let (top, bottom, right) = match &mut self.game {
            Some(game) => {
                let top = shown(&mut game.system, Screen::Top);
                let bottom = shown(&mut game.system, Screen::Bottom);
                let right = stereo.then(|| shown_right(&mut game.system)).flatten();
                // The intermediate is for this display refresh only; the
                // next VSync refresh should show the actual guest frame.
                game.system.clear_between();
                (top, bottom, right)
            }
            None => (blank(Screen::Top), blank(Screen::Bottom), None),
        };
        let right = right.unwrap_or_else(|| blank(Screen::Top));
        let Some(backend) = &mut self.backend else { return };
        let (((top, top_width, top_height), top_gpu), ((bottom, bottom_width, bottom_height), bottom_gpu)) = (top, bottom);
        let ((right, right_width, right_height), right_gpu) = right;
        let result = backend.present(
            ScreenImage { width: top_width, height: top_height, pixels: &top, gpu: top_gpu },
            ScreenImage { width: bottom_width, height: bottom_height, pixels: &bottom, gpu: bottom_gpu },
            ScreenImage { width: right_width, height: right_height, pixels: &right, gpu: right_gpu },
            &overlay,
        );
        match result {
            Ok(()) | Err(PresentError::OutOfDate) => {}
            Err(error) => {
                log::error!("presentation failed: {error}");
                event_loop.exit();
            }
        }
    }
}

/// what the multiplayer window shows of Download Play: the offers in the
/// room, and where the guest is.
fn download_play_view(guest: &zakuro_core::download_play::Guest, members: &[zakuro_core::room::Member], library: &Library) -> menus::DlpView {
    use zakuro_core::download_play::Phase;
    let offers = guest
        .offers()
        .iter()
        .map(|heard| {
            let offer = &heard.offer;
            let smdh = library::Smdh::parse(&offer.smdh);
            let own = library.children.iter().any(|own| own.title_id == offer.child);
            let blocked = if offer.guests >= offer.most {
                Some("The host's game takes no more guests.".to_owned())
            } else if !offer.sends_child && !own {
                Some(
                    "The game to download is encrypted on the card, so either player needs a decrypted copy of it: \
                     decrypt the .cia in the card's Download Play partition with GodMode9 and put it in the games folder."
                        .to_owned(),
                )
            } else {
                None
            };
            menus::OfferView {
                child: offer.child,
                title: smdh.as_ref().map(|smdh| smdh.name.clone()).filter(|name| !name.is_empty()).unwrap_or_else(|| format!("{:016X}", offer.child)),
                host: members.iter().find(|member| member.mac == heard.host).map(|member| member.nickname.clone()).unwrap_or_default(),
                icon: smdh.map(|smdh| smdh.icon),
                guests: offer.guests,
                most: offer.most,
                blocked,
            }
        })
        .collect();
    let doing = guest.phase().map(|phase| match phase {
        Phase::Asking => ("Asking the host to join.".to_owned(), None),
        Phase::Waiting => ("Joined. The game downloads once the host starts it.".to_owned(), None),
        Phase::Receiving { got, total } => ("Downloading the game.".to_owned(), Some(*got as f32 / (*total).max(1) as f32)),
        Phase::Ready => ("Ready. Waiting for the host to start the game.".to_owned(), None),
        Phase::Begun { .. } => ("Starting the game.".to_owned(), None),
        Phase::Failed(why) => (why.clone(), None),
    });
    menus::DlpView { offers, doing }
}

/// a screen as the presenter takes it, straight from the GPU when it shares
/// the renderer's device and the GPU drew what the screen shows, else its
/// pixels.
fn shown(system: &mut System, screen: Screen) -> (zakuro_core::Screen, Option<GpuScreen>) {
    if let Some(gpu) = system.gpu_screen(screen) {
        let scale = system.gpu.scale();
        return ((std::sync::Arc::new(Vec::new()), screen.width() * scale, screen.height() * scale), Some(gpu));
    }
    (system.read_screen_scaled(screen), None)
}

/// the top screen's picture for the right eye, as shown gives the screens,
/// when the game draws in 3D.
fn shown_right(system: &mut System) -> Option<(zakuro_core::Screen, Option<GpuScreen>)> {
    if let Some(gpu) = system.gpu_right_eye() {
        let scale = system.gpu.scale();
        return Some(((std::sync::Arc::new(Vec::new()), Screen::Top.width() * scale, Screen::Top.height() * scale), Some(gpu)));
    }
    system.read_right_eye_scaled().map(|screen| (screen, None))
}

/// keeps the renderer kind referenced even when a backend feature is off.
const _: RendererKind = RendererKind::Software;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_state_backups_are_isolated_by_slot_and_latest_is_selected() {
        let root = std::env::temp_dir().join(format!("mk7-state-backups-{}", std::process::id()));
        let folder = root.join("backups");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&folder).unwrap();
        let state = root.join("1.state");
        let first = folder.join(format!("slot-1-{:039}.state", 1));
        let second = folder.join(format!("slot-1-{:039}.state", 2));
        let other_slot = folder.join(format!("slot-2-{:039}.state", 3));
        std::fs::write(&first, b"first").unwrap();
        std::fs::write(&second, b"second").unwrap();
        std::fs::write(&other_slot, b"other").unwrap();

        assert_eq!(latest_state_backup(&state, 1), Some(second.clone()));
        assert_eq!(std::fs::read(latest_state_backup(&state, 1).unwrap()).unwrap(), b"second");
        assert_eq!(latest_state_backup(&state, 2), Some(other_slot));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn overwriting_a_save_state_keeps_the_previous_bytes_in_a_backup() {
        let root = std::env::temp_dir().join(format!("mk7-state-overwrite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let state = root.join("1.state");
        std::fs::write(&state, b"old state").unwrap();

        let backup = backup_state(&state, 1).unwrap().unwrap();
        std::fs::write(&state, b"new state").unwrap();
        assert_eq!(std::fs::read(backup).unwrap(), b"old state");
        assert_eq!(std::fs::read(&state).unwrap(), b"new state");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn state_backup_history_keeps_only_the_newest_ten() {
        let root = std::env::temp_dir().join(format!("mk7-state-retention-{}", std::process::id()));
        let folder = root.join("backups");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&folder).unwrap();
        let state = root.join("1.state");
        for index in 0..12 {
            std::fs::write(folder.join(format!("slot-1-{index:039}.state")), [index as u8]).unwrap();
        }
        trim_state_backups(&state, 1, 10);
        let backups = state_backups(&state, 1);
        assert_eq!(backups.len(), 10);
        assert_eq!(backups.first().unwrap().file_name().unwrap().to_string_lossy(), format!("slot-1-{:039}.state", 2));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn save_folders_are_scoped_to_the_mario_kart_7_title_id() {
        let root = Path::new("/appdata/mario-kart-7");
        let title_id = 0x0004_0000_0003_0800;
        assert_eq!(
            game_save_data_dir(root, title_id),
            root.join("user/savedata/0004000000030800")
        );
        assert_eq!(
            game_state_dir(root, title_id),
            root.join("states/0004000000030800")
        );
    }

    /// a frame goes unshown only while the game runs behind with a
    /// presenter that waits for the display, a few in a row at most.
    #[test]
    fn frames_go_unshown_only_when_showing_would_wait() {
        assert!(skips_showing(true, true, true, 0));
        assert!(skips_showing(true, true, true, MAX_SKIPPED - 1));
        assert!(!skips_showing(true, true, true, MAX_SKIPPED), "a few in a row at most");
        assert!(!skips_showing(true, true, false, 0), "mailbox shows every frame");
        assert!(!skips_showing(true, false, true, 0), "on time");
        assert!(!skips_showing(false, true, true, 0), "paused");
    }
}


#[cfg(test)]
mod unlocked_fps_tests {
    use super::*;

    #[test]
    fn unlocked_presentation_never_accelerates_guest_simulation() {
        assert!(should_emulate(true, false, true), "a guest frame runs when its deadline arrives");
        assert!(!should_emulate(true, false, false), "an unlocked redraw before the deadline does not advance the game");
        assert!(should_emulate(true, true, false), "explicit fast-forward still bypasses the deadline");
        assert!(!should_emulate(false, true, true), "paused gameplay never advances");
    }

    #[test]
    fn unlocked_presentation_is_not_limited_by_the_guest_deadline() {
        assert!(uncapped_presentation(true, false), "unlocked presentation is available during normal gameplay");
        assert!(!uncapped_presentation(true, true), "fast-forward retains its own presentation cadence");
        assert!(!uncapped_presentation(false, false), "ordinary mode remains paced");
        assert!(!should_wait_for_frame(true, true), "uncapped host presentation does not sleep for guest timing");
        assert!(should_wait_for_frame(false, true), "ordinary mode retains its frame pacing");
        assert!(!should_wait_for_frame(false, false), "a due guest frame does not sleep");
    }
}
