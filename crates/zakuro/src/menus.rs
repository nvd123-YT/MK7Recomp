//! the library, the menu over a game and the settings, drawn with egui.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};

use egui::{Align, Color32, Layout, RichText, Vec2};
use winit::keyboard::KeyCode;
use zakuro_core::services::keyboard::Request;

use crate::library::{Game, Library, ICON_SIZE};
use crate::recompile::{Job, JobKind, Stage, Wanted};
use crate::gamepad::button_name;
use crate::settings::{
    game_key, CameraSource, Filter, GameSettings, Keys, Language, MicrophoneSource, Orientation, PadButtons, PadKey, Renderer, Screens, Settings, Stereo3d, TopShape, VertexShading,
};

/// Sampled runtime metrics shown by the F3 performance HUD.
#[derive(Debug, Clone, Copy)]
pub struct Performance {
    /// guest simulation frames completed per second.
    pub fps: f32,
    /// host frames presented per second, including interpolated images.
    pub presented_fps: f32,
    pub frame_ms: f32,
    pub p95_ms: f32,
    pub worst_ms: f32,
    pub emulation_ms: f32,
    /// Host CPU time spent processing GPU command lists, not hardware GPU time.
    pub gpu_host_ms: f32,
    pub draws_per_frame: f32,
    pub vertices_per_frame: f32,
    pub gpu_vertex_shaders: Option<bool>,
    /// Most recent 120 measured frame intervals, in milliseconds, oldest first.
    pub frame_times_ms: [f32; 120],
    pub frame_times_len: usize,
}

impl Default for Performance {
    fn default() -> Self {
        Self {
            fps: 0.0,
            presented_fps: 0.0,
            frame_ms: 0.0,
            p95_ms: 0.0,
            worst_ms: 0.0,
            emulation_ms: 0.0,
            gpu_host_ms: 0.0,
            draws_per_frame: 0.0,
            vertices_per_frame: 0.0,
            gpu_vertex_shaders: None,
            frame_times_ms: [0.0; 120],
            frame_times_len: 0,
        }
    }
}

impl Performance {
    pub fn report(self) -> String {
        let shading = match self.gpu_vertex_shaders {
            Some(true) => "GPU vertex shaders",
            Some(false) => "CPU vertex shaders",
            None => "hardware rasterizer unavailable",
        };
        format!(
            "Mario Kart 7 Recomp performance\nEmulated FPS: {:.1}\nPresented FPS: {:.1}\nFrame time: {:.2} ms average, {:.2} ms p95, {:.2} ms worst\nEmulation: {:.2} ms/frame\nGPU command host time: {:.2} ms/frame\nDraw calls: {:.1}/frame\nVertices: {:.0}/frame\n{}",
            self.fps, self.presented_fps, self.frame_ms, self.p95_ms, self.worst_ms, self.emulation_ms,
            self.gpu_host_ms, self.draws_per_frame, self.vertices_per_frame, shading
        )
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum AchievementFilter {
    #[default]
    All,
    Unlocked,
    Locked,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum AchievementSort {
    #[default]
    GameOrder,
    Name,
    Points,
}

/// what the user asked for.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Play(PathBuf),
    /// recompile these games of the library, one after the other.
    Recompile(Vec<Wanted>),
    /// download a compiler, then recompile these games of the library with
    /// it.
    DownloadCompiler(Vec<Wanted>),
    /// recompile the CTGP-7 plugin for this title into native code.
    RecompileCtgpPlugin(u64),
    /// download a compiler, then recompile the CTGP-7 plugin for this title.
    DownloadCompilerForPlugin(u64),
    /// stop building the CTGP-7 plugin for this title.
    CancelCtgpPluginRecompile(u64),
    /// open the in-app mod manager for this title.
    Mods(u64),
    /// open this title's LayeredFS mods folder in the file manager.
    OpenModsFolder(u64),
    /// import a selected, already-extracted LayeredFS folder.
    InstallManagedMod(u64),
    /// import a ZIP containing one LayeredFS package.
    InstallManagedModArchive(u64),
    /// switch one independent LayeredFS package.
    ToggleManagedMod(u64, String, bool),
    /// switch all launcher-managed LayeredFS packages for one title.
    SetAllManagedModsEnabled(u64, bool),
    /// remove one package installed by the in-app mod manager.
    RemoveManagedMod(u64, String),
    /// install a .chpack file or ZIP of CTGP-7 character packs.
    InstallCtgpChpacks,
    /// explicitly enable 3GX loading after the user chooses to use CTGP-7 packs.
    Enable3gxPlugins,
    /// open CTGP-7's MyStuff/Characters folder.
    OpenCtgpChpackFolder,
    /// open the emulated SD-card root (user/sdmc) for CTGP-7 resources and plugins.
    OpenSdCardFolder,
    /// remove one installed CTGP-7 character pack.
    RemoveCtgpChpack(String),
    /// browse a page of GameBanana's Mario Kart 7 mod hub.
    SearchGameBananaMods(String, Option<u64>, usize),
    /// load the categories available for Mario Kart 7 on GameBanana.
    LoadGameBananaCategories,
    /// download and install a GameBanana submission.
    DownloadGameBananaMod(u64, String),
    /// open a GameBanana submission in the system's default browser.
    OpenGameBanana(String),
    /// open the application's saves, logs and tools folder.
    OpenDataFolder,
    /// open this game's savedata archive folder.
    OpenGameSaves(u64),
    /// open this game's save-state folder.
    OpenGameStates(u64),
    /// open this game's save-state recovery backups.
    OpenStateBackups(u64),
    /// stop recompiling the game with this id, or waiting to.
    CancelRecompile(u64),
    /// leave only the game recompiling now, none of those waiting.
    CancelWaiting,
    ChooseFolder,
    /// import the user's own 3DS NAND backup and extract its device identity.
    ImportNand,
    /// import a checksummed 3DS Mii record from a .mii/.bin file.
    ImportMii,
    /// export the current checksummed 3DS Mii record to a .mii file.
    ExportMii,
    ChooseBackground,
    /// pick the picture the cameras see.
    ChooseCameraPicture,
    /// save the game's state to the slot chosen, or load it from there.
    SaveState,
    LoadState,
    /// restore the newest backup of the selected save-state slot.
    RestoreStateBackup,
    /// open a room and join it, join another's, or leave the one joined.
    HostRoom,
    JoinRoom,
    LeaveRoom,
    /// take part in the Download Play offer at this place in the list, or
    /// leave the one taken part in.
    DlpJoin(usize),
    DlpLeave,
    Rescan,
    Resume,
    Reset,
    Library,
    Fullscreen,
    /// copy what a report on the game wants.
    CopyReport,
    Quit,
    /// the settings changed, to save and apply.
    Settings,
    /// close the game's keyboard with this text and the button pressed.
    Keyboard(String, usize),
    /// turn the running game's cheat at this index on or off.
    Cheat(usize, bool),
    /// add a cheat, its name and its code, to the running game.
    AddCheat(String, String),
    /// read the running game's cheats from their file again.
    ReloadCheats,
    /// show the cheats folder.
    CheatsFolder,
    /// start a timestamped input recording in the local recordings folder.
    StartRecording,
    /// finish and flush the active input recording.
    StopRecording,
    /// open the local input recordings folder.
    OpenRecordings,
    /// choose an input recording and replay it from its recorded game clock.
    PickRecording,
    /// start a selected recording using the current game's ROM.
    PlayRecording(PathBuf),
    /// stop replay playback and resume live input.
    StopReplay,
    /// begin capturing the current gameplay session to an MP4 clip.
    StartClipCapture,
    /// finish encoding the active MP4 clip.
    StopClipCapture,
    /// save a two-screen PNG screenshot.
    SaveScreenshot,
    /// open the local gameplay clips folder.
    OpenClipsFolder,
    /// open the local screenshots folder.
    OpenScreenshotsFolder,
    /// open a completed MP4 clip in the operating system's default video player.
    PlayMedia(PathBuf),
    /// delete one app-owned screenshot or completed clip after confirmation.
    DeleteMedia(PathBuf),
    /// delete an input recording after the user confirms.
    DeleteRecording(PathBuf),
}

/// what a compiler download was offered for.
#[derive(Debug, Clone, PartialEq)]
pub enum CompilerOffer {
    Games(Vec<Wanted>),
    Plugin(u64),
}

#[derive(Default)]
pub struct Menus {
    /// the menu over a running game.
    pub menu_open: bool,
    /// whether the shared 30-entry achievement catalog is being shown.
    pub achievements_open: bool,
    /// whether the local input-recording library is being shown.
    pub recordings_open: bool,
    recording_search: String,
    removing_recording: Option<PathBuf>,
    /// whether the combined screenshot and MP4 media gallery is being shown.
    pub media_gallery_open: bool,
    media_search: String,
    pub(crate) selected_media_path: Option<PathBuf>,
    pub(crate) media_preview_texture: Option<(PathBuf, egui::TextureHandle)>,
    pub(crate) media_preview_loading: Option<(PathBuf, Receiver<Result<egui::ColorImage, String>>)>,
    pub(crate) media_preview_error: Option<(PathBuf, String)>,
    removing_media: Option<PathBuf>,
    achievement_search: String,
    achievement_filter: AchievementFilter,
    achievement_sort: AchievementSort,
    /// the cheats window, and the cheat being written in it.
    pub cheats_open: bool,
    cheat_name: String,
    cheat_code: String,
    pub settings_open: bool,
    /// whether the editable console Mii window is open.
    pub mii_editor_open: bool,
    /// the game whose own settings are open, its id and its name.
    pub game_settings: Option<(u64, String)>,
    /// the title whose LayeredFS packages are being managed in the library.
    pub mods_game: Option<(u64, String)>,
    /// The current LayeredFS list, refreshed only after a change rather than every frame.
    pub managed_mods: Vec<zakuro_core::mods::ManagedMod>,
    /// CTGP-7 character packs installed in the guest SD card.
    pub managed_chpacks: Vec<zakuro_core::mods::ManagedChpack>,
    /// GameBanana submission IDs whose installed files or managed folders are present.
    pub installed_gamebanana_ids: Vec<u64>,
    /// query and category selected in the online GameBanana browser.
    pub gamebanana_search: String,
    pub gamebanana_category: Option<u64>,
    /// local filter for LayeredFS packages.
    pub managed_mod_search: String,
    /// exclude GameBanana listings explicitly tagged CTGP-7/Chpack-specific.
    pub gamebanana_no_ctgp_only: bool,
    /// Downloaded GameBanana thumbnail textures and in-flight image decoders.
    gamebanana_thumbnail_textures: HashMap<u64, egui::TextureHandle>,
    gamebanana_thumbnail_loading: HashMap<u64, Receiver<Result<egui::ColorImage, String>>>,
    gamebanana_thumbnail_failed: HashSet<u64>,
    /// a managed package waiting for the player's remove confirmation.
    removing_mod: Option<(u64, String)>,
    /// a CTGP-7 character pack waiting for the player's remove confirmation.
    removing_chpack: Option<String>,
    /// the binding waiting for a key, by its place in Keys::all_mut.
    pub rebinding: Option<usize>,
    /// the controller binding waiting for a button, by its place in
    /// PadButtons::all_mut.
    pub rebinding_pad: Option<usize>,
    /// the wheel axis waiting to be bound: steering, accelerator or brake.
    pub rebinding_wheel: Option<usize>,
    /// something to tell the user, until they close it.
    pub message: Option<String>,
    /// something to tell the user for a moment, over the game, and since
    /// when.
    pub toast: Option<(String, std::time::Instant)>,
    /// Newly earned standalone achievements waiting for their own notification.
    pending_achievement_notifications: VecDeque<(String, u32)>,
    active_achievement_notification: Option<(String, u32, std::time::Instant)>,
    /// the slot states are saved to and loaded from, 1 to 9.
    pub slot: u8,
    /// the multiplayer window, and the password typed in it.
    pub multiplayer_open: bool,
    pub room_password: String,
    /// the icons of the games offered for Download Play.
    dlp_icons: HashMap<u64, egui::TextureHandle>,
    /// a report on the game, to copy from the message it goes with, and
    /// from no other.
    pub report: Option<(String, String)>,
    /// what is being typed into the game's keyboard, and what it asked for.
    typing: Option<(Request, String)>,
    /// the library's games or plugin to recompile once the player agrees
    /// to download a compiler for them.
    pub compiler_offer: Option<CompilerOffer>,
    icons: HashMap<PathBuf, egui::TextureHandle>,
    background: Background,
}

/// one local input recording, shown in the recordings library.
#[derive(Debug, Clone)]
pub struct RecordingEntry {
    pub path: PathBuf,
    pub name: String,
    pub size: String,
    pub modified: String,
}

/// the kind of media saved by the emulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Screenshot,
    Clip,
}

/// one locally saved screenshot or MP4 gameplay clip.
#[derive(Debug, Clone)]
pub struct MediaEntry {
    pub path: PathBuf,
    pub name: String,
    pub size: String,
    pub modified: String,
    pub kind: MediaKind,
}

/// the room the player is in, as the multiplayer window shows it.
pub struct RoomView {
    pub name: String,
    /// each member's nickname and the game they play.
    pub members: Vec<(String, String)>,
    /// the port of the room this program holds open, when it is its own.
    pub port: Option<u16>,
    /// Download Play, while no game runs.
    pub download_play: Option<DlpView>,
}

/// the Download Play offers in the room, and where the guest is.
pub struct DlpView {
    pub offers: Vec<OfferView>,
    /// what the guest is doing, and how far along, while it takes part.
    pub doing: Option<(String, Option<f32>)>,
}

pub struct OfferView {
    pub child: u64,
    pub title: String,
    pub host: String,
    /// RGBA, ICON_SIZE square.
    pub icon: Option<Vec<u8>>,
    pub guests: u8,
    pub most: u8,
    /// why the player can't take part, when they can't.
    pub blocked: Option<String>,
}

/// the picture behind the library, decoded away from the interface.
#[derive(Default)]
struct Background {
    /// the file shown or being read.
    path: Option<PathBuf>,
    texture: Option<egui::TextureHandle>,
    loading: Option<Receiver<Result<egui::ColorImage, String>>>,
}

/// a bounded numeric Mii attribute in its native 3DS field range.
fn mii_slider(ui: &mut egui::Ui, label: &str, value: &mut u8, maximum: u8) {
    ui.add(egui::Slider::new(value, 0..=maximum).text(label));
}

/// a Mii value whose valid range starts above zero (eyebrow height).
fn mii_slider_range(ui: &mut egui::Ui, label: &str, value: &mut u8, minimum: u8, maximum: u8) {
    ui.add(egui::Slider::new(value, minimum..=maximum).text(label));
}

/// the longest side a background is kept at, bigger ones are scaled down.
const BACKGROUND_SIDE: u32 = 2560;

impl Background {
    /// the texture for path, starting to read it when it changed, none until
    /// it is ready or when there is no picture.
    fn get(&mut self, ctx: &egui::Context, path: Option<&Path>) -> Result<Option<&egui::TextureHandle>, String> {
        if self.path.as_deref() != path {
            self.path = path.map(Path::to_owned);
            self.texture = None;
            self.loading = path.map(|path| {
                let (send, receive) = channel();
                let path = path.to_owned();
                std::thread::spawn(move || {
                    let _ = send.send(decode(&path));
                });
                receive
            });
        }
        if let Some(receive) = &self.loading {
            match receive.try_recv() {
                Ok(image) => {
                    self.loading = None;
                    self.texture = Some(ctx.load_texture("library background", image?, egui::TextureOptions::LINEAR));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => ctx.request_repaint(),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => self.loading = None,
            }
        }
        Ok(self.texture.as_ref())
    }
}

fn decode(path: &Path) -> Result<egui::ColorImage, String> {
    let image = image::open(path).map_err(|error| format!("could not open {}, {error}", path.display()))?;
    let image = if image.width().max(image.height()) > BACKGROUND_SIDE {
        image.resize(BACKGROUND_SIDE, BACKGROUND_SIDE, image::imageops::FilterType::Triangle)
    } else {
        image
    };
    let rgba = image.to_rgba8();
    Ok(egui::ColorImage::from_rgba_unmultiplied([rgba.width() as usize, rgba.height() as usize], rgba.as_raw()))
}

/// the part of a picture that fills an area without stretching it, cutting
/// off what sticks out on either side.
fn cover(area: Vec2, picture: [usize; 2]) -> egui::Rect {
    let (width, height) = (picture[0].max(1) as f32, picture[1].max(1) as f32);
    let area_ratio = area.x / area.y.max(1.0);
    let picture_ratio = width / height;
    if area_ratio > picture_ratio {
        // wider area, the picture's top and bottom are cut
        let shown = picture_ratio / area_ratio;
        egui::Rect::from_min_max(egui::pos2(0.0, (1.0 - shown) / 2.0), egui::pos2(1.0, (1.0 + shown) / 2.0))
    } else {
        let shown = area_ratio / picture_ratio;
        egui::Rect::from_min_max(egui::pos2((1.0 - shown) / 2.0, 0.0), egui::pos2((1.0 + shown) / 2.0, 1.0))
    }
}

impl Menus {
    /// whether something is open that stops the game while it is.
    pub fn over_game(&self) -> bool {
        self.menu_open || self.settings_open || self.game_settings.is_some()
    }

    /// the library, filling the window. waiting are the games waiting for
    /// their turn to recompile.
    pub fn library(&mut self, ui: &mut egui::Ui, library: &Library, settings: &Settings, jobs: &[Job], waiting: &[Wanted], playtime_summary: &str) -> Vec<Action> {
        let mut actions = Vec::new();
        if library.changed {
            self.icons.clear();
        }
        egui::Panel::top("library bar").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.heading("Mario Kart 7 Recomp");
                ui.separator();
                match &settings.games {
                    Some(folder) => ui.label(folder.display().to_string()),
                    None => ui.label(RichText::new("no Mario Kart 7 dump folder yet").weak()),
                };
                if ui.button("Import NAND…").on_hover_text("Import one GodMode9 NAND.zip or NAND.bin backup. The importer validates the embedded essential.exefs and extracts the device identity locally. Friends save decryption is still experimental.").clicked() {
                        actions.push(Action::ImportNand);
                    }
                    if ui.button("Settings").clicked() {
                        self.settings_open = true;
                    }
                    if ui.button("Multiplayer").clicked() {
                        self.multiplayer_open = true;
                    }
                    if ui.button("Achievements").clicked() {
                        self.achievements_open = true;
                    }
                    if ui.button("Recordings").clicked() {
                        self.recordings_open = true;
                    }
                    if ui.button("Media").on_hover_text("Browse screenshots and MP4 gameplay clips.").clicked() {
                        self.media_gallery_open = true;
                    }
                    if ui.add_enabled(settings.games.is_some(), egui::Button::new("Refresh")).clicked() {
                        actions.push(Action::Rescan);
                    }
                    if ui.button("Choose folder…").clicked() {
                        actions.push(Action::ChooseFolder);
                    }
                    let outdated = idle(library.games.iter().filter(|game| game.outdated).map(Game::wanted), jobs, waiting);
                    if !outdated.is_empty() {
                        let recompile = ui.button(format!("Recompile outdated ({})", outdated.len())).on_hover_text(
                            "These games were recompiled by an older version of Mario Kart 7 Recomp. Recompiling them again gives them the latest improvements. They go one at a time, around ten minutes each, and games can be played meanwhile.",
                        );
                        if recompile.clicked() {
                            actions.push(Action::Recompile(outdated));
                        }
                    }
                    if !waiting.is_empty() && ui.button(format!("Cancel the {} waiting", waiting.len())).on_hover_text("The game recompiling now carries on.").clicked() {
                        actions.push(Action::CancelWaiting);
                    }
            });
            ui.add_space(6.0);
        });
        let background = match self.background.get(ui.ctx(), settings.background.as_deref()) {
            Ok(texture) => texture.map(|texture| (texture.id(), texture.size())),
            Err(error) => {
                self.message = Some(error);
                None
            }
        };
        egui::CentralPanel::default().show(ui, |ui| {
            if let Some((texture, size)) = background {
                let area = ui.clip_rect();
                let alpha = (settings.background_opacity.clamp(0.0, 1.0) * 255.0).round() as u8;
                ui.painter().image(texture, area, cover(area.size(), size), Color32::from_white_alpha(alpha));
            }
            if settings.games.is_none() {
                ui.vertical_centered(|ui| {
                    ui.add_space(ui.available_height() / 3.0);
                    ui.label("Pick the folder containing your Mario Kart 7 dump(s).");
                    if ui.button("Choose folder…").clicked() {
                        actions.push(Action::ChooseFolder);
                    }
                });
                return;
            }
            if library.is_scanning() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Looking for Mario Kart 7 dumps…");
                });
                return;
            }
            if library.games.is_empty() {
                ui.label("No supported Mario Kart 7 .3ds, .cci, .cxi or .cia dumps were found in that folder.");
                return;
            }
            ui.label(RichText::new(playtime_summary).weak().small());
            egui::ScrollArea::vertical().show(ui, |ui| {
                for game in &library.games {
                    let job = jobs.iter().find(|job| job.kind == JobKind::Game && job.program_id == game.program_id);
                    // over a picture, each game gets a backing to keep it
                    // readable
                    let mut frame = egui::Frame::group(ui.style());
                    if background.is_some() {
                        frame = frame.fill(ui.visuals().panel_fill.gamma_multiply(0.85));
                    }
                    frame.show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let icon = game.icon.as_ref().map(|pixels| {
                                self.icons.entry(game.path.clone()).or_insert_with(|| {
                                    let image = egui::ColorImage::from_rgba_unmultiplied([ICON_SIZE, ICON_SIZE], pixels);
                                    ui.ctx().load_texture(game.path.display().to_string(), image, egui::TextureOptions::LINEAR)
                                })
                            });
                            match icon {
                                Some(texture) => {
                                    ui.add(egui::Image::new(&*texture).fit_to_exact_size(Vec2::splat(ICON_SIZE as f32)));
                                }
                                None => {
                                    ui.allocate_space(Vec2::splat(ICON_SIZE as f32));
                                }
                            }
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&game.name).strong().size(16.0));
                                if !game.publisher.is_empty() {
                                    ui.label(&game.publisher);
                                }
                                if let Some(problem) = &game.problem {
                                    ui.label(RichText::new(problem).color(Color32::from_rgb(230, 160, 80)));
                                    return;
                                }
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(format!("{:016X}", game.program_id)).weak().monospace());
                                    if game.outdated {
                                        ui.label(RichText::new("recompiled by an older version").color(Color32::from_rgb(220, 180, 100)));
                                    } else if game.recompiled {
                                        ui.label(RichText::new("recompiled").color(Color32::from_rgb(110, 200, 120)));
                                    }
                                    if game.modded {
                                        ui.label(RichText::new("mods").color(Color32::from_rgb(120, 170, 230)));
                                    }
                                    if settings.has_own(game.program_id) {
                                        ui.label(RichText::new("own settings").color(Color32::from_rgb(120, 170, 230)));
                                    }
                                    if let Some(update) = &game.update {
                                        let version = zakuro_fs::version_name(update.version);
                                        ui.label(RichText::new(format!("update {version}")).color(Color32::from_rgb(220, 180, 100)));
                                    }
                                    if !game.dlc.is_empty() {
                                        ui.label(RichText::new("DLC").color(Color32::from_rgb(220, 180, 100)));
                                    }
                                });
                            });
                            if game.problem.is_some() {
                                return;
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button(RichText::new("▶ Play").size(15.0)).clicked() {
                                    actions.push(Action::Play(game.path.clone()));
                                }
                                match job {
                                    Some(job) if !job.stage().finished() => {
                                        if ui.button("Cancel").clicked() {
                                            actions.push(Action::CancelRecompile(job.program_id));
                                        }
                                        progress(ui, job);
                                    }
                                    _ if waiting.iter().any(|wanted| wanted.program_id == game.program_id) => {
                                        if ui.button("Cancel").clicked() {
                                            actions.push(Action::CancelRecompile(game.program_id));
                                        }
                                        ui.label(RichText::new("waiting to recompile").weak());
                                    }
                                    _ => {
                                        let label = if game.recompiled { "Recompile again" } else { "Recompile" };
                                        if ui.button(label).on_hover_text("Turn the game's code into native code with 3dsrecomp, which makes it run faster. It takes around ten minutes and needs a C compiler, gcc or clang, or Zig, which Mario Kart 7 Recomp offers to download when the computer has neither.").clicked() {
                                            actions.push(Action::Recompile(vec![game.wanted()]));
                                        }
                                        if let Some(Stage::Failed(error)) = job.map(Job::stage) {
                                            ui.label(RichText::new(format!("failed, {error}")).color(Color32::LIGHT_RED));
                                        }
                                    }
                                }
                                if ui.button("Mods").on_hover_text("Install extracted LayeredFS mods, switch each one on or off, or remove it.").clicked() {
                                    actions.push(Action::Mods(game.program_id));
                                }
                                if ui.button("Settings").on_hover_text("What this game has of its own, over the general settings.").clicked() {
                                    self.game_settings = Some((game.program_id, game.name.clone()));
                                }
                            });
                        });
                    });
                }
            });
        });
        actions
    }

    /// what goes over a running game, the menu when it is open and the
    /// sampled performance HUD when asked for.
    #[allow(clippy::too_many_arguments)]
    pub fn game(
        &mut self,
        ui: &mut egui::Ui,
        name: &str,
        program_id: Option<u64>,
        performance: Option<Performance>,
        recompiled: bool,
        fast: bool,
        jobs: &[Job],
        waiting: usize,
        saved: Option<&str>,
        backup_available: bool,
        recording_active: bool,
        playback_active: bool,
        clip_capture_elapsed: Option<u64>,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let clip_capture_active = clip_capture_elapsed.is_some();
        let ctx = ui.ctx().clone();
        if let Some((text, since)) = &self.toast {
            if since.elapsed() < std::time::Duration::from_millis(2500) {
                egui::Area::new(egui::Id::new("toast"))
                    .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0, 8.0))
                    .interactable(false)
                    .show(&ctx, |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| {
                            ui.label(text);
                        });
                    });
                ctx.request_repaint();
            } else {
                self.toast = None;
            }
        }
        if recording_active || playback_active || clip_capture_active {
            egui::Area::new(egui::Id::new("session-capture-status"))
                .anchor(egui::Align2::RIGHT_TOP, Vec2::new(-8.0, if fast { 38.0 } else { 8.0 }))
                .interactable(false)
                .show(&ctx, |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        if let Some(seconds) = clip_capture_elapsed {
                            ui.label(RichText::new(format!("● MP4 REC  {:02}:{:02}", seconds / 60, seconds % 60)).color(Color32::LIGHT_RED).strong().monospace());
                        } else if recording_active {
                            ui.label(RichText::new("● RECORDING INPUT").color(Color32::LIGHT_RED).strong().monospace());
                        } else {
                            ui.label(RichText::new("▶ REPLAY PLAYBACK").color(Color32::LIGHT_GREEN).strong().monospace());
                        }
                    });
                });
        }
        if fast {
            egui::Area::new(egui::Id::new("fast forward"))
                .anchor(egui::Align2::RIGHT_TOP, Vec2::new(-8.0, 8.0))
                .interactable(false)
                .show(&ctx, |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.label(RichText::new("» fast forward").monospace());
                    });
                });
        }
        if let Some(perf) = performance {
            // clicks go through to the screen under it
            egui::Area::new(egui::Id::new("performance hud")).fixed_pos(egui::pos2(8.0, 8.0)).interactable(false).show(&ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.monospace(format!("{:.0} FPS emulated  ·  {:.0} FPS presented  ·  {:.2} ms/frame  ·  p95 {:.2} ms  ·  worst {:.2} ms", perf.fps, perf.presented_fps, perf.frame_ms, perf.p95_ms, perf.worst_ms));
                    ui.monospace(format!("Emulation {:.2} ms/frame  ·  GPU host {:.2} ms/frame", perf.emulation_ms, perf.gpu_host_ms));
                    ui.monospace(format!("{:.1} draws/frame  ·  {:.0} vertices/frame", perf.draws_per_frame, perf.vertices_per_frame));
                    ui.monospace(match perf.gpu_vertex_shaders {
                        Some(true) => "Vertex shaders: GPU",
                        Some(false) => "Vertex shaders: CPU",
                        None => "Vertex shaders: hardware rasterizer unavailable",
                    });

                    // 120 samples are approximately the last two seconds at
                    // MK7's refresh cadence. Spikes are capped at 50 ms so
                    // short hitches remain visible beside the 16.7 ms target.
                    let (graph, _) = ui.allocate_exact_size(
                        Vec2::new(300.0, 58.0),
                        egui::Sense::hover(),
                    );
                    let painter = ui.painter_at(graph);
                    painter.rect_filled(graph, 2.0, Color32::from_black_alpha(24));
                    let target_y = graph.bottom() - (16.67 / 50.0) * graph.height();
                    painter.line_segment(
                        [egui::pos2(graph.left(), target_y), egui::pos2(graph.right(), target_y)],
                        egui::Stroke::new(1.0, Color32::LIGHT_GREEN),
                    );
                    let count = perf.frame_times_len.min(perf.frame_times_ms.len());
                    if count > 1 {
                        let points: Vec<egui::Pos2> = perf.frame_times_ms[..count]
                            .iter()
                            .enumerate()
                            .map(|(index, frame_ms)| {
                                let x = graph.left()
                                    + index as f32 / (count - 1) as f32 * graph.width();
                                let y = graph.bottom()
                                    - frame_ms.clamp(0.0, 50.0) / 50.0 * graph.height();
                                egui::pos2(x, y)
                            })
                            .collect();
                        painter.add(egui::Shape::line(
                            points,
                            egui::Stroke::new(1.5, Color32::LIGHT_BLUE),
                        ));
                    }
                    ui.label(RichText::new("Frame time · last 120 frames · green = 16.7 ms target").weak().small());
                });
            });
        }
        if !self.menu_open {
            return actions;
        }
        egui::Window::new("Paused")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(&ctx, |ui| {
                ui.label(RichText::new(name).strong());
                ui.label(RichText::new(if recompiled { "running its recompiled code" } else { "interpreted" }).weak());
                ui.add_space(6.0);
                let wide = |ui: &mut egui::Ui, text: &str| ui.add_sized([200.0, 28.0], egui::Button::new(text)).clicked();
                if wide(ui, "Resume") {
                    actions.push(Action::Resume);
                }
                if wide(ui, "Reset") {
                    actions.push(Action::Reset);
                }
                if wide(ui, "Fullscreen") {
                    actions.push(Action::Fullscreen);
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(egui::DragValue::new(&mut self.slot).range(1..=9).prefix("Slot "));
                    ui.label(RichText::new(saved.unwrap_or("empty")).weak());
                });
                ui.label(RichText::new("F2 mute · F3 performance HUD · F6/F7 slots · F5 save · F8 load · F12 input record · Ctrl/Cmd+F12 MP4 clip · Ctrl/Cmd+F11 screenshot").weak().small());
                ui.horizontal(|ui| {
                    if recording_active {
                        if ui.add_sized([98.0, 26.0], egui::Button::new("Stop recording")).clicked() {
                            actions.push(Action::StopRecording);
                        }
                    } else if !playback_active && ui.add_sized([128.0, 26.0], egui::Button::new("Restart & record")).on_hover_text("Restart Mario Kart 7 and begin capturing from the first frame, so the replay can reproduce the same session.").clicked() {
                        actions.push(Action::StartRecording);
                    }
                    if playback_active {
                        if ui.add_sized([98.0, 26.0], egui::Button::new("Stop replay")).clicked() {
                            actions.push(Action::StopReplay);
                        }
                    } else if !recording_active && ui.add_sized([98.0, 26.0], egui::Button::new("Play recording…")).clicked() {
                        actions.push(Action::PickRecording);
                    }
                });
                if ui.add_sized([200.0, 26.0], egui::Button::new("Open recordings")).clicked() {
                    actions.push(Action::OpenRecordings);
                }
                ui.horizontal(|ui| {
                    if let Some(seconds) = clip_capture_elapsed {
                        if ui.add_sized([98.0, 26.0], egui::Button::new(format!("Stop MP4 · {:02}:{:02}", seconds / 60, seconds % 60))).clicked() {
                            actions.push(Action::StopClipCapture);
                        }
                    } else if ui.add_sized([98.0, 26.0], egui::Button::new("Record MP4")).on_hover_text("Capture both game screens and the game's audio to an H.264/AAC MP4 file. FFmpeg is required.").clicked() {
                        actions.push(Action::StartClipCapture);
                    }
                    if ui.add_sized([98.0, 26.0], egui::Button::new("Screenshot")).clicked() {
                        actions.push(Action::SaveScreenshot);
                    }
                });
                if ui.add_sized([200.0, 26.0], egui::Button::new("Open clips folder")).clicked() {
                    actions.push(Action::OpenClipsFolder);
                }
                if ui.add_sized([200.0, 26.0], egui::Button::new("Browse media gallery")).clicked() {
                    self.media_gallery_open = true;
                }
                if ui.add_sized([200.0, 26.0], egui::Button::new("Open screenshots folder")).clicked() {
                    actions.push(Action::OpenScreenshotsFolder);
                }
                if let Some(perf) = performance {
                    if ui.button("Copy performance report").on_hover_text("Copy frame-time percentiles, CPU/GPU-host timings and geometry workload.").clicked() {
                        ui.ctx().copy_text(perf.report());
                    }
                }
                ui.horizontal(|ui| {
                    if ui.add_sized([98.0, 28.0], egui::Button::new("Save state")).on_hover_text("F5 saves to this slot while playing.").clicked() {
                        actions.push(Action::SaveState);
                    }
                    if ui
                        .add_enabled(saved.is_some(), egui::Button::new("Load state").min_size(Vec2::new(98.0, 28.0)))
                        .on_hover_text("F8 loads this slot while playing.")
                        .clicked()
                    {
                        actions.push(Action::LoadState);
                    }
                });
                if ui
                    .add_enabled(backup_available, egui::Button::new("Restore previous backup").min_size(Vec2::new(200.0, 26.0)))
                    .on_hover_text("Restore the newest recovery copy for this slot. The current running state is backed up first.")
                    .clicked()
                {
                    actions.push(Action::RestoreStateBackup);
                }
                if let Some(program_id) = program_id {
                    ui.horizontal(|ui| {
                        if ui.add_sized([98.0, 26.0], egui::Button::new("Open save data"))
                            .on_hover_text("Open Mario Kart 7's savedata archive on your computer.")
                            .clicked()
                        {
                            actions.push(Action::OpenGameSaves(program_id));
                        }
                        if ui.add_sized([98.0, 26.0], egui::Button::new("Open save states"))
                            .on_hover_text("Open the folder containing this game's numbered save-state slots.")
                            .clicked()
                        {
                            actions.push(Action::OpenGameStates(program_id));
                        }
                    });
                    if ui.add_sized([200.0, 26.0], egui::Button::new("Open save backups"))
                        .on_hover_text("Browse timestamped recovery copies of overwritten save-state slots.")
                        .clicked()
                    {
                        actions.push(Action::OpenStateBackups(program_id));
                    }
                }
                ui.add_space(4.0);
                if wide(ui, "Settings") {
                    self.settings_open = true;
                }
                if let Some(program_id) = program_id.filter(|_| wide(ui, "Settings for this game")) {
                    self.game_settings = Some((program_id, name.to_owned()));
                }
                if wide(ui, "Achievements") {
                    self.achievements_open = true;
                }
                if wide(ui, "Recordings") {
                    self.recordings_open = true;
                }
                if wide(ui, "Cheats") {
                    self.cheats_open = true;
                }
                if wide(ui, "Multiplayer") {
                    self.multiplayer_open = true;
                }
                if ui
                    .add_sized([200.0, 28.0], egui::Button::new("Show the camera a picture"))
                    .on_hover_text("Pick a picture for the console's cameras to see, a QR code's say, in place of the computer's camera.")
                    .clicked()
                {
                    actions.push(Action::ChooseCameraPicture);
                }
                if wide(ui, "Copy info for a report") {
                    actions.push(Action::CopyReport);
                }
                if wide(ui, "Back to the library") {
                    actions.push(Action::Library);
                }
                if wide(ui, "Quit") {
                    actions.push(Action::Quit);
                }
                for job in jobs.iter().filter(|job| job.kind == JobKind::Game && !job.stage().finished()) {
                    ui.separator();
                    ui.label(&job.name);
                    progress(ui, job);
                }
                if waiting > 0 {
                    ui.label(RichText::new(format!("{waiting} more waiting to recompile")).weak());
                }
            });
        actions
    }

    /// local input recordings available for replay with the currently loaded game.
    pub fn recordings(
        &mut self,
        ctx: &egui::Context,
        entries: &[RecordingEntry],
        game_available: bool,
        recording_active: bool,
        playback_active: bool,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let mut open = self.recordings_open;
        egui::Window::new("Input Recordings")
            .open(&mut open)
            .default_width(600.0)
            .default_height(460.0)
            .show(ctx, |ui| {
                ui.label(RichText::new("Record controller, keyboard, circle-pad and touch input from the first frame, then replay it from the original emulated clock. Starting a recording restarts the current game. Replays use the currently loaded game; keep the recording with the same game version and updates.").weak());
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.recording_search)
                        .hint_text("Filter recordings")
                        .desired_width(210.0));
                    if ui.button("Open folder").clicked() {
                        actions.push(Action::OpenRecordings);
                    }
                    if ui.button("Open MP4 clips").clicked() {
                        actions.push(Action::OpenClipsFolder);
                    }
                    if ui.button("Browse media").clicked() {
                        self.media_gallery_open = true;
                    }
                    if ui.add_enabled(game_available && !recording_active, egui::Button::new("Import / play…")).clicked() {
                        actions.push(Action::PickRecording);
                    }
                });
                if recording_active {
                    ui.colored_label(Color32::LIGHT_RED, "Recording is active. Stop the current recording before playing one back.");
                } else if playback_active {
                    ui.colored_label(Color32::LIGHT_GREEN, "A recording is playing. Stop replay to return to live input.");
                    if ui.button("Stop replay and resume live input").clicked() {
                        actions.push(Action::StopReplay);
                    }
                }
                ui.separator();
                let search = self.recording_search.trim().to_lowercase();
                let visible: Vec<_> = entries.iter()
                    .filter(|entry| search.is_empty() || entry.name.to_lowercase().contains(&search))
                    .collect();
                if visible.is_empty() {
                    ui.label(RichText::new(if entries.is_empty() {
                        "No recordings yet. Start one from the pause menu or press F12 while a game is running."
                    } else {
                        "No recordings match this search."
                    }).weak());
                }
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    for entry in visible {
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&entry.name).strong());
                                    ui.label(RichText::new(format!("{} · {}", entry.size, entry.modified)).weak().small());
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.add_enabled(game_available && !recording_active, egui::Button::new("Play"))
                                        .on_hover_text("Restart the currently loaded game and play this recording from its saved clock.")
                                        .clicked()
                                    {
                                        actions.push(Action::PlayRecording(entry.path.clone()));
                                    }
                                    if ui.button("Delete").on_hover_text("Remove this local input recording. A confirmation is required.").clicked() {
                                        self.removing_recording = Some(entry.path.clone());
                                    }
                                });
                            });
                        });
                        ui.add_space(4.0);
                    }
                });
            });
        if let Some(path) = self.removing_recording.clone() {
            egui::Window::new("Delete input recording?")
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label(path.file_name().unwrap_or_default().to_string_lossy().as_ref());
                    ui.label("This removes the local .zkr file. It cannot be undone.");
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            self.removing_recording = None;
                        }
                        if ui.button(RichText::new("Delete recording").color(Color32::LIGHT_RED)).clicked() {
                            actions.push(Action::DeleteRecording(path.clone()));
                            self.removing_recording = None;
                        }
                    });
                });
        }
        self.recordings_open = open;
        actions
    }

    /// browse, preview and play local screenshots and MP4 gameplay clips.
    pub fn media_gallery(&mut self, ctx: &egui::Context, entries: &[MediaEntry]) -> Vec<Action> {
        let mut actions = Vec::new();
        let mut open = self.media_gallery_open;

        // Decode only the selected PNG, and do the work off the UI thread.
        let selected_entry = self.selected_media_path.as_ref()
            .and_then(|path| entries.iter().find(|entry| &entry.path == path));
        let selected_png = selected_entry.is_some_and(|entry| entry.kind == MediaKind::Screenshot);
        if selected_png {
            let path = self.selected_media_path.clone().unwrap();
            let has_texture = self.media_preview_texture.as_ref()
                .is_some_and(|(loaded, _)| loaded == &path);
            let is_loading = self.media_preview_loading.as_ref()
                .is_some_and(|(loading, _)| loading == &path);
            let has_error = self.media_preview_error.as_ref()
                .is_some_and(|(failed, _)| failed == &path);
            if !has_texture && !is_loading && !has_error {
                let (send, receive) = channel();
                let decode_path = path.clone();
                std::thread::spawn(move || {
                    let _ = send.send(decode(&decode_path));
                });
                self.media_preview_texture = None;
                self.media_preview_error = None;
                self.media_preview_loading = Some((path, receive));
            }
        } else {
            self.media_preview_texture = None;
            self.media_preview_loading = None;
            self.media_preview_error = None;
        }

        let completed = self.media_preview_loading.as_ref().and_then(|(path, receive)| {
            match receive.try_recv() {
                Ok(result) => Some((path.clone(), result)),
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    Some((path.clone(), Err("The screenshot preview worker stopped unexpectedly.".to_owned())))
                }
            }
        });
        if let Some((path, result)) = completed {
            self.media_preview_loading = None;
            match result {
                Ok(image) => {
                    let texture = ctx.load_texture(
                        format!("media preview {}", path.display()),
                        image,
                        egui::TextureOptions::LINEAR,
                    );
                    self.media_preview_texture = Some((path, texture));
                    self.media_preview_error = None;
                }
                Err(error) => {
                    self.media_preview_texture = None;
                    self.media_preview_error = Some((path, error));
                }
            }
        }
        if self.media_preview_loading.is_some() {
            ctx.request_repaint();
        }

        egui::Window::new("Media Gallery")
            .id(egui::Id::new("media-gallery"))
            .open(&mut open)
            .default_size([940.0, 610.0])
            .show(ctx, |ui| {
                ui.label(RichText::new("Browse your saved two-screen screenshots and MP4 gameplay clips. Select a screenshot to preview it, or play a clip in your computer's default video player.").weak());
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.media_search)
                        .hint_text("Filter media")
                        .desired_width(240.0));
                    if ui.button("Open clips folder").clicked() {
                        actions.push(Action::OpenClipsFolder);
                    }
                    if ui.button("Open screenshots folder").clicked() {
                        actions.push(Action::OpenScreenshotsFolder);
                    }
                });
                ui.separator();

                let search = self.media_search.trim().to_lowercase();
                let visible: Vec<_> = entries.iter()
                    .filter(|entry| search.is_empty() || entry.name.to_lowercase().contains(&search))
                    .collect();

                ui.columns(2, |columns| {
                    columns[0].set_min_width(340.0);
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(&mut columns[0], |ui| {
                            if visible.is_empty() {
                                ui.label(RichText::new(if entries.is_empty() {
                                    "No media yet. Use Screenshot or Record MP4 in the pause menu while a race is running."
                                } else {
                                    "No media matches this search."
                                }).weak());
                            }
                            for entry in &visible {
                                let selected = self.selected_media_path.as_ref() == Some(&entry.path);
                                egui::Frame::group(ui.style()).show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.vertical(|ui| {
                                            let kind = match entry.kind {
                                                MediaKind::Screenshot => "PNG screenshot",
                                                MediaKind::Clip => "MP4 gameplay clip",
                                            };
                                            ui.label(RichText::new(&entry.name).strong());
                                            ui.label(RichText::new(format!("{kind} · {} · {}", entry.size, entry.modified)).weak().small());
                                        });
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui.button("Delete").on_hover_text("Remove this local media file after confirmation.").clicked() {
                                                self.removing_media = Some(entry.path.clone());
                                            }
                                            match entry.kind {
                                                MediaKind::Screenshot => {
                                                    if ui.selectable_label(selected, "Preview").clicked() {
                                                        self.selected_media_path = Some(entry.path.clone());
                                                        self.media_preview_error = None;
                                                        self.media_preview_texture = None;
                                                        self.media_preview_loading = None;
                                                    }
                                                }
                                                MediaKind::Clip => {
                                                    if ui.button("Play").on_hover_text("Open this MP4 in your default video player.").clicked() {
                                                        actions.push(Action::PlayMedia(entry.path.clone()));
                                                    }
                                                }
                                            }
                                        });
                                    });
                                });
                                ui.add_space(4.0);
                            }
                        });

                    columns[1].vertical(|ui| {
                        ui.heading("Preview");
                        match selected_entry {
                            Some(entry) if entry.kind == MediaKind::Screenshot => {
                                ui.label(RichText::new(&entry.name).weak().small());
                                if let Some((loaded, texture)) = &self.media_preview_texture {
                                    if loaded == &entry.path {
                                        let source = texture.size_vec2();
                                        let available = ui.available_size();
                                        let scale = (available.x / source.x.max(1.0))
                                            .min((available.y / source.y.max(1.0)).max(0.05))
                                            .min(1.0);
                                        ui.add(egui::Image::new(texture).fit_to_exact_size(source * scale));
                                    } else {
                                        ui.spinner();
                                    }
                                } else if let Some((failed, error)) = &self.media_preview_error {
                                    if failed == &entry.path {
                                        ui.colored_label(Color32::LIGHT_RED, format!("Could not preview this screenshot: {error}"));
                                    } else {
                                        ui.spinner();
                                    }
                                } else {
                                    ui.spinner();
                                    ui.label("Loading screenshot preview…");
                                }
                            }
                            Some(entry) if entry.kind == MediaKind::Clip => {
                                ui.label(RichText::new(&entry.name).strong());
                                ui.label("MP4 gameplay clip");
                                ui.label(RichText::new(format!("{} · {}", entry.size, entry.modified)).weak());
                                ui.add_space(10.0);
                                ui.label("Video playback opens in your computer's default media player.");
                                if ui.button("▶ Play MP4").clicked() {
                                    actions.push(Action::PlayMedia(entry.path.clone()));
                                }
                            }
                            _ => {
                                ui.vertical_centered(|ui| {
                                    ui.add_space(80.0);
                                    ui.label(RichText::new("Select a screenshot to preview it, or choose Play on an MP4 clip.").weak());
                                });
                            }
                        }
                    });
                });
            });

        self.media_gallery_open = open;
        if let Some(path) = self.removing_media.clone() {
            let kind = if path.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("mp4")) {
                "MP4 clip"
            } else {
                "screenshot"
            };
            egui::Window::new("Delete media?")
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label(path.file_name().unwrap_or_default().to_string_lossy().as_ref());
                    ui.label(format!("This permanently removes the local {kind} file."));
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            self.removing_media = None;
                        }
                        if ui.button(RichText::new("Delete").color(Color32::LIGHT_RED)).clicked() {
                            actions.push(Action::DeleteMedia(path.clone()));
                            self.removing_media = None;
                        }
                    });
                });
        }
        actions
    }

    /// the shared RecompAchievements catalog and this installation's locally
    /// persisted unlock progress, available in standalone and RecompLauncher runs.
    pub fn achievements(
        &mut self,
        ctx: &egui::Context,
        achievements: &[zakuro_core::achievements::Achievement],
    ) {
        let mut open = self.achievements_open;
        egui::Window::new("Mario Kart 7 Achievements")
            .open(&mut open)
            .default_width(560.0)
            .default_height(620.0)
            .show(ctx, |ui| {
                let unlocked = achievements.iter().filter(|item| item.unlocked).count();
                let earned_points: u32 = achievements
                    .iter()
                    .filter(|item| item.unlocked)
                    .map(|item| item.points)
                    .sum();
                let total_points: u32 = achievements.iter().map(|item| item.points).sum();
                let completion = unlocked as f32 / achievements.len().max(1) as f32;
                ui.label(RichText::new(format!(
                    "Unlocked {unlocked}/{}  ·  {earned_points}/{total_points} points",
                    achievements.len()
                )).strong());
                ui.add(egui::ProgressBar::new(completion).text(format!("{:.0}% complete", completion * 100.0)));

                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.achievement_search)
                            .hint_text("Search achievements")
                            .desired_width(190.0),
                    );
                    egui::ComboBox::from_label("Show")
                        .selected_text(match self.achievement_filter {
                            AchievementFilter::All => "All",
                            AchievementFilter::Unlocked => "Unlocked",
                            AchievementFilter::Locked => "Locked",
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.achievement_filter, AchievementFilter::All, "All");
                            ui.selectable_value(&mut self.achievement_filter, AchievementFilter::Unlocked, "Unlocked");
                            ui.selectable_value(&mut self.achievement_filter, AchievementFilter::Locked, "Locked");
                        });
                    egui::ComboBox::from_label("Sort")
                        .selected_text(match self.achievement_sort {
                            AchievementSort::GameOrder => "Game order",
                            AchievementSort::Name => "Name",
                            AchievementSort::Points => "Points",
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.achievement_sort, AchievementSort::GameOrder, "Game order");
                            ui.selectable_value(&mut self.achievement_sort, AchievementSort::Name, "Name");
                            ui.selectable_value(&mut self.achievement_sort, AchievementSort::Points, "Points");
                        });
                    if ui.button("Copy progress").on_hover_text("Copy your unlock count, points and unlocked achievement names.").clicked() {
                        let mut report = format!(
                            "Mario Kart 7 Recompiled achievements\nUnlocked: {unlocked}/{}\nPoints: {earned_points}/{total_points}\n\n",
                            achievements.len()
                        );
                        for item in achievements.iter().filter(|item| item.unlocked) {
                            report.push_str(&format!("- {} ({} points)\n", item.title, item.points));
                        }
                        ui.ctx().copy_text(report);
                        self.toast = Some(("Achievement progress copied".to_owned(), std::time::Instant::now()));
                    }
                });
                ui.separator();

                let search = self.achievement_search.trim().to_lowercase();
                let mut visible: Vec<_> = achievements
                    .iter()
                    .filter(|item| match self.achievement_filter {
                        AchievementFilter::All => true,
                        AchievementFilter::Unlocked => item.unlocked,
                        AchievementFilter::Locked => !item.unlocked,
                    })
                    .filter(|item| {
                        search.is_empty()
                            || item.title.to_lowercase().contains(&search)
                            || item.description.to_lowercase().contains(&search)
                    })
                    .collect();
                match self.achievement_sort {
                    AchievementSort::GameOrder => visible.sort_by_key(|item| item.id),
                    AchievementSort::Name => visible.sort_by(|a, b| a.title.cmp(&b.title)),
                    AchievementSort::Points => visible.sort_by(|a, b| b.points.cmp(&a.points).then_with(|| a.title.cmp(&b.title))),
                }

                if visible.is_empty() {
                    ui.label(RichText::new("No achievements match these filters.").weak());
                }
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for item in visible {
                            egui::Frame::group(ui.style()).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let (status, color) = if item.unlocked {
                                        ("✓", ui.visuals().hyperlink_color)
                                    } else {
                                        ("○", ui.visuals().weak_text_color())
                                    };
                                    ui.label(RichText::new(status).color(color).strong().size(18.0));
                                    ui.vertical(|ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new(&item.title).strong());
                                            ui.label(RichText::new(format!("{} pts", item.points)).weak().small());
                                        });
                                        ui.label(RichText::new(&item.description).weak());
                                        if item.unlocked {
                                            ui.label(RichText::new("Unlocked").color(color).small());
                                        } else {
                                            ui.label(RichText::new("Not unlocked yet").weak().small());
                                        }
                                    });
                                });
                            });
                            ui.add_space(4.0);
                        }
                    });
            });
        self.achievements_open = open;
    }

    /// queues one notification for a newly earned standalone achievement.
    pub fn achievement_unlocked(&mut self, title: String, points: u32) {
        self.pending_achievement_notifications.push_back((title, points));
    }

    /// displays standalone achievement notifications one at a time.
    pub fn achievement_notifications(&mut self, ctx: &egui::Context) {
        let duration = std::time::Duration::from_millis(3800);
        if self.active_achievement_notification.as_ref()
            .is_some_and(|(_, _, since)| since.elapsed() >= duration)
        {
            self.active_achievement_notification = None;
        }
        if self.active_achievement_notification.is_none() {
            self.active_achievement_notification = self.pending_achievement_notifications
                .pop_front()
                .map(|(title, points)| (title, points, std::time::Instant::now()));
        }
        if let Some((title, points, _)) = &self.active_achievement_notification {
            egui::Area::new(egui::Id::new("achievement-unlock-notification"))
                .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0, 42.0))
                .order(egui::Order::Foreground)
                .interactable(false)
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("🏆").size(25.0));
                            ui.vertical(|ui| {
                                ui.label(RichText::new("ACHIEVEMENT UNLOCKED").strong().small());
                                ui.label(RichText::new(title).strong());
                                ui.label(RichText::new(format!("+{points} points")).weak().small());
                            });
                        });
                    });
                });
            ctx.request_repaint();
        }
    }

    /// the cheats window over a game, when open, its cheats by name, whether
    /// each is on, and their notes.
    pub fn cheats(&mut self, ctx: &egui::Context, cheats: &[(String, bool, String, bool)]) -> Vec<Action> {
        let mut actions = Vec::new();
        let mut open = self.cheats_open;
        egui::Window::new("Cheats").open(&mut open).default_width(380.0).show(ctx, |ui| {
            let mut checkbox = |ui: &mut egui::Ui, index: usize, name: &str, enabled: bool, notes: &str| {
                let mut on = enabled;
                let mut response = ui.checkbox(&mut on, name);
                if !notes.is_empty() {
                    response = response.on_hover_text(notes);
                }
                if response.changed() {
                    actions.push(Action::Cheat(index, on));
                }
            };
            // Zakuro's own, tested on this build of the game
            if cheats.iter().any(|cheat| cheat.3) {
                ui.label(RichText::new("Enhancements").strong());
                for (index, (name, enabled, notes, _)) in cheats.iter().enumerate().filter(|(_, cheat)| cheat.3) {
                    checkbox(ui, index, name, *enabled, "");
                    // what it does to the game and who made it, in sight
                    // before it is turned on
                    ui.indent(index, |ui| ui.label(RichText::new(notes).weak().small()));
                }
                ui.separator();
            }
            if !cheats.iter().any(|cheat| !cheat.3) {
                ui.label(RichText::new("No cheats yet. Add one below, or put the cheat file Citra or Azahar has for this game in the cheats folder.").weak());
            }
            egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                for (index, (name, enabled, notes, _)) in cheats.iter().enumerate().filter(|(_, cheat)| !cheat.3) {
                    checkbox(ui, index, name, *enabled, notes);
                }
            });
            ui.separator();
            ui.label("Add a cheat");
            ui.add(egui::TextEdit::singleline(&mut self.cheat_name).hint_text("Name"));
            ui.add(egui::TextEdit::multiline(&mut self.cheat_code).hint_text("00000000 00000000").desired_rows(4).font(egui::TextStyle::Monospace));
            ui.horizontal(|ui| {
                if ui.button("Add").clicked() && !self.cheat_code.trim().is_empty() {
                    actions.push(Action::AddCheat(std::mem::take(&mut self.cheat_name), std::mem::take(&mut self.cheat_code)));
                }
                if ui.button("Reload").on_hover_text("Read the cheats again from their file, after changing it.").clicked() {
                    actions.push(Action::ReloadCheats);
                }
                if ui.button("Open the cheats folder").clicked() {
                    actions.push(Action::CheatsFolder);
                }
            });
        });
        self.cheats_open = open;
        actions
    }

    /// the multiplayer window, when open: the room the player is in, or
    /// joining one and opening one.
    pub fn multiplayer(&mut self, ctx: &egui::Context, settings: &mut Settings, room: Option<&RoomView>) -> Vec<Action> {
        let mut actions = Vec::new();
        let before = settings.clone();
        let mut open = self.multiplayer_open;
        egui::Window::new("Multiplayer").open(&mut open).default_width(380.0).show(ctx, |ui| {
            ui.label(
                RichText::new("Local wireless play with others goes through a room, which one of you opens and the others join over the network.")
                    .weak(),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Nickname");
                ui.add(egui::TextEdit::singleline(&mut settings.nickname).char_limit(10).hint_text("Player"))
                    .on_hover_text("The name others see, and the console's own, which games show. It changes with the next game started.");
            });
            ui.separator();
            match room {
                Some(room) => {
                    ui.label(RichText::new(format!("In the room {}", room.name)).strong());
                    if let Some(port) = room.port {
                        ui.label(format!("Open on port {port}. Others join with this computer's address and that port. Over the internet the router has to let that port through."));
                    }
                    ui.add_space(4.0);
                    for (nickname, game) in &room.members {
                        match game.is_empty() {
                            true => ui.label(nickname),
                            false => ui.label(format!("{nickname}, playing {game}")),
                        };
                    }
                    ui.add_space(4.0);
                    let leave = if room.port.is_some() { "Close the room" } else { "Leave the room" };
                    if ui.button(leave).clicked() {
                        actions.push(Action::LeaveRoom);
                    }
                    if let Some(download_play) = &room.download_play {
                        ui.separator();
                        ui.label(RichText::new("Download Play").strong());
                        match &download_play.doing {
                            Some((doing, progress)) => {
                                ui.label(doing);
                                if let Some(progress) = progress {
                                    ui.add(egui::ProgressBar::new(*progress).show_percentage());
                                }
                                if ui.button("Leave").clicked() {
                                    actions.push(Action::DlpLeave);
                                }
                            }
                            None if download_play.offers.is_empty() => {
                                ui.label(RichText::new("No one in the room offers a game to download. A game offers one from its own Download Play menu.").weak());
                            }
                            None => {
                                for (index, offer) in download_play.offers.iter().enumerate() {
                                    ui.horizontal(|ui| {
                                        if let Some(pixels) = &offer.icon {
                                            let texture = self.dlp_icons.entry(offer.child).or_insert_with(|| {
                                                let image = egui::ColorImage::from_rgba_unmultiplied([ICON_SIZE, ICON_SIZE], pixels);
                                                ui.ctx().load_texture(format!("download play {:016X}", offer.child), image, egui::TextureOptions::LINEAR)
                                            });
                                            ui.add(egui::Image::new(&*texture).fit_to_exact_size(Vec2::splat(32.0)));
                                        }
                                        ui.vertical(|ui| {
                                            ui.label(RichText::new(&offer.title).strong());
                                            ui.label(RichText::new(format!("from {}, {} of {} joined", offer.host, offer.guests, offer.most)).weak());
                                        });
                                        if ui.add_enabled(offer.blocked.is_none(), egui::Button::new("Join")).clicked() {
                                            actions.push(Action::DlpJoin(index));
                                        }
                                    });
                                    if let Some(why) = &offer.blocked {
                                        ui.label(RichText::new(why).weak());
                                    }
                                }
                            }
                        }
                    }
                }
                None => {
                    ui.label(RichText::new("Join a room").strong());
                    ui.horizontal(|ui| {
                        ui.label("Address");
                        ui.add(egui::TextEdit::singleline(&mut settings.room_address).hint_text("192.168.0.10:24873"));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Password");
                        ui.add(egui::TextEdit::singleline(&mut self.room_password).password(true).hint_text("none"));
                    });
                    if ui.add_enabled(!settings.room_address.trim().is_empty(), egui::Button::new("Join")).clicked() {
                        actions.push(Action::JoinRoom);
                    }
                    ui.separator();
                    ui.label(RichText::new("Open a room").strong());
                    ui.horizontal(|ui| {
                        ui.label("Name");
                        ui.add(egui::TextEdit::singleline(&mut settings.room_name).hint_text("Mario Kart 7 Recomp"));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Port");
                        ui.add(egui::DragValue::new(&mut settings.room_port).range(1024..=65535));
                    });
                    ui.label(RichText::new("The password above, when there is one, is the room's.").weak());
                    if ui.button("Open").clicked() {
                        actions.push(Action::HostRoom);
                    }
                }
            }
        });
        self.multiplayer_open = open;
        if *settings != before {
            actions.push(Action::Settings);
        }
        actions
    }


    /// Fetch visible GameBanana thumbnails without blocking the interface.
    fn update_gamebanana_thumbnails(&mut self, ctx: &egui::Context, mods: &[zakuro_core::mods::GameBananaMod]) {
        let ready = self.gamebanana_thumbnail_loading.iter().filter_map(|(id, receiver)| {
            match receiver.try_recv() {
                Ok(result) => Some((*id, Some(result))),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => Some((*id, None)),
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
            }
        }).collect::<Vec<_>>();
        for (id, result) in ready {
            self.gamebanana_thumbnail_loading.remove(&id);
            match result {
                Some(Ok(image)) => {
                    let texture = ctx.load_texture(
                        format!("gamebanana-mod-{id}"),
                        image,
                        egui::TextureOptions::LINEAR,
                    );
                    self.gamebanana_thumbnail_textures.insert(id, texture);
                }
                Some(Err(_)) | None => {
                    self.gamebanana_thumbnail_failed.insert(id);
                }
            }
        }

        for entry in mods {
            if self.gamebanana_thumbnail_textures.contains_key(&entry.id)
                || self.gamebanana_thumbnail_loading.contains_key(&entry.id)
                || self.gamebanana_thumbnail_failed.contains(&entry.id)
            {
                continue;
            }
            let Some(url) = entry.thumbnail_url.clone() else { continue };
            let (sender, receiver) = channel();
            self.gamebanana_thumbnail_loading.insert(entry.id, receiver);
            std::thread::spawn(move || {
                let result = zakuro_core::mods::fetch_gamebanana_thumbnail(&url)
                    .and_then(|bytes| image::load_from_memory(&bytes)
                        .map_err(|error| format!("Could not decode the GameBanana thumbnail: {error}")))
                    .map(|image| {
                        let image = image.thumbnail(112, 112).to_rgba8();
                        egui::ColorImage::from_rgba_unmultiplied(
                            [image.width() as usize, image.height() as usize],
                            image.as_raw(),
                        )
                    });
                let _ = sender.send(result);
            });
        }
        if !self.gamebanana_thumbnail_loading.is_empty() {
            ctx.request_repaint();
        }
    }

    /// The in-app mod manager: local LayeredFS controls, full GameBanana browser and CTGP packs.
    pub fn mods(
        &mut self,
        ctx: &egui::Context,
        installed: &[zakuro_core::mods::ManagedMod],
        chpacks: &[zakuro_core::mods::ManagedChpack],
        installed_gamebanana_ids: &[u64],
        categories: &[zakuro_core::mods::GameBananaCategory],
        categories_loading: bool,
        gamebanana: &[zakuro_core::mods::GameBananaMod],
        gamebanana_total: usize,
        gamebanana_per_page: usize,
        gamebanana_page: usize,
        gamebanana_loading: bool,
        gamebanana_error: Option<&str>,
        gamebanana_installing: Option<u64>,
        globally_enabled: bool,
        plugins_enabled: bool,
        ctgp_plugin_available: bool,
        manual_mod_count: usize,
        jobs: &[Job],
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let Some((program_id, name)) = self.mods_game.clone() else { return actions };
        let plugin_job = jobs.iter().find(|job| job.kind == JobKind::Plugin && job.program_id == program_id);
        self.update_gamebanana_thumbnails(ctx, gamebanana);
        let mut open = true;
        let available_height = (ctx.content_rect().height() - 32.0).max(220.0);
        let scroll_height = (available_height - 76.0).max(160.0);
        egui::Window::new(format!("{name} Mods"))
            .id(egui::Id::new(("mk7-layeredfs-mods", program_id)))
            .open(&mut open)
            .default_width(760.0)
            .min_width(500.0)
            .max_height(available_height)
            .resizable(true)
            .show(ctx, |ui| {
                // One always-visible scroll bar owns the entire window content.
                // This keeps the local controls, browser and character packs reachable
                // on short laptop screens rather than trapping the lower sections off-screen.
                egui::ScrollArea::vertical()
                    .id_salt(("mk7-mod-manager-content", program_id))
                    .max_height(scroll_height)
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(egui::containers::scroll_area::ScrollBarVisibility::AlwaysVisible)
                    .show(ui, |ui| {
                        ui.label(RichText::new("Manage local game mods and browse the complete Mario Kart 7 catalog on GameBanana.").weak());
                        ui.add_space(8.0);
                        if ctgp_plugin_available || plugin_job.is_some() {
                            egui::Frame::group(ui.style()).inner_margin(8.0).show(ui, |ui| {
                                ui.label(RichText::new("CTGP-7 native plugin").strong());
                                ui.label(RichText::new("Compiles CTGP-7's plugin into native code so it runs at full speed instead of the slower interpreter.").weak().small());
                                ctgp_plugin_controls(ui, program_id, plugin_job, ctgp_plugin_available, &mut actions);
                            });
                            ui.add_space(8.0);
                        }
                        ui.horizontal_wrapped(|ui| {
                            if ui.button("Install ZIP archive…").clicked() {
                                actions.push(Action::InstallManagedModArchive(program_id));
                            }
                            if ui.button("Install extracted folder…").clicked() {
                                actions.push(Action::InstallManagedMod(program_id));
                            }
                            if ui.button("Open mods folder").clicked() {
                                actions.push(Action::OpenModsFolder(program_id));
                            }
                            if ui.button("Open GameBanana hub ↗").clicked() {
                                actions.push(Action::OpenGameBanana("https://gamebanana.com/mods/games/5955".to_owned()));
                            }
                        });
                        let total_installed = installed.len() + chpacks.len() + manual_mod_count;
                        ui.label(RichText::new(format!(
                            "{total_installed} installed content item(s): {} managed LayeredFS package(s), {} CTGP-7 character pack(s), {} manual LayeredFS package(s)",
                            installed.len(),
                            chpacks.len(),
                            manual_mod_count,
                        )).weak().small());
                        if !globally_enabled {
                            ui.colored_label(Color32::YELLOW, "Game mods are disabled in Settings. Turn on the global Game mods setting before launching to apply LayeredFS packages.");
                        }
                        if manual_mod_count > 0 {
                            ui.label(RichText::new("Manual LayeredFS content was detected in the title-ID folder or its subfolders. It is active when Game mods is enabled, but is not individually switchable or removable here.").weak().small());
                        }

                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.heading("Installed LayeredFS mods");
                            ui.label(RichText::new(format!("{} managed", installed.len())).weak().small());
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut self.managed_mod_search)
                                .hint_text("Filter installed mods")
                                .desired_width(230.0));
                            if ui.small_button("Clear").clicked() {
                                self.managed_mod_search.clear();
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            if ui.add_enabled(installed.iter().any(|package| !package.enabled), egui::Button::new("Enable all"))
                                .on_hover_text("Enable every launcher-managed package. Manual files are not changed.")
                                .clicked()
                            {
                                actions.push(Action::SetAllManagedModsEnabled(program_id, true));
                            }
                            if ui.add_enabled(installed.iter().any(|package| package.enabled), egui::Button::new("Disable all"))
                                .on_hover_text("Disable every launcher-managed package. Manual files are not changed.")
                                .clicked()
                            {
                                actions.push(Action::SetAllManagedModsEnabled(program_id, false));
                            }
                        });
                        let search = self.managed_mod_search.trim().to_lowercase();
                        let mut visible_mods = 0usize;
                        for package in installed {
                            if !search.is_empty() && !package.folder.to_lowercase().contains(&search) {
                                continue;
                            }
                            visible_mods += 1;
                            egui::Frame::group(ui.style()).inner_margin(8.0).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new(&package.folder).strong());
                                        ui.label(if package.enabled {
                                            RichText::new("Enabled · takes effect on next game start").color(Color32::LIGHT_GREEN).small()
                                        } else {
                                            RichText::new("Disabled").weak().small()
                                        });
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.button("Remove").on_hover_text("Remove only this managed folder; saves and other mods are untouched.").clicked() {
                                            self.removing_mod = Some((program_id, package.folder.clone()));
                                        }
                                        if ui.button(if package.enabled { "Turn off" } else { "Turn on" }).clicked() {
                                            actions.push(Action::ToggleManagedMod(program_id, package.folder.clone(), !package.enabled));
                                        }
                                    });
                                });
                            });
                            ui.add_space(4.0);
                        }
                        if installed.is_empty() {
                            ui.label(RichText::new("No launcher-managed LayeredFS mods are installed yet. Use Install ZIP archive or Install extracted folder above.").weak().small());
                        } else if visible_mods == 0 {
                            ui.label(RichText::new("No installed mods match that filter.").weak().small());
                        }
                        ui.label(RichText::new("Manual files placed directly in the title-ID mods folder remain supported, but are not individually listed here.").weak().small());

                        ui.separator();
                        ui.heading("Browse Mario Kart 7 mods");
                        ui.label(RichText::new("Browse all public GameBanana submissions for Mario Kart 7, not just character skins. Select a category or search across the game's catalog.").weak().small());
                        ui.horizontal_wrapped(|ui| {
                            let mut category_changed = false;
                            egui::ComboBox::from_id_salt(("mk7-gamebanana-category", program_id))
                                .selected_text(self.gamebanana_category
                                    .and_then(|id| categories.iter().find(|category| category.id == id).map(|category| category.name.clone()))
                                    .unwrap_or_else(|| "All MK7 mods".to_owned()))
                                .width(260.0)
                                .show_ui(ui, |ui| {
                                    category_changed |= ui.selectable_value(&mut self.gamebanana_category, None, "All MK7 mods").changed();
                                    for category in categories {
                                        category_changed |= ui.selectable_value(
                                            &mut self.gamebanana_category,
                                            Some(category.id),
                                            format!("{} ({})", category.name, category.count),
                                        ).changed();
                                    }
                                });
                            if category_changed {
                                actions.push(Action::SearchGameBananaMods(
                                    self.gamebanana_search.trim().to_owned(),
                                    self.gamebanana_category,
                                    1,
                                ));
                            }
                            if categories_loading {
                                ui.spinner();
                                ui.label("Loading categories…");
                            }
                        });
                        let search_response = ui.add(
                            egui::TextEdit::singleline(&mut self.gamebanana_search)
                                .hint_text("Search Mario Kart 7 mods on GameBanana")
                                .desired_width(310.0),
                        );
                        let enter_search = search_response.lost_focus()
                            && ui.input(|input| input.key_pressed(egui::Key::Enter));
                        ui.horizontal_wrapped(|ui| {
                            let search_clicked = ui.button("Search").clicked();
                            if ui.button("Clear search").clicked() {
                                self.gamebanana_search.clear();
                                actions.push(Action::SearchGameBananaMods(String::new(), self.gamebanana_category, 1));
                            }
                            if search_clicked || enter_search {
                                actions.push(Action::SearchGameBananaMods(self.gamebanana_search.trim().to_owned(), self.gamebanana_category, 1));
                            }
                            if ui.button("Refresh").clicked() {
                                actions.push(Action::LoadGameBananaCategories);
                                actions.push(Action::SearchGameBananaMods(self.gamebanana_search.trim().to_owned(), self.gamebanana_category, 1));
                            }
                        });
                        ui.checkbox(&mut self.gamebanana_no_ctgp_only, "Only show mods not marked CTGP-7 / Chpack")
                            .on_hover_text("Hides listings whose title or GameBanana category explicitly identifies CTGP-7 or Chpack content. Unmarked downloads can still have their own requirements; check each mod's instructions.");
                        let visible_gamebanana: Vec<_> = gamebanana.iter()
                            .filter(|entry| !self.gamebanana_no_ctgp_only || !entry.requires_ctgp7)
                            .collect();
                        ui.horizontal_wrapped(|ui| {
                            let pages = gamebanana_total.div_ceil(gamebanana_per_page.max(1)).max(1);
                            ui.label(RichText::new(format!("{} submissions · page {gamebanana_page}/{pages}", gamebanana_total)).weak());
                            if ui.add_enabled(!gamebanana_loading && gamebanana_page > 1, egui::Button::new("Previous")).clicked() {
                                actions.push(Action::SearchGameBananaMods(self.gamebanana_search.trim().to_owned(), self.gamebanana_category, gamebanana_page - 1));
                            }
                            if ui.add_enabled(!gamebanana_loading && gamebanana_page < pages, egui::Button::new("Next")).clicked() {
                                actions.push(Action::SearchGameBananaMods(self.gamebanana_search.trim().to_owned(), self.gamebanana_category, gamebanana_page + 1));
                            }
                            if gamebanana_loading {
                                ui.spinner();
                                ui.label("Loading GameBanana…");
                            }
                        });
                        if let Some(error) = gamebanana_error {
                            ui.colored_label(Color32::LIGHT_RED, error);
                        }
                        if visible_gamebanana.is_empty() && !gamebanana_loading && gamebanana_error.is_none() {
                            ui.label(RichText::new(if self.gamebanana_no_ctgp_only {
                                "No listings on this page match the no-CTGP-7 filter. Try another page or category."
                            } else {
                                "No submissions on this page. Try another category or clear the search."
                            }).weak().small());
                        }

                        for entry in visible_gamebanana {
                            let is_installed = installed_gamebanana_ids.contains(&entry.id);
                            egui::Frame::group(ui.style()).inner_margin(9.0).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    if let Some(texture) = self.gamebanana_thumbnail_textures.get(&entry.id) {
                                        ui.image((texture.id(), Vec2::splat(82.0)));
                                    } else {
                                        let (rect, _) = ui.allocate_exact_size(Vec2::splat(82.0), egui::Sense::hover());
                                        ui.painter().rect_filled(rect, 6.0, ui.visuals().faint_bg_color);
                                        ui.painter().text(
                                            rect.center(),
                                            egui::Align2::CENTER_CENTER,
                                            "MK7",
                                            egui::FontId::proportional(15.0),
                                            ui.visuals().weak_text_color(),
                                        );
                                    }
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new(&entry.name).strong());
                                        ui.label(RichText::new(format!("{} · {}", entry.category, entry.author)).weak().small());
                                        if entry.requires_ctgp7 {
                                            ui.label(RichText::new("CTGP-7 / Chpack listing").color(Color32::YELLOW).small());
                                        }
                                        if ui.small_button("Open GameBanana page ↗").clicked() {
                                            actions.push(Action::OpenGameBanana(entry.profile_url.clone()));
                                        }
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let busy = gamebanana_installing == Some(entry.id);
                                        if ui.add_enabled(
                                            gamebanana_installing.is_none() || busy,
                                            egui::Button::new(if busy {
                                                "Installing…"
                                            } else if is_installed {
                                                "Update"
                                            } else {
                                                "Install"
                                            }),
                                        ).clicked() {
                                            actions.push(Action::DownloadGameBananaMod(entry.id, entry.name.clone()));
                                        }
                                        if is_installed {
                                            ui.colored_label(Color32::LIGHT_GREEN, "Installed");
                                        }
                                    });
                                });
                            });
                            ui.add_space(5.0);
                        }

                        ui.separator();
                        ui.heading(format!("CTGP-7 character packs · {} installed", chpacks.len()));
                        ui.label(RichText::new("Local .chpack files used by CTGP-7 live in user/sdmc/CTGP-7/MyStuff/Characters. Installing packs never enables 3GX loading; enable it manually only when you want to test CTGP-7.").weak().small());
                        if !ctgp_plugin_available {
                            ui.colored_label(Color32::YELLOW, "CTGP-7.3gx was not found in the application's SD-card data folder. The .chpack files can be stored here, but CTGP-7 cannot load the custom characters until its plugin/resources are installed.");
                        } else if !plugins_enabled {
                            ui.colored_label(Color32::YELLOW, "CTGP-7.3gx was found, but 3GX loading is disabled. Custom characters will not appear until plugin loading is enabled and the game is restarted.");
                            if ui.button("Enable CTGP-7 3GX plugin loading").clicked() {
                                actions.push(Action::Enable3gxPlugins);
                            }
                        } else {
                            ui.colored_label(Color32::LIGHT_GREEN, "CTGP-7.3gx is present and 3GX loading is enabled. Restart the game after installing or updating character packs.");
                        }
                        ui.add_space(4.0);
                        ctgp_plugin_controls(ui, program_id, plugin_job, ctgp_plugin_available, &mut actions);
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui.button("Install local .chpack / ZIP…").clicked() {
                                actions.push(Action::InstallCtgpChpacks);
                            }
                            if ui.button("Open Characters folder").clicked() {
                                actions.push(Action::OpenCtgpChpackFolder);
                            }
                            if ui.button("Open SD card folder").on_hover_text("Open user/sdmc inside the application data folder. Put the complete extracted CTGP-7 folder here, including resources/CTGP-7.3gx.").clicked() {
                                actions.push(Action::OpenSdCardFolder);
                            }
                        });
                        if chpacks.is_empty() {
                            ui.label(RichText::new("No .chpack files installed.").weak().small());
                        }
                        for pack in chpacks {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&pack.filename).strong());
                                    ui.label(RichText::new(format!("{:.1} MiB", pack.bytes as f64 / (1024.0 * 1024.0))).weak().small());
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.button("Remove").on_hover_text("Remove only this .chpack file from CTGP-7's Characters folder.").clicked() {
                                        self.removing_chpack = Some(pack.filename.clone());
                                    }
                                });
                            });
                        }
                        ui.add_space(6.0);
                    });
            });
        if !open {
            self.mods_game = None;
            self.removing_mod = None;
            self.removing_chpack = None;
        }

        if let Some((remove_id, folder)) = self.removing_mod.clone() {
            let mut confirm_open = true;
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Window::new("Remove mod?")
                .id(egui::Id::new(("mk7-remove-managed-mod", remove_id, folder.clone())))
                .collapsible(false)
                .resizable(false)
                .open(&mut confirm_open)
                .show(ctx, |ui| {
                    ui.label(format!("Remove {folder} and its installed files?"));
                    ui.label(RichText::new("This does not affect save data or other mods.").weak());
                    ui.horizontal(|ui| {
                        if ui.button(RichText::new("Remove mod files").color(Color32::LIGHT_RED)).clicked() {
                            confirmed = true;
                        }
                        if ui.button("Keep mod").clicked() {
                            cancelled = true;
                        }
                    });
                });
            if confirmed {
                actions.push(Action::RemoveManagedMod(remove_id, folder));
                self.removing_mod = None;
            } else if cancelled || !confirm_open {
                self.removing_mod = None;
            }
        }
        if let Some(filename) = self.removing_chpack.clone() {
            let mut confirm_open = true;
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Window::new("Remove CTGP-7 character pack?")
                .id(egui::Id::new(("mk7-remove-ctgp-chpack", filename.clone())))
                .collapsible(false)
                .resizable(false)
                .open(&mut confirm_open)
                .show(ctx, |ui| {
                    ui.label(format!("Remove {filename} from CTGP-7's Characters folder?"));
                    ui.label(RichText::new("This does not affect game saves or LayeredFS mods.").weak());
                    ui.horizontal(|ui| {
                        if ui.button(RichText::new("Remove pack").color(Color32::LIGHT_RED)).clicked() {
                            confirmed = true;
                        }
                        if ui.button("Keep pack").clicked() {
                            cancelled = true;
                        }
                    });
                });
            if confirmed {
                actions.push(Action::RemoveCtgpChpack(filename));
                self.removing_chpack = None;
            } else if cancelled || !confirm_open {
                self.removing_chpack = None;
            }
        }
        actions
    }

    /// the settings window, when open. own says the running game has
    /// settings of its own, which go over these.
    pub fn settings(&mut self, ctx: &egui::Context, settings: &mut Settings, own: bool) -> Vec<Action> {
        let mut actions = Vec::new();
        let before = settings.clone();
        let mut open = self.settings_open;
        // taller than a screen has room for, so it scrolls, and it can be
        // dragged to any size that fits
        let room = ctx.content_rect().height() - 16.0;
        egui::Window::new("Settings")
            .id(egui::Id::new("settings"))
            .open(&mut open)
            .vscroll(true)
            .default_size([460.0, room])
            .max_height(room)
            .show(ctx, |ui| {
                if own {
                    ui.label(RichText::new("This game has settings of its own, which go over these. They are in Settings for this game, in the menu.").weak());
                }
                ui.heading("Games");
                ui.horizontal(|ui| {
                    match &settings.games {
                        Some(folder) => ui.label(folder.display().to_string()),
                        None => ui.label(RichText::new("none").weak()),
                    };
                    if ui.button("Choose…").clicked() {
                        actions.push(Action::ChooseFolder);
                    }
                });
                ui.horizontal(|ui| {
                    if ui.button("Open data folder").on_hover_text("Find your saves, save states, logs and downloaded tools.").clicked() {
                        actions.push(Action::OpenDataFolder);
                    }
                    ui.label(RichText::new("Saves · logs · local tools").weak());
                });

                ui.separator();
                ui.heading("Graphics");
                egui::ComboBox::from_label("Presented with")
                    .selected_text(match settings.renderer {
                        Renderer::Vulkan => "Vulkan",
                        Renderer::OpenGl => "OpenGL",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut settings.renderer, Renderer::Vulkan, "Vulkan");
                        ui.selectable_value(&mut settings.renderer, Renderer::OpenGl, "OpenGL");
                    });
                rasterizer(ui, &mut settings.hardware_rasterizer);
                ui.add_enabled_ui(settings.hardware_rasterizer, |ui| {
                    vertex_shading(ui, &mut settings.vertex_shading);
                });
                ui.checkbox(&mut settings.mods_enabled, "Enable game mods")
                    .on_hover_text("Apply code patches and RomFS replacements from the game's mods folder.");
                ui.checkbox(&mut settings.plugins_3gx_enabled, "Enable 3GX plugins")
                    .on_hover_text("Load Luma/Citra 3GX plugins such as CTGP-7. Turn off to test Mario Kart 7 without plugins.");
                ui.add_enabled_ui(settings.hardware_rasterizer, |ui| {
                    resolution(ui, &mut settings.resolution);
                    texture_packs(ui, &mut settings.texture_packs);
                });
                let interpolates = settings.hardware_rasterizer && settings.renderer == Renderer::Vulkan;
                ui.add_enabled_ui(interpolates, |ui| interpolation(ui, &mut settings.frame_interpolation));
                window_scale(ui, &mut settings.scale);
                screens(ui, &mut settings.layout);
                rotation(ui, &mut settings.orientation);
                filter(ui, &mut settings.filter);
                integer_scale(ui, &mut settings.integer_scale);
                top_shape(ui, &mut settings.top_shape);
                stereo_3d(ui, &mut settings.stereo);
                let stereo = settings.stereo != Stereo3d::Off;
                ui.add_enabled_ui(stereo, |ui| depth_3d(ui, &mut settings.depth_3d));
                // on whatever the 3D is here, a game can have its own
                ui.checkbox(&mut settings.swap_eyes, "Swap eyes")
                    .on_hover_text("Each eye gets the other's picture, for viewing cross-eyed, glasses worn the other way round, or a monitor whose rows start with the other eye.");
                ui.label(
                    RichText::new("F9 switches them while playing, F10 between the top and the bottom screen alone.").weak(),
                );
                ui.label(RichText::new("The presenter changes the next time Mario Kart 7 Recomp starts, the 3D with the next game.").weak());

                ui.separator();
                ui.heading("Emulation");
                language(ui, &mut settings.language);
                let unlocked_changed = ui.checkbox(&mut settings.unlocked_fps, "Unlock frame rate")
                    .on_hover_text("Runs the host presentation loop as fast as the renderer can submit frames, while the 3DS game clock, physics and audio stay at 59.83 FPS. With VSync off, the FPS counter can exceed your monitor's refresh rate, but the panel still scans out at its own rate and tearing may occur. VSync controls presentation separately.")
                    .changed();
                if unlocked_changed && settings.unlocked_fps {
                    settings.vsync = true;
                }
                ui.checkbox(&mut settings.vsync, "VSync")
                    .on_hover_text("Synchronize presentation to your display. VSync on limits visible presentation to the monitor's refresh rate; VSync off lets the host present as fast as it can, which may cause tearing. Neither setting changes the 59.83 FPS game clock.");
                ui.separator();
                ui.heading("Mii Profile");
                ui.horizontal(|ui| {
                    ui.label(format!("Current Mii: {}", settings.mii.name));
                    if ui.button("Edit Mii…").clicked() {
                        self.mii_editor_open = true;
                    }
                });
                ui.label(RichText::new("This Mii is used by Mario Kart 7 even without an imported NAND. It is saved with your settings. Importing a NAND backup loads the personal Mii from CFL_DB.dat and keeps its console identity when you edit it.").weak().small());
                egui::ComboBox::from_label("Cameras").selected_text(settings.camera.name()).show_ui(ui, |ui| {
                    for source in CameraSource::ALL {
                        ui.selectable_value(&mut settings.camera, source, source.name());
                    }
                })
                .response
                .on_hover_text("What the console's cameras see. The computer's camera turns on only while a game takes pictures.");
                if settings.camera == CameraSource::Picture {
                    ui.horizontal(|ui| {
                        ui.label("Picture");
                        match &settings.camera_picture {
                            Some(path) => ui.label(path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()),
                            None => ui.label(RichText::new("none").weak()),
                        };
                        if ui.button("Choose…").clicked() {
                            actions.push(Action::ChooseCameraPicture);
                        }
                    });
                }
                egui::ComboBox::from_label("Microphone").selected_text(settings.microphone.name()).show_ui(ui, |ui| {
                    for source in MicrophoneSource::ALL {
                        ui.selectable_value(&mut settings.microphone, source, source.name());
                    }
                })
                .response
                .on_hover_text("What the console's microphone hears. The computer's microphone is open only while a game listens, which some do all the time, Super Mario 3D Land among them. Holding M blows into it either way, for games that ask you to.");
                code(ui, &mut settings.recompiled);
                ui.label(RichText::new("It changes with the next game started, or Reset.").weak());

                ui.separator();
                ui.heading("Online");
                egui::ComboBox::from_label("Network provider")
                    .selected_text(match settings.network_provider {
                        zakuro_core::NetworkProvider::Off => "Off",
                        zakuro_core::NetworkProvider::Pretendo => "Pretendo (experimental routing)",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut settings.network_provider, zakuro_core::NetworkProvider::Off, "Off");
                        ui.selectable_value(&mut settings.network_provider, zakuro_core::NetworkProvider::Pretendo, "Pretendo (experimental routing)");
                    });
                ui.label(
                    RichText::new("Pretendo mode enables guest DNS/HTTP, FRD/NASC and peer UDP routing. Import your own NAND backup first. A clean NAND can register a new Pretendo Friends/NEX account; an imported account keeps its PID and password. Legacy UID-HMAC code 153 is repaired automatically with a backup. NASC and NEX are still experimental, and online races are not yet validated.")
                        .weak()
                        .small(),
                );
                ui.checkbox(&mut settings.auto_repair_uidhmac, "Repair Pretendo UID-HMAC before login");
                ui.label(
                    RichText::new("On by default. Sends the imported Friends account PrincipalID and 16-character NEX password to api.pretendo.cc over HTTPS to regenerate its UID-HMAC. Pretendo must already have that PID/password account; this does not create one. The original account record is backed up first. Code 153 is also repaired automatically when this is off.")
                        .weak()
                        .small(),
                );

                ui.separator();
                ui.heading("Sound");
                ui.add(egui::Slider::new(&mut settings.volume, 0.0..=1.0).text("Volume").show_value(false));
                ui.checkbox(&mut settings.mute, "Mute");
                mute_music(ui, &mut settings.mute_music);
                mute_sound_effects(ui, &mut settings.mute_sound_effects);

                ui.separator();
                ui.heading("Interface");
                ui.checkbox(&mut settings.show_fps, "Show the performance HUD");
                ui.horizontal(|ui| {
                    ui.label("Library background");
                    match &settings.background {
                        Some(path) => ui.label(path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()),
                        None => ui.label(RichText::new("none").weak()),
                    };
                    if ui.button("Choose…").clicked() {
                        actions.push(Action::ChooseBackground);
                    }
                    if settings.background.is_some() && ui.button("Remove").clicked() {
                        settings.background = None;
                    }
                });
                ui.add_enabled(
                    settings.background.is_some(),
                    egui::Slider::new(&mut settings.background_opacity, 0.0..=1.0)
                        .text("Opacity")
                        .custom_formatter(|value, _| format!("{:.0}%", value * 100.0)),
                );


                ui.separator();
                ui.heading("Controls");
                egui::Grid::new("controls").num_columns(4).spacing([12.0, 4.0]).show(ui, |ui| {
                    for (i, (name, key)) in settings.keys.all_mut().into_iter().enumerate() {
                        ui.label(name);
                        let text = if self.rebinding == Some(i) { "press a key…".to_owned() } else { key_name(*key) };
                        if ui.add_sized([110.0, 20.0], egui::Button::new(text)).clicked() {
                            self.rebinding = Some(i);
                            self.rebinding_pad = None;
                        }
                        if i % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
                if ui.button("Default controls").clicked() {
                    settings.keys = Keys::default();
                    self.rebinding = None;
                }
                ui.label(RichText::new("Drag with the right mouse button to tilt the console, for games that use the motion sensors.").weak());

                ui.separator();
                ui.heading("Controller");
                egui::Grid::new("controller").num_columns(4).spacing([12.0, 4.0]).show(ui, |ui| {
                    let raw_bindings = settings.pad.raw.clone();
                    for (i, (name, button)) in settings.pad.all_mut().into_iter().enumerate() {
                        let raw = PadKey::from_index(i)
                            .and_then(|key| raw_bindings.iter().find(|binding| binding.key == key));
                        ui.label(name);
                        let text = if self.rebinding_pad == Some(i) {
                            "press a button…".to_owned()
                        } else if let Some(raw) = raw {
                            match raw.axis_direction {
                                Some(direction) => format!("Raw axis {} {}", raw.code, if direction > 0 { "+" } else { "-" }),
                                None => format!("Raw button {}", raw.code),
                            }
                        } else {
                            button_name(*button).to_owned()
                        };
                        let response = ui.add_sized([110.0, 20.0], egui::Button::new(text));
                        let response = match raw {
                            Some(raw) => response.on_hover_text(format!(
                                "{} · {}{}",
                                raw.device_name,
                                raw.code,
                                raw.axis_direction.map(|direction| if direction > 0 { " (+)" } else { " (-)" }).unwrap_or("")
                            )),
                            None => response,
                        };
                        if response.clicked() {
                            self.rebinding_pad = Some(i);
                            self.rebinding = None;
                            self.rebinding_wheel = None;
                        }
                        if i % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
                ui.label(RichText::new("The circle pad is the left stick. Unmapped HID buttons can also be bound by raw code; Home opens the menu.").weak());
                if ui.button("Default controller").clicked() {
                    settings.pad = PadButtons::default();
                    self.rebinding_pad = None;
                }

                ui.separator();
                ui.heading("Racing wheel");
                ui.checkbox(&mut settings.wheel.enabled, "Enable racing wheel and pedals");
                ui.label(RichText::new("Click a binding, then move the wheel or pedal axis. Native axis codes let you bind axes that are not exposed as ordinary gamepad sticks or triggers.").weak().small());
                let wheel_bindings = [
                    ("Steering", settings.wheel.steering, settings.wheel.steering_device_name.as_deref()),
                    ("Accelerator", settings.wheel.accelerator, settings.wheel.accelerator_device_name.as_deref()),
                    ("Brake", settings.wheel.brake, settings.wheel.brake_device_name.as_deref()),
                ];
                for (index, (name, code, device_name)) in wheel_bindings.into_iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(name);
                        let label = if self.rebinding_wheel == Some(index) {
                            "move axis…".to_owned()
                        } else {
                            match (code, device_name) {
                                (Some(code), Some(device)) => format!("{code:?} · {device}"),
                                (Some(code), None) => format!("{code:?}"),
                                (None, _) => "not bound".to_owned(),
                            }
                        };
                        if ui.add_sized([130.0, 22.0], egui::Button::new(label)).clicked() {
                            self.rebinding_wheel = Some(index);
                            self.rebinding = None;
                            self.rebinding_pad = None;
                        }
                        match index {
                            0 => { ui.checkbox(&mut settings.wheel.steering_inverted, "Invert"); }
                            1 => { ui.checkbox(&mut settings.wheel.accelerator_inverted, "Invert"); }
                            _ => { ui.checkbox(&mut settings.wheel.brake_inverted, "Invert"); }
                        }
                    });
                }
                egui::ComboBox::from_label("Pedal axis range")
                    .selected_text(settings.wheel.pedal_axis_range.name())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut settings.wheel.pedal_axis_range, crate::settings::PedalAxisRange::Auto, "Auto detect (recommended)");
                        ui.selectable_value(&mut settings.wheel.pedal_axis_range, crate::settings::PedalAxisRange::Bipolar, "-1 to +1");
                        ui.selectable_value(&mut settings.wheel.pedal_axis_range, crate::settings::PedalAxisRange::ZeroToOne, "0 to +1");
                        ui.selectable_value(&mut settings.wheel.pedal_axis_range, crate::settings::PedalAxisRange::ZeroToNegativeOne, "0 to -1");
                    });
                ui.add(egui::Slider::new(&mut settings.wheel.steering_deadzone, 0..=35).text("Steering deadzone").suffix("%"));
                if ui.button("Clear wheel bindings").clicked() {
                    settings.wheel.device_id = None;
                    settings.wheel.device_name = None;
                    settings.wheel.steering_device_id = None;
                    settings.wheel.steering_device_name = None;
                    settings.wheel.accelerator_device_id = None;
                    settings.wheel.accelerator_device_name = None;
                    settings.wheel.brake_device_id = None;
                    settings.wheel.brake_device_name = None;
                    settings.wheel.steering = None;
                    settings.wheel.accelerator = None;
                    settings.wheel.brake = None;
                    self.rebinding_wheel = None;
                }
                ui.label(RichText::new("Steering controls the circle pad; accelerator is A and brake is B. Force feedback is not emulated.").weak().small());
            });
        self.settings_open = open;
        if !open {
            self.rebinding = None;
            self.rebinding_pad = None;
            self.rebinding_wheel = None;
        }
        if *settings != before {
            actions.push(Action::Settings);
        }
        actions
    }

    /// edits the profile used by the emulated console's Mii selector.
    pub fn mii_editor(&mut self, ctx: &egui::Context, mii: &mut zakuro_core::services::mii_selector::Mii) -> (bool, Option<Action>) {
        if !self.mii_editor_open { return (false, None); }
        let before = mii.clone();
        let mut action = None;
        let mut open = self.mii_editor_open;
        egui::Window::new("Mii Editor")
            .id(egui::Id::new("mii-editor"))
            .open(&mut open)
            .vscroll(true)
            .default_size([520.0, 680.0])
            .show(ctx, |ui| {
                ui.label(RichText::new("Create the console's Mii. Mario Kart 7 receives this saved profile through the 3DS Mii selector and Friends service.").weak());
                ui.horizontal(|ui| {
                    if ui.button("Import .mii…").on_hover_text("Load a checksummed 3DS Mii record exported by another Mii editor or 3DS tool.").clicked() {
                        action = Some(Action::ImportMii);
                    }
                    if ui.button("Export .mii…").on_hover_text("Save this profile as a standard 0x60-byte 3DS Mii record.").clicked() {
                        action = Some(Action::ExportMii);
                    }
                    if ui.button("Randomize appearance").on_hover_text("Generate a new random Mii look while keeping the name, creator, birthday and favorite status.").clicked() {
                        mii.randomize_appearance();
                    }
                });
                ui.separator();
                ui.heading("Identity");
                ui.horizontal(|ui| { ui.label("Mii name"); ui.add(egui::TextEdit::singleline(&mut mii.name).char_limit(10).desired_width(180.0)); });
                ui.horizontal(|ui| { ui.label("Creator"); ui.add(egui::TextEdit::singleline(&mut mii.author).char_limit(10).desired_width(180.0)); });
                ui.checkbox(&mut mii.female, "Female");
                ui.checkbox(&mut mii.favorite, "Favorite Mii");
                mii_slider(ui, "Birthday month (0 = none)", &mut mii.birthday_month, 12);
                mii_slider(ui, "Birthday day (0 = none)", &mut mii.birthday_day, 31);
                mii_slider(ui, "Shirt color", &mut mii.favorite_color, 11);
                mii_slider(ui, "Height", &mut mii.height, 127);
                mii_slider(ui, "Build", &mut mii.width, 127);
                egui::CollapsingHeader::new("Face").default_open(true).show(ui, |ui| {
                    mii_slider(ui, "Face shape", &mut mii.face_shape, 11);
                    mii_slider(ui, "Skin tone", &mut mii.skin_color, 5);
                    mii_slider(ui, "Wrinkles", &mut mii.wrinkles, 11);
                    mii_slider(ui, "Makeup", &mut mii.makeup, 11);
                });
                egui::CollapsingHeader::new("Hair").default_open(true).show(ui, |ui| {
                    mii_slider(ui, "Hair style", &mut mii.hair_style, 132);
                    mii_slider(ui, "Hair color", &mut mii.hair_color, 7);
                    ui.checkbox(&mut mii.hair_flip, "Flip hairstyle");
                });
                egui::CollapsingHeader::new("Eyes").show(ui, |ui| {
                    mii_slider(ui, "Eye style", &mut mii.eye_style, 60);
                    mii_slider(ui, "Eye color", &mut mii.eye_color, 5);
                    mii_slider(ui, "Size", &mut mii.eye_scale, 7);
                    mii_slider(ui, "Shape", &mut mii.eye_aspect, 6);
                    mii_slider(ui, "Rotation", &mut mii.eye_rotation, 7);
                    mii_slider(ui, "Spacing", &mut mii.eye_spacing, 12);
                    mii_slider(ui, "Height", &mut mii.eye_height, 18);
                });
                egui::CollapsingHeader::new("Eyebrows").show(ui, |ui| {
                    mii_slider(ui, "Eyebrow style", &mut mii.eyebrow_style, 24);
                    mii_slider(ui, "Eyebrow color", &mut mii.eyebrow_color, 7);
                    mii_slider(ui, "Size", &mut mii.eyebrow_scale, 8);
                    mii_slider(ui, "Shape", &mut mii.eyebrow_aspect, 6);
                    mii_slider(ui, "Rotation", &mut mii.eyebrow_rotation, 11);
                    mii_slider(ui, "Spacing", &mut mii.eyebrow_spacing, 12);
                    mii_slider_range(ui, "Height", &mut mii.eyebrow_height, 3, 18);
                });
                egui::CollapsingHeader::new("Nose").show(ui, |ui| {
                    mii_slider(ui, "Nose style", &mut mii.nose_style, 17);
                    mii_slider(ui, "Size", &mut mii.nose_scale, 8);
                    mii_slider(ui, "Height", &mut mii.nose_height, 18);
                });
                egui::CollapsingHeader::new("Mouth").show(ui, |ui| {
                    mii_slider(ui, "Mouth style", &mut mii.mouth_style, 35);
                    mii_slider(ui, "Mouth color", &mut mii.mouth_color, 4);
                    mii_slider(ui, "Size", &mut mii.mouth_scale, 8);
                    mii_slider(ui, "Shape", &mut mii.mouth_aspect, 6);
                    mii_slider(ui, "Height", &mut mii.mouth_height, 18);
                });
                egui::CollapsingHeader::new("Facial hair").show(ui, |ui| {
                    mii_slider(ui, "Mustache style", &mut mii.mustache_style, 5);
                    mii_slider(ui, "Beard style", &mut mii.beard_style, 5);
                    mii_slider(ui, "Color", &mut mii.facial_hair_color, 7);
                    mii_slider(ui, "Size", &mut mii.facial_hair_scale, 8);
                    mii_slider(ui, "Height", &mut mii.facial_hair_height, 16);
                });
                egui::CollapsingHeader::new("Glasses").show(ui, |ui| {
                    mii_slider(ui, "Glasses style", &mut mii.glasses_style, 8);
                    mii_slider(ui, "Glasses color", &mut mii.glasses_color, 5);
                    mii_slider(ui, "Size", &mut mii.glasses_scale, 7);
                    mii_slider(ui, "Height", &mut mii.glasses_height, 20);
                });
                egui::CollapsingHeader::new("Mole").show(ui, |ui| {
                    ui.checkbox(&mut mii.mole_enabled, "Show mole");
                    ui.add_enabled_ui(mii.mole_enabled, |ui| {
                        mii_slider(ui, "Size", &mut mii.mole_scale, 8);
                        mii_slider(ui, "Horizontal position", &mut mii.mole_x, 16);
                        mii_slider(ui, "Vertical position", &mut mii.mole_y, 30);
                    });
                });
                ui.separator();
                ui.label(RichText::new("Changes are saved automatically and apply to the next Mii request. A restart is not required.").weak().small());
            });
        self.mii_editor_open = open;
        (*mii != before, action)
    }

    /// the window of what a game has of its own, when open.
    pub fn game_settings(&mut self, ctx: &egui::Context, settings: &mut Settings) -> Vec<Action> {
        let mut actions = Vec::new();
        let Some((program_id, name)) = self.game_settings.clone() else { return actions };
        let key = game_key(program_id);
        let mut game = settings.per_game.get(&key).cloned().unwrap_or_default();
        let before = game.clone();
        let general: &Settings = settings;
        let mut open = true;
        let room = ctx.content_rect().height() - 16.0;
        egui::Window::new(format!("Settings for {name}"))
            .id(egui::Id::new("game settings"))
            .open(&mut open)
            .vscroll(true)
            .default_size([420.0, room.min(540.0)])
            .max_height(room)
            .show(ctx, |ui| {
                ui.label(RichText::new("Tick what this game is to have of its own. The rest follows the general settings.").weak());
                ui.separator();
                ui.heading("Graphics");
                own(ui, &mut game.hardware_rasterizer, &general.hardware_rasterizer, rasterizer);
                own(ui, &mut game.vertex_shading, &general.vertex_shading, vertex_shading);
                own(ui, &mut game.resolution, &general.resolution, resolution);
                own(ui, &mut game.texture_packs, &general.texture_packs, texture_packs);
                own(ui, &mut game.frame_interpolation, &general.frame_interpolation, interpolation);
                own(ui, &mut game.scale, &general.scale, window_scale);
                own(ui, &mut game.layout, &general.layout, screens);
                own(ui, &mut game.orientation, &general.orientation, rotation);
                own(ui, &mut game.filter, &general.filter, filter);
                own(ui, &mut game.integer_scale, &general.integer_scale, integer_scale);
                own(ui, &mut game.top_shape, &general.top_shape, top_shape);
                own(ui, &mut game.stereo, &general.stereo, stereo_3d);
                own(ui, &mut game.depth_3d, &general.depth_3d, depth_3d);
                ui.separator();
                ui.heading("Emulation");
                own(ui, &mut game.language, &general.language, language);
                own(ui, &mut game.recompiled, &general.recompiled, code);
                ui.separator();
                ui.heading("Sound");
                own(ui, &mut game.mute_music, &general.mute_music, mute_music);
                own(ui, &mut game.mute_sound_effects, &general.mute_sound_effects, mute_sound_effects);
                ui.separator();
                ui.label(RichText::new("Where the 3D is drawn, vertex shading, its resolution, texture packs, music and sound-effect muting, the language and what runs the code change the next time the game starts, or with Reset.").weak());
                if ui.add_enabled(game != GameSettings::default(), egui::Button::new("Follow the general settings in everything")).clicked() {
                    game = GameSettings::default();
                }
            });
        if !open {
            self.game_settings = None;
        }
        if game != before {
            match game == GameSettings::default() {
                true => drop(settings.per_game.remove(&key)),
                false => drop(settings.per_game.insert(key, game)),
            }
            actions.push(Action::Settings);
        }
        actions
    }

    /// a message box, when there is something to tell.
    /// the keyboard a game opened to have text typed in, it waits until a
    /// button closes it.
    pub fn keyboard(&mut self, ctx: &egui::Context, request: &Request) -> Option<Action> {
        let fresh = self.typing.as_ref().is_none_or(|(asked, _)| asked != request);
        if fresh {
            self.typing = Some((request.clone(), request.text.clone()));
        }
        let (_, text) = self.typing.as_mut()?;
        let confirm = request.buttons.len() - 1;
        let mut action = None;
        egui::Window::new("Keyboard")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                let field = ui.add(
                    egui::TextEdit::singleline(text)
                        .hint_text(&request.hint)
                        .char_limit(request.max_length)
                        .desired_width(260.0),
                );
                if fresh {
                    field.request_focus();
                }
                let valid = request.accepts(text);
                ui.horizontal(|ui| {
                    for (button, label) in request.buttons.iter().enumerate() {
                        if ui.add_enabled(button != confirm || valid, egui::Button::new(label)).clicked() {
                            action = Some(Action::Keyboard(text.clone(), button));
                        }
                    }
                });
                // enter confirms, when the text will do
                if valid && field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)) {
                    action = Some(Action::Keyboard(text.clone(), confirm));
                }
            });
        if action.is_some() {
            self.typing = None;
        }
        action
    }

    /// asks whether to download a compiler, there being none to recompile
    /// with.
    pub fn compiler_offer(&mut self, ctx: &egui::Context) -> Option<Action> {
        let offer = self.compiler_offer.clone()?;
        let size = crate::zig::download_size().map_or_else(String::new, |size| format!(", {} MB to download and around 400 MB once unpacked", size / 1_000_000));
        let mut action = None;
        egui::Window::new("Recompile")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.label(format!(
                    "Recompiling needs a C compiler, and Mario Kart 7 Recomp didn't find one on this computer. It can download Zig, a compiler that needs no installing, into its own folder{size}."
                ));
                ui.horizontal(|ui| {
                    if ui.button("Download it and recompile").clicked() {
                        action = Some(match &offer {
                            CompilerOffer::Games(games) => Action::DownloadCompiler(games.clone()),
                            CompilerOffer::Plugin(program_id) => Action::DownloadCompilerForPlugin(*program_id),
                        });
                        self.compiler_offer = None;
                    }
                    if ui.button("Not now").clicked() {
                        self.compiler_offer = None;
                    }
                });
            });
        action
    }

    pub fn message(&mut self, ctx: &egui::Context) {
        let Some(text) = self.message.clone() else { return };
        // a line of recompiles that all fail makes it long, and it scrolls
        // to keep the OK that closes it on the screen
        let room = (ctx.content_rect().height() - 120.0).max(60.0);
        egui::Window::new("Mario Kart 7 Recomp")
            .id(egui::Id::new("message"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().max_height(room).show(ui, |ui| ui.label(text.as_str()));
                ui.horizontal(|ui| {
                    if let Some((_, report)) = self.report.as_ref().filter(|(about, _)| *about == text) {
                        if ui.button("Copy info for a report").clicked() {
                            ui.ctx().copy_text(report.clone());
                        }
                    }
                    if ui.button("OK").clicked() {
                        self.message = None;
                        self.report = None;
                    }
                });
            });
    }
}

/// a row of a game's own settings. ticked, the game has a value of its own,
/// starting from the general one. unticked, it follows the general one,
/// which shows greyed out.
fn own<T: Clone>(ui: &mut egui::Ui, own: &mut Option<T>, general: &T, row: impl FnOnce(&mut egui::Ui, &mut T)) {
    ui.horizontal(|ui| {
        let mut ticked = own.is_some();
        if ui.checkbox(&mut ticked, "").on_hover_text("This game's own, rather than the general setting.").changed() {
            *own = ticked.then(|| general.clone());
        }
        let mut value = own.clone().unwrap_or_else(|| general.clone());
        ui.add_enabled_ui(ticked, |ui| row(ui, &mut value));
        if ticked {
            *own = Some(value);
        }
    });
}

fn rasterizer(ui: &mut egui::Ui, value: &mut bool) {
    ui.checkbox(value, "Draw the 3D on the GPU");
}

fn vertex_shading(ui: &mut egui::Ui, value: &mut VertexShading) {
    egui::ComboBox::from_label("Vertex shading")
        .selected_text(value.name())
        .show_ui(ui, |ui| {
            for mode in [VertexShading::Auto, VertexShading::Gpu, VertexShading::Cpu] {
                ui.selectable_value(value, mode, mode.name());
            }
        })
        .response
        .on_hover_text("Auto uses CPU shading on integrated GPUs and GPU shading on discrete GPUs. Try GPU on vertex-heavy tracks and compare with the performance HUD. This setting takes effect the next time you start the game or Reset.");
}

fn resolution(ui: &mut egui::Ui, value: &mut u32) {
    ui.add(egui::Slider::new(value, 1..=8).text("Resolution").suffix("x"))
        .on_hover_text("How many times the console's resolution the 3D is drawn at. Past what the window shows, the extra pixels smooth the edges, at a cost to the GPU that grows fast.");
}

fn texture_packs(ui: &mut egui::Ui, value: &mut bool) {
    ui.checkbox(value, "Texture packs")
        .on_hover_text("Draw a game's texture pack, made for Citra or Azahar, put in the textures folder of the game's mods folder.");
}

fn mute_music(ui: &mut egui::Ui, value: &mut bool) {
    ui.checkbox(value, "Mute music, keep sound effects")
        .on_hover_text("Play the game's music streams silent while engines, items and every other sound effect stay. Takes effect the next time the game starts.");
}

fn mute_sound_effects(ui: &mut egui::Ui, value: &mut bool) {
    ui.checkbox(value, "Mute sound effects, keep music")
        .on_hover_text("Mute wave samples in the game's BCSAR/BCGRP sound archives while leaving streamed music playing. Takes effect the next time the game starts.");
}

fn interpolation(ui: &mut egui::Ui, value: &mut bool) {
    ui.checkbox(value, "Frame interpolation")
        .on_hover_text("Generate a halfway 3D frame between guest frames: 30 to 60Hz or 60 to 120Hz. Requires the Vulkan presenter and hardware 3D rendering. The interpolated image adds up to one display refresh of latency; 2D elements are not interpolated.");
}

fn window_scale(ui: &mut egui::Ui, value: &mut u32) {
    ui.add(egui::Slider::new(value, 1..=6).text("Window scale"));
}

fn screens(ui: &mut egui::Ui, value: &mut Screens) {
    egui::ComboBox::from_label("Screens").selected_text(value.name()).show_ui(ui, |ui| {
        for layout in Screens::ALL {
            ui.selectable_value(value, layout, layout.name());
        }
    });
}

fn rotation(ui: &mut egui::Ui, value: &mut Orientation) {
    egui::ComboBox::from_label("Rotation").selected_text(value.name()).show_ui(ui, |ui| {
        for orientation in Orientation::ALL {
            ui.selectable_value(value, orientation, orientation.name());
        }
    });
}

fn filter(ui: &mut egui::Ui, value: &mut Filter) {
    egui::ComboBox::from_label("Filter")
        .selected_text(value.name())
        .show_ui(ui, |ui| {
            for filter in Filter::ALL {
                ui.selectable_value(value, filter, filter.name());
            }
        })
        .response
        .on_hover_text("How the screens' pixels look scaled up: smooth, sharp with soft edges, or plain squares.");
}

fn integer_scale(ui: &mut egui::Ui, value: &mut bool) {
    ui.checkbox(value, "Scale by whole numbers only").on_hover_text("Every pixel gets the same size, with a border around the screens.");
}

fn top_shape(ui: &mut egui::Ui, value: &mut TopShape) {
    egui::ComboBox::from_label("Top screen shape")
        .selected_text(value.name())
        .show_ui(ui, |ui| {
            for shape in TopShape::ALL {
                ui.selectable_value(value, shape, shape.name());
            }
        })
        .response
        .on_hover_text("Shows the top screen wider than the console's. Games still draw it at the console's shape, so only turn this on with a widescreen code for the game, which draws a wider scene to match.");
}

fn stereo_3d(ui: &mut egui::Ui, value: &mut Stereo3d) {
    egui::ComboBox::from_label("3D")
        .selected_text(value.name())
        .show_ui(ui, |ui| {
            for stereo in Stereo3d::ALL {
                ui.selectable_value(value, stereo, stereo.name());
            }
        })
        .response
        .on_hover_text("The top screen in 3D, for games that draw it: red and cyan for glasses of those colors, side by side for 3D TVs and headsets, alternate rows for passive 3D monitors. Off, games draw flat, as with the console's 3D slider down.");
}

fn depth_3d(ui: &mut egui::Ui, value: &mut u32) {
    ui.add(egui::Slider::new(value, 0..=100).text("Depth").suffix("%")).on_hover_text("The console's 3D slider, how deep games draw the 3D.");
}

fn language(ui: &mut egui::Ui, value: &mut Language) {
    egui::ComboBox::from_label("Language")
        .selected_text(value.name())
        .show_ui(ui, |ui| {
            for language in Language::ALL {
                ui.selectable_value(value, language, language.name());
            }
        })
        .response
        .on_hover_text("The console's system language, which titles pick their localised text and files by. It changes with the next game started, or Reset.");
}

/// what runs the game's code.
fn code(ui: &mut egui::Ui, recompiled: &mut bool) {
    ui.radio_value(recompiled, true, "Recompiled code when there is some");
    ui.radio_value(recompiled, false, "Interpreter only");
}

/// a line a GameOverlay keeps over the game, in the bottom right corner.
pub fn corner(ctx: &egui::Context, text: &str) {
    egui::Area::new(egui::Id::new("overlay corner"))
        .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-8.0, -8.0))
        .interactable(false)
        .show(ctx, |ui| {
            egui::Frame::popup(ui.style()).show(ui, |ui| {
                ui.label(text);
            });
        });
}

/// the games that aren't recompiling or waiting to, each once, the same
/// game being in the folder twice as a .3ds and a .cci say.
fn idle(games: impl Iterator<Item = Wanted>, jobs: &[Job], waiting: &[Wanted]) -> Vec<Wanted> {
    let busy = |id: u64| waiting.iter().any(|wanted| wanted.program_id == id) || jobs.iter().any(|job| job.kind == JobKind::Game && job.program_id == id && !job.stage().finished());
    let mut idle: Vec<Wanted> = Vec::new();
    for game in games {
        if !busy(game.program_id) && !idle.iter().any(|wanted| wanted.program_id == game.program_id) {
            idle.push(game);
        }
    }
    idle
}

/// a recompile's progress bar with where it is.
fn progress(ui: &mut egui::Ui, job: &Job) {
    let stage = job.stage();
    let plugin = job.kind == JobKind::Plugin;
    let text = match &stage {
        Stage::Downloading(arrived) => format!("downloading the compiler, {:.0}%", arrived * 100.0),
        Stage::Generating if plugin => "reading the plugin's code".to_owned(),
        Stage::Generating => "finding the code".to_owned(),
        Stage::Compiling { done, total } if plugin => format!("compiling the plugin, {done} of {total}"),
        Stage::Compiling { done, total } => format!("compiling {done} of {total}"),
        Stage::Installing => "installing".to_owned(),
        Stage::Done => "done".to_owned(),
        Stage::Failed(error) => format!("failed, {error}"),
    };
    let minutes = job.elapsed().as_secs() / 60;
    let seconds = job.elapsed().as_secs() % 60;
    ui.add(egui::ProgressBar::new(stage.fraction()).desired_width(220.0).text(format!("{text}, {minutes}:{seconds:02}")));
}

/// button and progress for building CTGP-7's native plugin code.
fn ctgp_plugin_controls(ui: &mut egui::Ui, program_id: u64, plugin_job: Option<&Job>, plugin_available: bool, actions: &mut Vec<Action>) {
    if let Some(job) = plugin_job {
        let stage = job.stage();
        if !stage.finished() {
            ui.horizontal(|ui| {
                progress(ui, job);
                if ui.button("Cancel").clicked() {
                    actions.push(Action::CancelCtgpPluginRecompile(program_id));
                }
            });
            return;
        }
        match &stage {
            Stage::Done => {
                ui.colored_label(Color32::LIGHT_GREEN, "Native CTGP-7 plugin code is ready. Restart the game to use it.");
            }
            Stage::Failed(error) if error == "cancelled" => {
                ui.label(RichText::new("CTGP-7 plugin recompile was cancelled.").weak().small());
            }
            Stage::Failed(error) => {
                ui.colored_label(Color32::LIGHT_RED, format!("CTGP-7 plugin recompile failed: {error}"));
            }
            _ => {}
        }
    }
    let label = if plugin_job.is_some() {
        "Recompile CTGP-7 plugin again"
    } else {
        "Recompile CTGP-7 plugin for native speed"
    };
    let clicked = ui
        .add_enabled_ui(plugin_available, |ui| {
            ui.button(label).on_hover_text(
                "Compiles CTGP-7's plugin into native code so it runs at full speed instead of the slower interpreter. This can take 1–2 minutes and runs in the background. Restart the game after it finishes.",
            )
        })
        .inner
        .clicked();
    if clicked {
        actions.push(Action::RecompileCtgpPlugin(program_id));
    }
    if !plugin_available {
        ui.label(RichText::new("Install the complete CTGP-7 folder first (user/sdmc/CTGP-7/resources/CTGP-7.3gx).").weak().small());
    }
}

/// a key as a person would call it.
pub fn key_name(key: KeyCode) -> String {
    let name = format!("{key:?}");
    for prefix in ["Key", "Digit", "Arrow"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return rest.to_owned();
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_background_fills_the_area_without_stretching() {
        // a square picture in a wide area loses its top and bottom
        let wide = cover(Vec2::new(200.0, 100.0), [100, 100]);
        assert_eq!((wide.min.x, wide.max.x), (0.0, 1.0));
        assert_eq!((wide.min.y, wide.max.y), (0.25, 0.75));
        // and in a tall one its sides
        let tall = cover(Vec2::new(100.0, 200.0), [100, 100]);
        assert_eq!((tall.min.x, tall.max.x), (0.25, 0.75));
        assert_eq!((tall.min.y, tall.max.y), (0.0, 1.0));
    }

    #[test]
    fn big_pictures_are_scaled_down_keeping_their_shape() {
        let path = std::env::temp_dir().join(format!("zakuro-background-{}.png", std::process::id()));
        image::RgbaImage::from_pixel(BACKGROUND_SIDE * 2, BACKGROUND_SIDE, image::Rgba([10, 20, 30, 255])).save(&path).unwrap();
        let decoded = decode(&path);
        std::fs::remove_file(&path).ok();
        let decoded = decoded.unwrap();
        assert_eq!(decoded.size, [BACKGROUND_SIDE as usize, BACKGROUND_SIDE as usize / 2]);
        assert_eq!(decoded.pixels[0].to_array(), [10, 20, 30, 255]);
        assert!(decode(Path::new("/nowhere/at/all.png")).is_err());
    }

    /// the settings stay inside a short screen, scrolling in it instead of
    /// running past its bottom.
    #[test]
    fn the_settings_fit_a_short_screen() {
        let ctx = egui::Context::default();
        let mut menus = Menus { settings_open: true, ..Menus::default() };
        let mut settings = Settings::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(800.0, 360.0));
        for _ in 0..3 {
            let input = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
            ctx.run_ui(input, |ui| {
                menus.settings(ui.ctx(), &mut settings, false);
            })
            .drop_without_applying_deltas();
        }
        let window = ctx.memory(|memory| memory.area_rect(egui::Id::new("settings"))).unwrap();
        assert!(screen.contains_rect(window), "{window:?} in {screen:?}");
    }

    /// runs a frame of a panel with one row of a game's settings, clicking
    /// where the row starts when asked to.
    fn frame_of_a_row(ctx: &egui::Context, click: bool, mut row: impl FnMut(&mut egui::Ui)) {
        let at = egui::pos2(16.0, 16.0);
        let mut events = vec![egui::Event::PointerMoved(at)];
        if click {
            let press = |pressed| egui::Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE };
            events.extend([press(true), press(false)]);
        }
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(400.0, 200.0));
        let input = egui::RawInput { screen_rect: Some(screen), events, ..Default::default() };
        let panel = egui::Frame::NONE.inner_margin(8.0);
        ctx.run_ui(input, |ui| drop(panel.show(ui, |ui| row(ui)))).drop_without_applying_deltas();
    }

    /// ticking a row gives the game the general value to start from, and
    /// unticking it has the game follow the general setting again.
    #[test]
    fn ticking_a_row_gives_the_game_a_value_of_its_own() {
        let ctx = egui::Context::default();
        let mut value = None;
        for expected in [Some(2), None] {
            frame_of_a_row(&ctx, false, |ui| own(ui, &mut value, &2u32, resolution));
            frame_of_a_row(&ctx, true, |ui| own(ui, &mut value, &2u32, resolution));
            assert_eq!(value, expected);
        }
    }

    /// a game's settings go in the file only while it has some of its own,
    /// and fit a short screen as the general ones do.
    #[test]
    fn a_games_settings_fit_a_short_screen() {
        let ctx = egui::Context::default();
        let mut menus = Menus { game_settings: Some((0x0004_0000_0012_3400, "A game".to_owned())), ..Menus::default() };
        let mut settings = Settings::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(800.0, 360.0));
        for _ in 0..3 {
            let input = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
            ctx.run_ui(input, |ui| {
                menus.game_settings(ui.ctx(), &mut settings);
            })
            .drop_without_applying_deltas();
        }
        let window = ctx.memory(|memory| memory.area_rect(egui::Id::new("game settings"))).unwrap();
        assert!(screen.contains_rect(window), "{window:?} in {screen:?}");
        assert!(settings.per_game.is_empty(), "opening the window gives the game nothing");
    }

    /// both PNG screenshots and MP4 clips are presented in the same gallery window.
    #[test]
    fn media_gallery_opens_with_mixed_media() {
        let ctx = egui::Context::default();
        let mut menus = Menus { media_gallery_open: true, ..Menus::default() };
        let entries = [
            MediaEntry {
                path: PathBuf::from("screenshots/race-finish.png"),
                name: "race-finish".to_owned(),
                size: "1.2 MiB".to_owned(),
                modified: "just now".to_owned(),
                kind: MediaKind::Screenshot,
            },
            MediaEntry {
                path: PathBuf::from("clips/race-win.mp4"),
                name: "race-win".to_owned(),
                size: "8.4 MiB".to_owned(),
                modified: "just now".to_owned(),
                kind: MediaKind::Clip,
            },
        ];
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(1280.0, 900.0));
        for _ in 0..3 {
            let input = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
            ctx.run_ui(input, |ui| {
                let _ = menus.media_gallery(ui.ctx(), &entries);
            })
            .drop_without_applying_deltas();
        }
        let window = ctx.memory(|memory| memory.area_rect(egui::Id::new("media-gallery"))).unwrap();
        assert!(screen.contains_rect(window), "{window:?} in {screen:?}");
    }

    /// however long a message gets, its OK stays on the screen.
    #[test]
    fn a_long_message_can_still_be_closed() {
        let ctx = egui::Context::default();
        let mut menus = Menus { message: Some("Recompiling a game failed, it did.\n\n".repeat(200)), ..Menus::default() };
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(800.0, 480.0));
        for _ in 0..3 {
            let input = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
            ctx.run_ui(input, |ui| menus.message(ui.ctx())).drop_without_applying_deltas();
        }
        let window = ctx.memory(|memory| memory.area_rect(egui::Id::new("message"))).unwrap();
        assert!(screen.contains_rect(window), "{window:?} in {screen:?}");
    }

    /// a game in line, or having its turn, isn't offered again.
    #[test]
    fn games_already_in_line_are_left_out() {
        let wanted = |program_id, path: &str| Wanted { program_id, path: path.into() };
        let games = || [wanted(1, "a"), wanted(2, "b"), wanted(3, "c")].into_iter();
        let ids = |games: Vec<Wanted>| games.into_iter().map(|game| game.program_id).collect::<Vec<_>>();
        assert_eq!(ids(idle(games(), &[], &[])), [1, 2, 3]);
        let twice = idle([wanted(1, "a.3ds"), wanted(2, "b"), wanted(1, "a.cci")].into_iter(), &[], &[]);
        assert_eq!(twice, [wanted(1, "a.3ds"), wanted(2, "b")], "the same game twice in the folder");
        assert_eq!(ids(idle(games(), &[], &[wanted(2, "b")])), [1, 3]);
        let job = Job::at_stage(1, Stage::Compiling { done: 1, total: 2 });
        assert_eq!(ids(idle(games(), std::slice::from_ref(&job), &[wanted(2, "b")])), [3]);
        let job = Job::at_stage(1, Stage::Failed("no".to_owned()));
        assert_eq!(ids(idle(games(), std::slice::from_ref(&job), &[])), [1, 2, 3]);
    }

    #[test]
    fn keys_have_short_names() {
        assert_eq!(key_name(KeyCode::KeyX), "X");
        assert_eq!(key_name(KeyCode::ArrowUp), "Up");
        assert_eq!(key_name(KeyCode::Digit1), "1");
        assert_eq!(key_name(KeyCode::Enter), "Enter");
    }
}
