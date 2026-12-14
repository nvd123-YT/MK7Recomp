//! Event bridge between Mario Kart 7 USA 1.2 and RecompAchievements.
//!
//! RecompLauncher owns the event list, unlock persistence, syncing and Ranked/Casual
//! checks. This module reads the game's state and reports named events through the
//! official RecompAchievements SDK. It has no custom achievement UI or save file.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::CString;
use std::os::raw::{c_char, c_void};
use std::path::Path;

use crate::memory::Memory;

const MK7_USA: u64 = 0x0004_0000_0003_0800;
const ROOT_SYSTEM: u32 = 0x0067_89B8;
const ENGINE_KEY: u32 = 0x75F1_B26B;

const VERSION_ADDRESS: u32 = 0x0064_E4FC;
const VERSION_12: u32 = 0xD899_E1C9;
// USA 1.2 object layout from MK7-Memory:
// RootSystem -> SceneManager -> GameScene -> EngineHolder -> SystemEngine.
const GAME_SCENE_POINTER_OFFSET: u32 = 0x04;
const ROOT_SCENE_ENGINE_INFOS_OFFSET: u32 = 0x1E4;
const ENGINE_INFO_STRIDE: u32 = 0x0C;
const SYSTEM_ENGINE_INDEX: u32 = 3;
const SYSTEM_ENGINE_SAVE_DATA_MANAGER_OFFSET: u32 = 0x28;
const SAVE_MANAGER_DATA_POINTER_OFFSET: u32 = 0xA8;
const SAVE_MANAGER_DATA_INLINE_OFFSET: u32 = 0xB8;
const SAVE_MAGIC: u32 = 0x4344_5353; // "SSDC"
const GP_DATA_OFFSET: u32 = 0x70C;
const RANKING_OFFSET: u32 = 0x10C;
const TIRE_UNLOCKS_OFFSET: u32 = 0x4E4C;
const GLIDER_UNLOCKS_OFFSET: u32 = 0x4E50;
/// The Kalimari train achievement only needs a short-lived proximity check;
/// avoid walking the full object list on every emulated frame during a hit.
const TRAIN_SCAN_INTERVAL: u32 = 6;

const CUP_EVENTS: [&str; 8] = [
    "mushroom_cup_won",
    "flower_cup_won",
    "star_cup_won",
    "special_cup_won",
    "shell_cup_won",
    "banana_cup_won",
    "leaf_cup_won",
    "lightning_cup_won",
];

// USA 1.2 Expert Staff Ghost times, in the same 32-course order as RankingSaveData.
const EXPERT_GHOST_TIMES_MS: [u32; 32] = [
    86_632, 111_111, 102_011, 134_714, 92_854, 130_018, 127_511, 139_149,
    126_540, 132_313, 118_996, 99_361, 130_777, 133_091, 135_244, 112_077,
    112_206, 82_221, 110_526, 118_539, 102_909, 77_777, 134_167, 147_574,
    108_707, 136_534, 103_341, 154_877, 148_585, 134_430, 127_704, 81_994,
];

#[link(name = "rl_achievements", kind = "static")]
unsafe extern "C" {
    fn rl_ach_set_info(game_id: *const c_char, version: *const c_char);
    fn rl_ach_init(console: *const c_char, read: Option<unsafe extern "C" fn(u32, *mut u8, u32, *mut c_void) -> u32>, ud: *mut c_void) -> i32;
    fn rl_ach_frame();
    fn rl_ach_event(name: *const c_char);
    fn rl_ach_save_loaded();
    fn rl_ach_casual(reason: *const c_char);
    fn rl_ach_connected() -> i32;
    fn rl_ach_shutdown();
}

/// Runtime-only event de-duplication. Unlocks themselves live in RecompLauncher.
pub(crate) struct RecompAchievements {
    active: bool,
    user_dir: std::path::PathBuf,
    pending_launcher_events: BTreeSet<String>,
    standalone_notifications: VecDeque<crate::achievements::Achievement>,
    save_state_casual_pending: bool,
    version_checked: bool,
    version_supported: bool,
    save_loaded: bool,
    frames_since_start: u32,
    cup_sent: [bool; 8],
    mirror_sent: bool,
    all_cups_sent: bool,
    all_stars_sent: bool,
    ghost_sent: [bool; 3],
    gold_part_sent: bool,
    previous_state: Option<u8>,
    previous_lakitu: bool,
    previous_mushroom_bounce: bool,
    mushroom_bounces: u8,
    mushroom_bounces_sent: bool,
    train_hit_sent: bool,
    /// Last hit-reaction state for each CPU kart; 0x12 is the game's no-hit value.
    item_hit_reactions: [u8; 8],
}

impl Default for RecompAchievements {
    fn default() -> Self {
        Self {
            active: false,
            user_dir: std::path::PathBuf::from("user"),
            pending_launcher_events: BTreeSet::new(),
            standalone_notifications: VecDeque::new(),
            save_state_casual_pending: false,
            version_checked: false,
            version_supported: false,
            save_loaded: false,
            frames_since_start: 0,
            cup_sent: [false; 8],
            mirror_sent: false,
            all_cups_sent: false,
            all_stars_sent: false,
            ghost_sent: [false; 3],
            gold_part_sent: false,
            previous_state: None,
            previous_lakitu: false,
            previous_mushroom_bounce: false,
            mushroom_bounces: 0,
            mushroom_bounces_sent: false,
            train_hit_sent: false,
            item_hit_reactions: [0x12; 8],
        }
    }
}

impl RecompAchievements {
    /// Drains locally earned achievements for presentation by the desktop UI.
    pub(crate) fn take_notifications(&mut self) -> Vec<crate::achievements::Achievement> {
        self.standalone_notifications.drain(..).collect()
    }

    /// Called once the title is loaded. The SDK forwards to RecompLauncher when
    /// present; the same game events are also persisted locally for standalone play.
    pub(crate) fn start(&mut self, program_id: u64, user_dir: &Path) {
        if program_id != MK7_USA || self.active {
            return;
        }

        self.user_dir = user_dir.to_owned();

        let game_id = CString::new("mk7recomp").expect("static game id");
        let version = CString::new(env!("CARGO_PKG_VERSION")).expect("package version");
        let console = CString::new("").expect("empty console id for event-only list");
        unsafe {
            rl_ach_set_info(game_id.as_ptr(), version.as_ptr());
            let connected = rl_ach_init(console.as_ptr(), None, std::ptr::null_mut()) != 0;
            log::info!(
                "RecompAchievements initialized for mk7recomp {}, launcher connected: {}",
                env!("CARGO_PKG_VERSION"),
                connected
            );
        }
        self.active = true;
    }

    /// Called once per emulated vertical blank. Only USA 1.2 is enabled because
    /// the current save and live-state offsets have been verified for that build.
    pub(crate) fn frame(&mut self, memory: &Memory, program_id: u64) {
        if !self.active || program_id != MK7_USA {
            return;
        }

        unsafe { rl_ach_frame() };
        // Do not gate detection on the optional launcher connection. The SDK
        // safely ignores its own messages when this is a standalone launch.
        // Keep events queued if the launcher pipe appears later in the session.
        if unsafe { rl_ach_connected() } != 0 {
            if self.save_state_casual_pending {
                let reason = CString::new("save_state").expect("static reason");
                unsafe {
                    rl_ach_casual(reason.as_ptr());
                    rl_ach_save_loaded();
                }
                self.save_loaded = true;
                self.save_state_casual_pending = false;
            }
            let pending = std::mem::take(&mut self.pending_launcher_events);
            for name in pending {
                if let Ok(event) = CString::new(name) {
                    unsafe { rl_ach_event(event.as_ptr()) };
                }
            }
        }
        self.frames_since_start = self.frames_since_start.saturating_add(1);
        if !self.version_checked {
            let Some(version) = read_u32(memory, VERSION_ADDRESS) else {
                return;
            };
            self.version_checked = true;
            self.version_supported = version == VERSION_12;
            if !self.version_supported {
                log::warn!(
                    "RecompAchievements disabled: this event detector is verified for Mario Kart 7 USA 1.2 only (version word 0x{version:08X})"
                );
                return;
            }
        }
        if !self.version_supported {
            return;
        }

        // Allow the launcher to answer the SDK hello and deliver its event list.
        if self.frames_since_start < 30 {
            return;
        }

        self.poll_save(memory);
        self.poll_race(memory);
    }

    /// A loaded save state cannot produce Ranked unlocks in RecompLauncher.
    /// Local standalone progress remains available, but the event latches reset.
    pub(crate) fn state_restored(&mut self) {
        if !self.active {
            return;
        }
        if unsafe { rl_ach_connected() } != 0 {
            let reason = CString::new("save_state").expect("static reason");
            unsafe {
                rl_ach_casual(reason.as_ptr());
                rl_ach_save_loaded();
            }
            self.save_loaded = true;
            self.save_state_casual_pending = false;
        } else {
            self.save_loaded = false;
            self.save_state_casual_pending = true;
        }
        self.reset_latches();
    }

    fn poll_save(&mut self, memory: &Memory) {
        let Some(save) = save_data(memory) else {
            return;
        };

        if !self.save_loaded
            && !self.save_state_casual_pending
            && unsafe { rl_ach_connected() } != 0
        {
            unsafe { rl_ach_save_loaded() };
            self.save_loaded = true;
        }

        let mut all_cups_gold = true;
        let mut all_cups_three_stars = true;

        for cup in 0..8usize {
            let mut cup_gold = false;
            for class in 0..4usize {
                let offset = GP_DATA_OFFSET + (cup * 4 + class) as u32;
                let Some(record) = read_u8(memory, save + offset) else {
                    all_cups_gold = false;
                    all_cups_three_stars = false;
                    continue;
                };

                // The save stores completed, rank and trophy as separate
                // bitfields. A stale/uncompleted record must not count.
                let gold = is_gold_record(record);
                let three_stars = is_three_star_record(record);
                cup_gold |= gold;
                all_cups_gold &= gold;
                all_cups_three_stars &= three_stars;

                if class == 3 && gold && !self.mirror_sent {
                    self.emit_event("mirror_mode_cup_won");
                    self.mirror_sent = true;
                }
            }

            if cup_gold && !self.cup_sent[cup] {
                self.emit_event(CUP_EVENTS[cup]);
                self.cup_sent[cup] = true;
            }
        }

        if all_cups_gold && !self.all_cups_sent {
            self.emit_event("all_cups_won_all_cc");
            self.all_cups_sent = true;
        }
        if all_cups_three_stars && !self.all_stars_sent {
            self.emit_event("three_stars_all_cups_all_cc");
            self.all_stars_sent = true;
        }

        if !self.gold_part_sent {
            // Both unlock fields are u8 bitfields in the researched save layout.
            let tires = read_u8(memory, save + TIRE_UNLOCKS_OFFSET).unwrap_or(0);
            let gliders = read_u8(memory, save + GLIDER_UNLOCKS_OFFSET).unwrap_or(0);
            if (tires | gliders) & (1 << 6) != 0 {
                self.emit_event("golden_tires_or_gold_glider_unlocked");
                self.gold_part_sent = true;
            }
        }

        let mut beaten_experts = 0usize;
        for (course, expert_time) in EXPERT_GHOST_TIMES_MS.iter().enumerate() {
            let at = save + RANKING_OFFSET + course as u32 * 0x30;
            let (Some(b0), Some(b1), Some(b2)) = (
                read_u8(memory, at),
                read_u8(memory, at + 1),
                read_u8(memory, at + 2),
            ) else {
                continue;
            };
            if b0 & 1 == 0 {
                continue;
            }

            let time_ms = 30_000i64 * b0 as i64
                + 1_000i64 * b1 as i64
                + 4i64 * b2 as i64
                - if b1 & 0x40 != 0 { 63_999 } else { 0 }
                - if b1 & 0x80 != 0 { 127_998 } else { 0 }
                - 30_000;
            if time_ms >= 0 && time_ms < *expert_time as i64 {
                beaten_experts += 1;
            }
        }

        for (index, threshold, event) in [
            (0usize, 1usize, "staff_ghost_beaten"),
            (1usize, 16usize, "sixteen_staff_ghosts_beaten"),
            (2usize, 32usize, "thirty_two_staff_ghosts_beaten"),
        ] {
            if beaten_experts >= threshold && !self.ghost_sent[index] {
                self.emit_event(event);
                self.ghost_sent[index] = true;
            }
        }
    }

    fn poll_race(&mut self, memory: &Memory) {
        let Some(race) = race_context(memory) else {
            self.previous_state = None;
            self.previous_lakitu = false;
            self.previous_mushroom_bounce = false;
            self.item_hit_reactions = [0x12; 8];
            return;
        };

        let new_goal = race.state == 3 && self.previous_state != Some(3);
        let new_countdown = race.state == 1 && self.previous_state != Some(1);
        if new_countdown {
            self.mushroom_bounces = 0;
            self.mushroom_bounces_sent = false;
            self.train_hit_sent = false;
            self.item_hit_reactions = [0x12; 8];
        }

        if new_goal && race.detail == 0 && race.rule <= 3 {
            self.emit_event("race_completed");

            if race.rank == 1 && race.rule == 3 {
                match race.race_type {
                    1 => self.emit_event("balloon_battle_won"),
                    0 => self.emit_event("coin_runners_battle_won"),
                    _ => {}
                }
            }

            if race.rank == 1 && race.rule == 0 && race.detail == 0 {
                match (race.course, race.driver) {
                    (4, 14) => self.emit_event("toad_circuit_toad_gp_win"),
                    (11 | 29, 0) => self.emit_event("bowsers_castle_or_gba_bowser_castle_1_bowser_gp_win"),
                    (28, 4) => self.emit_event("koopa_troopa_beach_koopa_troopa_gp_win"),
                    (23, 15) => self.emit_event("waluigi_pinball_wario_gp_win"),
                    (26 | 20, 6) => self.emit_event("luigi_raceway_or_luigis_mansion_luigi_gp_win"),
                    (7 | 22, 2) => self.emit_event("dk_jungle_or_ds_dk_pass_donkey_kong_gp_win"),
                    (10, 12) => self.emit_event("rosalinas_ice_world_rosalina_gp_win"),
                    (5, 13) => self.emit_event("shy_guy_bazaar_shy_guy_gp_win"),
                    _ => {}
                }
            }
        }

        let mushroom_bounce = race.status_flags & 0x0004_0000 != 0;
        if race.state == 2 && race.course == 19 {
            if mushroom_bounce && !self.previous_mushroom_bounce {
                self.mushroom_bounces = self.mushroom_bounces.saturating_add(1);
                if self.mushroom_bounces >= 10 && !self.mushroom_bounces_sent {
                    self.emit_event("wii_mushroom_gorge_mushroom_bounces_10");
                    self.mushroom_bounces_sent = true;
                }
            }
        } else if race.course != 19 {
            self.mushroom_bounces = 0;
            self.mushroom_bounces_sent = false;
        }
        self.previous_mushroom_bounce = mushroom_bounce;

        let lakitu = race.status_flags & 0x20 != 0;
        if race.state == 2 && matches!(race.course, 13 | 31) && lakitu && !self.previous_lakitu {
            self.emit_event("rainbow_road_or_snes_rainbow_road_fall");
        }
        self.previous_lakitu = lakitu;

        if race.state == 2
            && race.course == 27
            && !self.train_hit_sent
            && (race.status_flags & 0x0003_0000 != 0 || race.hit_reaction.is_some_and(|value| value != 0x12))
            && train_scan_due(self.frames_since_start)
            && train_is_nearby(memory, race.object_director, race.vehicle)
        {
            self.emit_event("kalimari_desert_train_hit");
            self.train_hit_sent = true;
        }

        if race.state == 2 {
            // Each opponent Vehicle records the item that hit it, who threw it,
            // and the reaction. A transition away from Dummy (0x12), with the
            // player as thrower (0) and a real item ID, is a verified hit.
            for kart in 1..race.kart_count.min(8) as usize {
                let Some(unit_address) = race.kart_units.checked_add((kart as u32) * 4) else {
                    continue;
                };
                let Some(unit) = read_pointer(memory, unit_address) else {
                    continue;
                };
                let Some(vehicle) = read_pointer(memory, unit.saturating_add(0x2C)) else {
                    continue;
                };
                let Some(reaction) = read_u8(memory, vehicle.saturating_add(0x1168)) else {
                    continue;
                };
                let item = read_u32(memory, vehicle.saturating_add(0x117C)).unwrap_or(u32::MAX);
                let hit_by = read_u32(memory, vehicle.saturating_add(0x1180)).unwrap_or(u32::MAX);
                if player_item_hit(self.item_hit_reactions[kart], reaction, item, hit_by) {
                    self.emit_event("opponent_hit_with_item");
                }
                self.item_hit_reactions[kart] = reaction;
            }
        } else {
            self.item_hit_reactions = [0x12; 8];
        }

        self.previous_state = Some(race.state);
    }

    /// Sends the event to RecompLauncher when connected and persists it locally.
    /// Standalone sessions queue a desktop notification only for a new unlock.
    fn emit_event(&mut self, name: &str) {
        let launcher_connected = unsafe { rl_ach_connected() } != 0;
        if launcher_connected {
            if let Ok(event) = CString::new(name) {
                unsafe { rl_ach_event(event.as_ptr()) };
            }
        } else {
            self.pending_launcher_events.insert(name.to_owned());
        }

        match crate::achievements::record_event(&self.user_dir, name) {
            Ok(true) if !launcher_connected => {
                if let Some(achievement) = crate::achievements::achievement_for_event(name) {
                    self.standalone_notifications.push_back(achievement);
                }
            }
            Ok(_) => {}
            Err(error) => log::error!("achievements: could not persist event '{name}': {error}"),
        }
    }

    fn reset_latches(&mut self) {
        self.cup_sent = [false; 8];
        self.mirror_sent = false;
        self.all_cups_sent = false;
        self.all_stars_sent = false;
        self.ghost_sent = [false; 3];
        self.gold_part_sent = false;
        self.previous_state = None;
        self.previous_lakitu = false;
        self.previous_mushroom_bounce = false;
        self.mushroom_bounces = 0;
        self.mushroom_bounces_sent = false;
        self.train_hit_sent = false;
        self.item_hit_reactions = [0x12; 8];
    }
}

impl Drop for RecompAchievements {
    fn drop(&mut self) {
        if self.active {
            unsafe { rl_ach_shutdown() };
        }
    }
}


fn game_scene(memory: &Memory) -> Option<u32> {
    let scene_manager = read_pointer(memory, ROOT_SYSTEM.checked_add(0x04)?)?;
    read_pointer(memory, scene_manager.checked_add(GAME_SCENE_POINTER_OFFSET)?)
}

fn save_data(memory: &Memory) -> Option<u32> {
    let scene = game_scene(memory)?;
    let engine_info = scene.checked_add(
        ROOT_SCENE_ENGINE_INFOS_OFFSET
            .checked_add(SYSTEM_ENGINE_INDEX.checked_mul(ENGINE_INFO_STRIDE)?)?,
    )?;

    // EngineManager::SEngineInfo stores an XOR-keyed engine pointer and an
    // explicit exists flag. The System engine is enum entry 3.
    if read_u8(memory, engine_info.checked_add(4)?)? == 0 {
        return None;
    }
    let encoded_engine = read_u32(memory, engine_info)?;
    let system_engine = encoded_engine ^ ENGINE_KEY;
    if !is_guest_pointer(system_engine) {
        return None;
    }

    let save_manager = read_pointer(
        memory,
        system_engine.checked_add(SYSTEM_ENGINE_SAVE_DATA_MANAGER_OFFSET)?,
    )?;

    // SaveDataManager keeps both a pointer to the active SystemSaveData and
    // an embedded copy. Prefer the active pointer, then safely try the member.
    if let Some(save) = read_pointer(
        memory,
        save_manager.checked_add(SAVE_MANAGER_DATA_POINTER_OFFSET)?,
    ) {
        if read_u32(memory, save) == Some(SAVE_MAGIC) {
            return Some(save);
        }
    }

    let embedded = save_manager.checked_add(SAVE_MANAGER_DATA_INLINE_OFFSET)?;
    (is_guest_pointer(embedded) && read_u32(memory, embedded) == Some(SAVE_MAGIC))
        .then_some(embedded)
}

struct RaceContext {
    object_director: u32,
    state: u8,
    rank: u8,
    course: u32,
    rule: u32,
    race_type: u32,
    detail: u16,
    driver: u32,
    vehicle: u32,
    status_flags: u32,
    hit_reaction: Option<u8>,
    kart_units: u32,
    kart_count: u32,
}

fn race_context(memory: &Memory) -> Option<RaceContext> {
    // USA 1.2's RootSystem and engine-holder chain. Engine pointers are XOR-keyed.
    let game_scene = game_scene(memory)?;
    let encoded_engine = read_u32(memory, game_scene.checked_add(0x1E4)?)?;
    let character_engine = encoded_engine ^ ENGINE_KEY;
    if !is_guest_pointer(character_engine) {
        return None;
    }

    let director_list = read_pointer(memory, character_engine.checked_add(0x1C)?)?;
    let race_director = read_pointer(memory, director_list.checked_add(0x1C)?)?;
    let mode_manager = read_pointer(memory, race_director.checked_add(0x1BC)?)?;
    let state = read_u8(memory, mode_manager.checked_add(0x48)?)?;
    let rank = read_u8(memory, mode_manager.checked_add(0x1FD)?)?;
    let course = read_u32(memory, race_director.checked_add(0x18C)?)?;
    let rule = read_u32(memory, race_director.checked_add(0x194)?)?;
    let race_type = read_u32(memory, race_director.checked_add(0x198)?)?;
    let detail = read_u16(memory, race_director.checked_add(0x1B0)?)?;
    let driver = read_u32(memory, race_director.checked_add(0x3C)?)?;

    let object_director = read_pointer(memory, director_list.checked_add(0x18)?)?;
    let kart_director = read_pointer(memory, director_list.checked_add(0x10)?)?;
    // Kart::Director::m_units is a sead::Buffer: count at +0x28, data at +0x2C.
    let unit_count = read_u32(memory, kart_director.checked_add(0x28)?)?.min(8);
    let units = read_pointer(memory, kart_director.checked_add(0x2C)?)?;
    if unit_count == 0 {
        return None;
    }
    let player_unit = read_pointer(memory, units)?;
    let vehicle = read_pointer(memory, player_unit.checked_add(0x2C)?)?;
    let status_flags = read_u32(memory, vehicle.checked_add(0xC30)?)?;
    let hit_reaction = read_u8(memory, vehicle.checked_add(0x1168)?);

    Some(RaceContext {
        object_director,
        kart_units: units,
        kart_count: unit_count,
        state,
        rank,
        course,
        rule,
        race_type,
        detail,
        driver,
        vehicle,
        status_flags,
        hit_reaction,
    })
}

fn train_scan_due(frame: u32) -> bool {
    frame % TRAIN_SCAN_INTERVAL == 0
}

/// Pair the kart's collision/respawn indication with a nearby Kalimari Desert
/// N64Train object. Passing beside the train without a hit does not count.
fn train_is_nearby(memory: &Memory, object_director: u32, vehicle: u32) -> bool {
    let Some(count) = read_u32(memory, object_director.saturating_add(0x44)) else {
        return false;
    };
    let Some(objects) = read_pointer(memory, object_director.saturating_add(0x4C)) else {
        return false;
    };
    let Some(position) = read_pointer(memory, vehicle.saturating_add(0x34)) else {
        return false;
    };
    let (Some(px), Some(py), Some(pz)) = (
        read_f32(memory, position),
        read_f32(memory, position.saturating_add(4)),
        read_f32(memory, position.saturating_add(8)),
    ) else {
        return false;
    };

    for index in 0..count.min(256) {
        let Some(object) = read_pointer(memory, objects.saturating_add(index * 4)) else {
            continue;
        };
        let Some(geo_object) = read_pointer(memory, object.saturating_add(8)) else {
            continue;
        };
        let Some(data) = read_pointer(memory, geo_object) else {
            continue;
        };
        if read_u16(memory, data) != Some(104) {
            continue; // Field::eMapdataGeoObjID::N64Train
        }

        let (Some(x), Some(y), Some(z)) = (
            read_f32(memory, object.saturating_add(0x48)),
            read_f32(memory, object.saturating_add(0x4C)),
            read_f32(memory, object.saturating_add(0x50)),
        ) else {
            continue;
        };
        let size = read_f32(memory, object.saturating_add(0x88)).unwrap_or(0.0).abs();
        let radius = (size + 180.0).clamp(180.0, 800.0);
        let dx = px - x;
        let dy = py - y;
        let dz = pz - z;
        if dx * dx + dz * dz <= radius * radius && dy.abs() <= 220.0 {
            return true;
        }
    }
    false
}

fn is_guest_pointer(value: u32) -> bool {
    (0x0010_0000..0x0400_0000).contains(&value)
        || (0x0800_0000..0x1000_0000).contains(&value)
        || (0x1400_0000..0x1C00_0000).contains(&value)
        || (0x3000_0000..0x4000_0000).contains(&value)
}

fn read_pointer(memory: &Memory, address: u32) -> Option<u32> {
    let pointer = read_u32(memory, address)?;
    is_guest_pointer(pointer).then_some(pointer)
}

fn read_u32(memory: &Memory, address: u32) -> Option<u32> {
    memory.plain_read32(address)
}

fn read_u16(memory: &Memory, address: u32) -> Option<u16> {
    let lo = read_u8(memory, address)? as u16;
    let hi = read_u8(memory, address.checked_add(1)?)? as u16;
    Some(lo | (hi << 8))
}

fn read_u8(memory: &Memory, address: u32) -> Option<u8> {
    let word = read_u32(memory, address & !3)?;
    Some((word >> ((address & 3) * 8)) as u8)
}

fn read_f32(memory: &Memory, address: u32) -> Option<f32> {
    Some(f32::from_bits(read_u32(memory, address & !3)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cup_record_bits_match_the_researched_gold_trophy_mask() {
        assert!(is_gold_record(0x31));
        assert!(!is_gold_record(0x30)); // gold trophy bits, but not completed
        assert!(!is_gold_record(0x21)); // silver
        assert!(!is_gold_record(0x11)); // bronze
        assert!(!is_gold_record(0x00)); // empty record
    }

    #[test]
    fn three_star_record_matches_the_researched_rank_mask() {
        assert!(is_three_star_record(0x0D));
        assert!(!is_three_star_record(0x0C)); // rank bits alone are not a completed result
        assert!(!is_three_star_record(0x0B));
        assert!(!is_three_star_record(0x09));
    }

    #[test]
    fn item_hit_requires_a_real_item_and_player_as_the_thrower() {
        assert!(player_item_hit(0x12, 0x04, 1, 0));
        assert!(!player_item_hit(0x04, 0x04, 1, 0)); // same reaction; not a new hit
        assert!(!player_item_hit(0x12, 0x04, u32::MAX, 0)); // no item
        assert!(!player_item_hit(0x12, 0x04, 1, 2)); // another kart threw it
        assert!(!player_item_hit(0x12, 0x12, 1, 0)); // no reaction
    }

    #[test]
    fn usa_title_id_matches_the_mk7_media_id() {
        assert_eq!(MK7_USA, 0x0004_0000_0003_0800);
    }

    #[test]
    fn kalimari_train_object_scan_is_rate_limited_to_every_sixth_frame() {
        assert!(train_scan_due(0));
        assert!(!train_scan_due(1));
        assert!(!train_scan_due(5));
        assert!(train_scan_due(TRAIN_SCAN_INTERVAL));
        assert!(!train_scan_due(TRAIN_SCAN_INTERVAL + 1));
    }

    #[test]
    fn expert_ghost_table_covers_all_32_courses() {
        assert_eq!(EXPERT_GHOST_TIMES_MS.len(), 32);
        assert!(EXPERT_GHOST_TIMES_MS.iter().all(|time| (60_000..180_000).contains(time)));
    }

    #[test]
    fn event_names_are_unique() {
        let mut names = CUP_EVENTS.to_vec();
        names.extend([
            "race_completed", "mirror_mode_cup_won", "balloon_battle_won",
            "coin_runners_battle_won", "staff_ghost_beaten", "sixteen_staff_ghosts_beaten",
            "thirty_two_staff_ghosts_beaten", "all_cups_won_all_cc", "kalimari_desert_train_hit",
            "rainbow_road_or_snes_rainbow_road_fall", "wii_mushroom_gorge_mushroom_bounces_10",
            "toad_circuit_toad_gp_win", "bowsers_castle_or_gba_bowser_castle_1_bowser_gp_win",
            "koopa_troopa_beach_koopa_troopa_gp_win", "waluigi_pinball_wario_gp_win",
            "luigi_raceway_or_luigis_mansion_luigi_gp_win", "dk_jungle_or_ds_dk_pass_donkey_kong_gp_win",
            "rosalinas_ice_world_rosalina_gp_win", "golden_tires_or_gold_glider_unlocked",
            "shy_guy_bazaar_shy_guy_gp_win", "opponent_hit_with_item", "three_stars_all_cups_all_cc",
        ]);
        assert_eq!(names.len(), 30);
        for (index, name) in names.iter().enumerate() {
            assert!(!names[..index].contains(name), "duplicate event: {name}");
        }

        let list: serde_json::Value =
            serde_json::from_str(include_str!("../../../recomp-achievements.json")).unwrap();
        let json_events: std::collections::BTreeSet<&str> = list["achievements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|achievement| achievement["event"].as_str().unwrap())
            .collect();
        let code_events: std::collections::BTreeSet<&str> = names.into_iter().collect();
        assert_eq!(json_events, code_events, "the event list and game emitters must match");
    }
}

fn is_completed_record(record: u8) -> bool {
    record & 1 != 0
}

fn is_gold_record(record: u8) -> bool {
    // GrandPrixOneData: completed:1, record:3, trophy:2, unknown:2.
    is_completed_record(record) && (record >> 4) & 3 == 3
}

fn is_three_star_record(record: u8) -> bool {
    is_completed_record(record) && (record >> 1) & 7 == 6
}

fn player_item_hit(previous_reaction: u8, reaction: u8, item: u32, hit_by: u32) -> bool {
    previous_reaction == 0x12 && reaction != 0x12 && item != u32::MAX && hit_by == 0
}
