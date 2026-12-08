//! Persistent Mario Kart 7 play-time and launch-session totals.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Stats {
    total_seconds: u64,
    sessions: u64,
    last_played_unix: u64,
}

/// Counts only active emulation time. Paused time, menus and the MK7 start
/// screen are excluded. State is flushed regularly and when the app closes.
pub struct Tracker {
    data_dir: Option<PathBuf>,
    stats: Stats,
    session_open: bool,
    playing: bool,
    tick_at: Instant,
    pending: Duration,
    last_flush: Instant,
}

impl Tracker {
    pub fn load(data_dir: Option<&Path>) -> Self {
        let data_dir = data_dir.map(Path::to_owned);
        let stats = data_dir.as_deref()
            .and_then(|dir| std::fs::read_to_string(dir.join("playtime.toml")).ok())
            .and_then(|text| toml::from_str::<Stats>(&text).ok())
            .unwrap_or_default();
        let now = Instant::now();
        Self {
            data_dir,
            stats,
            session_open: false,
            playing: false,
            tick_at: now,
            pending: Duration::ZERO,
            last_flush: now,
        }
    }

    /// Count one new game launch. Reset/replay launches are counted separately.
    pub fn begin_session(&mut self) {
        if self.session_open {
            self.end_session();
        }
        self.session_open = true;
        self.playing = false;
        self.pending = Duration::ZERO;
        self.tick_at = Instant::now();
        self.last_flush = self.tick_at;
        self.stats.sessions = self.stats.sessions.saturating_add(1);
        self.stats.last_played_unix = SystemTime::now().duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_secs());
        self.persist();
    }

    /// Call once per desktop frame with the app's actual emulation state.
    pub fn tick(&mut self, playing: bool) {
        let now = Instant::now();
        if self.session_open && self.playing {
            self.pending += now.saturating_duration_since(self.tick_at);
        }
        self.playing = self.session_open && playing;
        self.tick_at = now;
        if self.pending >= Duration::from_secs(15) || self.last_flush.elapsed() >= Duration::from_secs(30) {
            self.flush_pending();
        }
    }

    pub fn end_session(&mut self) {
        if !self.session_open {
            return;
        }
        self.tick(false);
        self.session_open = false;
        self.playing = false;
        self.flush_pending();
    }

    pub fn summary(&self) -> String {
        if self.stats.sessions == 0 {
            return "Mario Kart 7 playtime: 0m · no sessions yet".to_owned();
        }
        let hours = self.stats.total_seconds / 3600;
        let minutes = (self.stats.total_seconds % 3600) / 60;
        let playtime = if hours > 0 { format!("{hours}h {minutes}m") } else { format!("{minutes}m") };
        format!(
            "Mario Kart 7 playtime: {playtime} · {} session(s) · last played {}",
            self.stats.sessions,
            self.last_played_text()
        )
    }

    fn last_played_text(&self) -> String {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs());
        let seconds = now.saturating_sub(self.stats.last_played_unix);
        match seconds {
            0..=59 => "just now".to_owned(),
            60..=3599 => format!("{}m ago", seconds / 60),
            3600..=86399 => format!("{}h ago", seconds / 3600),
            86400..=172799 => "yesterday".to_owned(),
            _ => format!("{}d ago", seconds / 86400),
        }
    }

    fn flush_pending(&mut self) {
        let seconds = self.pending.as_secs();
        if seconds > 0 {
            self.stats.total_seconds = self.stats.total_seconds.saturating_add(seconds);
            self.pending -= Duration::from_secs(seconds);
        }
        self.last_flush = Instant::now();
        self.persist();
    }

    fn persist(&self) {
        let Some(dir) = &self.data_dir else { return };
        if let Err(error) = std::fs::create_dir_all(dir) {
            log::warn!("could not create Mario Kart 7 playtime folder: {error}");
            return;
        }
        let path = dir.join("playtime.toml");
        let temporary = dir.join("playtime.toml.tmp");
        let encoded = match toml::to_string_pretty(&self.stats) {
            Ok(encoded) => encoded,
            Err(error) => {
                log::warn!("could not encode Mario Kart 7 playtime: {error}");
                return;
            }
        };
        if let Err(error) = std::fs::write(&temporary, encoded) {
            log::warn!("could not write Mario Kart 7 playtime: {error}");
            return;
        }
        if let Err(error) = std::fs::rename(&temporary, &path) {
            // Windows does not replace an existing destination with rename.
            let _ = std::fs::remove_file(&path);
            if let Err(error) = std::fs::rename(&temporary, &path) {
                log::warn!("could not save Mario Kart 7 playtime: {error}");
            }
        }
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        self.end_session();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paused_time_is_not_added_to_the_playtime_total() {
        let root = std::env::temp_dir().join(format!("mk7-playtime-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut tracker = Tracker::load(Some(&root));
        tracker.begin_session();
        tracker.tick(true);
        std::thread::sleep(Duration::from_millis(40));
        tracker.tick(false);
        let before = tracker.pending;
        std::thread::sleep(Duration::from_millis(40));
        tracker.tick(false);
        assert!(tracker.pending.saturating_sub(before) < Duration::from_millis(10));
        tracker.end_session();
        let saved: Stats = toml::from_str(&std::fs::read_to_string(root.join("playtime.toml")).unwrap()).unwrap();
        assert_eq!(saved.sessions, 1);
        assert!(saved.total_seconds <= 1);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_summary_names_mario_kart_7() {
        assert!(Tracker::load(None).summary().starts_with("Mario Kart 7 playtime:"));
    }
}
