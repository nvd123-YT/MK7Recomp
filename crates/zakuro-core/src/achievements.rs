//! Local achievement progress for launches without RecompLauncher.
//!
//! The public catalog is shared with RecompLauncher through the root
//! `recomp-achievements.json` manifest. The game reports named events into
//! this small per-installation progress file; it never invents a second list.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const CATALOG_JSON: &str = include_str!("../../../recomp-achievements.json");
const PROGRESS_FORMAT: u32 = 1;
const GAME_ID: &str = "mk7recomp";

#[derive(Debug, Clone, Deserialize)]
struct Catalog {
    achievements: Vec<Definition>,
}

#[derive(Debug, Clone, Deserialize)]
struct Definition {
    id: u32,
    title: String,
    description: String,
    points: u32,
    event: String,
}

/// One achievement as shown by the normal desktop launcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Achievement {
    pub id: u32,
    pub title: String,
    pub description: String,
    pub points: u32,
    pub unlocked: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default)]
struct StoredProgress {
    format: u32,
    game: String,
    unlocked_events: BTreeSet<String>,
}

impl Default for StoredProgress {
    fn default() -> Self {
        Self {
            format: PROGRESS_FORMAT,
            game: GAME_ID.to_owned(),
            unlocked_events: BTreeSet::new(),
        }
    }
}

fn catalog() -> Catalog {
    serde_json::from_str(CATALOG_JSON).expect("embedded recomp-achievements.json must be valid")
}

fn progress_path(user_dir: &Path) -> PathBuf {
    user_dir.join("achievements").join("mk7recomp.json")
}

fn read_progress(path: &Path) -> Result<StoredProgress, String> {
    if !path.is_file() {
        return Ok(StoredProgress::default());
    }

    let bytes = std::fs::read(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    let progress: StoredProgress = serde_json::from_slice(&bytes)
        .map_err(|error| format!("could not parse {}: {error}", path.display()))?;
    if progress.format != PROGRESS_FORMAT || progress.game != GAME_ID {
        return Err(format!("{} is not a supported MK7 achievement progress file", path.display()));
    }
    Ok(progress)
}

/// Records one catalog event locally. Unknown event names are ignored.
/// Returns true only when this call newly unlocks an achievement.
pub fn record_event(user_dir: &Path, event: &str) -> Result<bool, String> {
    if !catalog().achievements.iter().any(|item| item.event == event) {
        return Ok(false);
    }

    let path = progress_path(user_dir);
    let mut progress = read_progress(&path)?;
    if !progress.unlocked_events.insert(event.to_owned()) {
        return Ok(false);
    }

    let parent = path.parent().ok_or("achievement progress path has no parent")?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("could not create {}: {error}", parent.display()))?;
    let bytes = serde_json::to_vec_pretty(&progress)
        .map_err(|error| format!("could not encode achievement progress: {error}"))?;
    std::fs::write(&path, bytes)
        .map_err(|error| format!("could not save {}: {error}", path.display()))?;
    Ok(true)
}

/// Returns the shared catalogue entry for an event, marked as newly unlocked.
pub fn achievement_for_event(event: &str) -> Option<Achievement> {
    catalog()
        .achievements
        .into_iter()
        .find(|item| item.event == event)
        .map(|item| Achievement {
            id: item.id,
            title: item.title,
            description: item.description,
            points: item.points,
            unlocked: true,
        })
}

/// Returns the full 30-entry catalog in manifest order, including locked items.
pub fn load(user_dir: &Path) -> Vec<Achievement> {
    let path = progress_path(user_dir);
    let progress = match read_progress(&path) {
        Ok(progress) => progress,
        Err(error) => {
            log::error!("achievements: {error}");
            StoredProgress::default()
        }
    };

    catalog()
        .achievements
        .into_iter()
        .map(|item| Achievement {
            id: item.id,
            title: item.title,
            description: item.description,
            points: item.points,
            unlocked: progress.unlocked_events.contains(&item.event),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "mk7-achievements-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn shared_manifest_contains_thirty_unique_achievements() {
        let items = catalog().achievements;
        assert_eq!(items.len(), 30);
        let ids: BTreeSet<_> = items.iter().map(|item| item.id).collect();
        let events: BTreeSet<_> = items.iter().map(|item| item.event.as_str()).collect();
        assert_eq!(ids.len(), 30);
        assert_eq!(events.len(), 30);
    }

    #[test]
    fn event_lookup_uses_the_shared_catalogue_metadata() {
        let item = achievement_for_event("race_completed").unwrap();
        assert_eq!(item.id, 1);
        assert_eq!(item.title, "Welcome to Mario Kart!");
        assert!(item.unlocked);
        assert_eq!(item.points, 5);
        assert!(achievement_for_event("not_a_catalog_event").is_none());
    }

    #[test]
    fn event_unlocks_persist_between_loads() {
        let root = scratch();
        assert_eq!(record_event(&root, "race_completed").unwrap(), true);
        assert_eq!(record_event(&root, "race_completed").unwrap(), false);
        assert_eq!(record_event(&root, "not_a_catalog_event").unwrap(), false);

        let items = load(&root);
        assert_eq!(items.len(), 30);
        assert!(items.iter().find(|item| item.id == 1).unwrap().unlocked);
        assert!(!items.iter().find(|item| item.id == 2).unwrap().unlocked);

        let _ = std::fs::remove_dir_all(root);
    }
}
