//! MP4 gameplay clips and lossless screenshots from the emulator's two screens.
//!
//! Video encoding is delegated to FFmpeg so the application does not need to
//! ship platform-specific codec binaries. Frames are captured losslessly as
//! PNGs and game audio as PCM WAV, then muxed to H.264/AAC when recording ends.

use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use image::{ImageBuffer, Rgba, RgbaImage};

const FRAME_RATE: u32 = 60;
const AUDIO_RATE: u32 = zakuro_core::AUDIO_SAMPLE_RATE as u32;
/// AAC's supported output rate; FFmpeg resamples from the emulated DSP rate.
const OUTPUT_AUDIO_RATE: u32 = 48_000;

fn safe_name(value: &str) -> String {
    let name: String = value.chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') { ch } else { '_' })
        .take(48)
        .collect();
    let name = name.trim_matches('_');
    if name.is_empty() { "Mario-Kart-7".to_owned() } else { name.to_owned() }
}

fn stamp() -> Result<u128, String> {
    SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis())
        .map_err(|error| format!("Could not read the system clock: {error}"))
}

fn encoder() -> std::ffi::OsString {
    std::env::var_os("ZAKURO_FFMPEG").unwrap_or_else(|| "ffmpeg".into())
}

/// whether an FFmpeg executable is available for MP4 encoding.
pub fn available() -> bool {
    Command::new(encoder())
        .args(["-hide_banner", "-encoders"])
        .output()
        .is_ok_and(|output| {
            let listing = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            output.status.success() && listing.contains("libx264") && listing.contains("aac")
        })
}

/// combines the upright top and bottom screens into a native-resolution canvas.
fn compose(top: &(Arc<Vec<u8>>, u32, u32), bottom: &(Arc<Vec<u8>>, u32, u32)) -> Result<RgbaImage, String> {
    let (top_pixels, top_width, top_height) = top;
    let (bottom_pixels, bottom_width, bottom_height) = bottom;
    if *top_width == 0 || *top_height == 0 || *bottom_width == 0 || *bottom_height == 0 {
        return Err("The emulator did not provide a complete pair of screens.".into());
    }
    let top_image = ImageBuffer::<Rgba<u8>, _>::from_raw(*top_width, *top_height, top_pixels.as_ref().clone())
        .ok_or_else(|| "The top-screen pixel buffer has an unexpected size.".to_owned())?;
    let bottom_image = ImageBuffer::<Rgba<u8>, _>::from_raw(*bottom_width, *bottom_height, bottom_pixels.as_ref().clone())
        .ok_or_else(|| "The bottom-screen pixel buffer has an unexpected size.".to_owned())?;
    let width = (*top_width).max(*bottom_width).next_multiple_of(2);
    let height = (*top_height + *bottom_height).next_multiple_of(2);
    let mut canvas = RgbaImage::from_pixel(width, height, Rgba([0, 0, 0, 255]));
    let top_x = (width - *top_width) / 2;
    let bottom_x = (width - *bottom_width) / 2;
    image::imageops::replace(&mut canvas, &top_image, top_x as i64, 0);
    image::imageops::replace(&mut canvas, &bottom_image, bottom_x as i64, *top_height as i64);
    Ok(canvas)
}

/// writes a single combined two-screen PNG into the user's screenshots folder.
pub fn screenshot(
    directory: &Path,
    game_name: &str,
    top: &(Arc<Vec<u8>>, u32, u32),
    bottom: &(Arc<Vec<u8>>, u32, u32),
) -> Result<PathBuf, String> {
    fs::create_dir_all(directory).map_err(|error| format!("Could not create the screenshots folder: {error}"))?;
    let when = stamp()?;
    let base = format!("{}-{when}", safe_name(game_name));
    let mut path = directory.join(format!("{base}.png"));
    let mut suffix = 1u32;
    while path.exists() {
        path = directory.join(format!("{base}-{suffix:02}.png"));
        suffix = suffix.saturating_add(1);
    }
    compose(top, bottom)?.save(&path).map_err(|error| format!("Could not save the screenshot: {error}"))?;
    Ok(path)
}


/// writes zeroed stereo PCM without allocating a clip-sized buffer.
fn write_silence(file: &mut File, samples: u64) -> Result<(), String> {
    const SILENCE: [u8; 4096] = [0; 4096];
    let mut bytes = samples.saturating_mul(4);
    while bytes > 0 {
        let count = bytes.min(SILENCE.len() as u64) as usize;
        file.write_all(&SILENCE[..count]).map_err(|error| format!("Could not write silent clip audio: {error}"))?;
        bytes -= count as u64;
    }
    Ok(())
}

/// one active lossless capture, finalized to H.264/AAC MP4 on stop.
pub struct Capture {
    output: PathBuf,
    work: PathBuf,
    frames: PathBuf,
    audio: Option<File>,
    audio_bytes: u64,
    frame_count: u64,
    finished: bool,
}

impl Capture {
    /// starts capturing into the app's clips folder after checking FFmpeg.
    pub fn start(directory: &Path, game_name: &str) -> Result<Capture, String> {
        if !available() {
            return Err("MP4 recording needs FFmpeg built with the libx264 and AAC encoders. Install a compatible FFmpeg and make the ffmpeg command available on PATH, or set ZAKURO_FFMPEG to its executable path, then restart the app.".into());
        }
        fs::create_dir_all(directory).map_err(|error| format!("Could not create the clips folder: {error}"))?;
        let when = stamp()?;
        let base = format!("{}-{when}", safe_name(game_name));
        let mut output = directory.join(format!("{base}.mp4"));
        let mut work = directory.join(format!(".{base}.capture"));
        let mut suffix = 1u32;
        while output.exists() || work.exists() {
            output = directory.join(format!("{base}-{suffix:02}.mp4"));
            work = directory.join(format!(".{base}-{suffix:02}.capture"));
            suffix = suffix.saturating_add(1);
        }
        let frames = work.join("frames");
        fs::create_dir_all(&frames).map_err(|error| format!("Could not create the clip's temporary frame folder: {error}"))?;
        let audio_path = work.join("audio.wav");
        let mut audio = File::create(&audio_path).map_err(|error| format!("Could not create the clip's audio file: {error}"))?;
        audio.write_all(&[0u8; 44]).map_err(|error| format!("Could not initialize the clip's audio file: {error}"))?;
        Ok(Capture { output, work, frames, audio: Some(audio), audio_bytes: 0, frame_count: 0, finished: false })
    }

    /// elapsed media time, rather than wall time, so pausing does not make the timer drift.
    pub fn elapsed(&self) -> Duration { Duration::from_secs_f64(self.frame_count as f64 / FRAME_RATE as f64) }

    /// stores one game frame, with no desktop UI or window borders.
    pub fn push_frame(
        &mut self,
        top: &(Arc<Vec<u8>>, u32, u32),
        bottom: &(Arc<Vec<u8>>, u32, u32),
    ) -> Result<(), String> {
        let image = compose(top, bottom)?;
        let path = self.frames.join(format!("{:08}.png", self.frame_count));
        image.save(&path).map_err(|error| format!("Could not save clip frame {}: {error}", self.frame_count))?;
        self.frame_count = self.frame_count.checked_add(1).ok_or_else(|| "The clip is too long.".to_owned())?;
        Ok(())
    }

    /// appends the emulated game's stereo PCM samples, independent of output mute.
    pub fn push_audio(&mut self, samples: &[[i16; 2]]) -> Result<(), String> {
        let bytes = (samples.len() as u64).checked_mul(4).ok_or_else(|| "The clip's audio is too large.".to_owned())?;
        if self.audio_bytes.checked_add(bytes).is_none_or(|total| total > u32::MAX as u64) {
            return Err("The MP4 clip reached the WAV audio-size limit. Stop this clip and start another.".into());
        }
        let audio = self.audio.as_mut().ok_or_else(|| "The clip's audio stream is already closed.".to_owned())?;
        for [left, right] in samples {
            audio.write_all(&left.to_le_bytes()).and_then(|()| audio.write_all(&right.to_le_bytes()))
                .map_err(|error| format!("Could not write clip audio: {error}"))?;
        }
        self.audio_bytes += bytes;
        if samples.is_empty() {
            let expected_samples = self.frame_count.saturating_mul(AUDIO_RATE as u64) / FRAME_RATE as u64;
            let missing = expected_samples.saturating_sub(self.audio_bytes / 4);
            let silence_bytes = missing.saturating_mul(4);
            if self.audio_bytes.checked_add(silence_bytes).is_none_or(|total| total > u32::MAX as u64) {
                return Err("The MP4 clip reached the WAV audio-size limit. Stop this clip and start another.".into());
            }
            write_silence(audio, missing)?;
            self.audio_bytes += silence_bytes;
        }
        Ok(())
    }

    /// writes the WAV header and encodes a fast-start MP4 file.
    fn finish_inner(&mut self) -> Result<PathBuf, String> {
        if self.frame_count == 0 {
            return Err("No gameplay frames were captured; the MP4 clip was not created.".into());
        }
        let mut audio = self.audio.take().ok_or_else(|| "The clip's audio stream is already closed.".to_owned())?;
        let expected_samples = self.frame_count.saturating_mul(AUDIO_RATE as u64) / FRAME_RATE as u64;
        let missing = expected_samples.saturating_sub(self.audio_bytes / 4);
        let silence_bytes = missing.saturating_mul(4);
        if self.audio_bytes.checked_add(silence_bytes).is_none_or(|total| total > u32::MAX as u64) {
            return Err("The MP4 clip reached the WAV audio-size limit. Stop this clip and start another.".into());
        }
        write_silence(&mut audio, missing)?;
        self.audio_bytes += silence_bytes;
        let data_len = self.audio_bytes as u32;
        let mut header = Vec::with_capacity(44);
        header.extend_from_slice(b"RIFF");
        header.extend_from_slice(&(36u32.saturating_add(data_len)).to_le_bytes());
        header.extend_from_slice(b"WAVEfmt ");
        header.extend_from_slice(&16u32.to_le_bytes());
        header.extend_from_slice(&1u16.to_le_bytes());
        header.extend_from_slice(&2u16.to_le_bytes());
        header.extend_from_slice(&AUDIO_RATE.to_le_bytes());
        header.extend_from_slice(&(AUDIO_RATE * 4).to_le_bytes());
        header.extend_from_slice(&4u16.to_le_bytes());
        header.extend_from_slice(&16u16.to_le_bytes());
        header.extend_from_slice(b"data");
        header.extend_from_slice(&data_len.to_le_bytes());
        audio.seek(SeekFrom::Start(0)).and_then(|_| audio.write_all(&header)).and_then(|_| audio.flush())
            .map_err(|error| format!("Could not finalize clip audio: {error}"))?;
        drop(audio);

        let pattern = self.frames.join("%08d.png");
        let audio_path = self.work.join("audio.wav");
        let frame_rate = FRAME_RATE.to_string();
        let output = Command::new(encoder())
            .args(["-y", "-hide_banner", "-loglevel", "error", "-framerate"])
            .arg(&frame_rate)
            .arg("-i").arg(pattern)
            .arg("-i").arg(&audio_path)
            .args(["-c:v", "libx264", "-preset", "veryfast", "-crf", "18", "-pix_fmt", "yuv420p", "-r"])
            .arg(&frame_rate)
            .args(["-c:a", "aac", "-b:a", "192k", "-ar"])
            .arg(OUTPUT_AUDIO_RATE.to_string())
            .args(["-shortest", "-movflags", "+faststart"])
            .arg(&self.output)
            .output()
            .map_err(|error| format!("Could not start FFmpeg: {error}"))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            return Err(format!("FFmpeg could not encode the MP4 clip: {}. The lossless source frames and WAV remain in {}.", detail.trim(), self.work.display()));
        }
        fs::remove_dir_all(&self.work).map_err(|error| format!("The MP4 was created at {}, but temporary capture files could not be removed: {error}", self.output.display()))?;
        Ok(self.output.clone())
    }

    /// explicitly completes a clip and returns its MP4 path.
    pub fn finish(mut self) -> Result<PathBuf, String> {
        let result = self.finish_inner();
        self.finished = true;
        result
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        if !self.finished {
            if let Err(error) = self.finish_inner() {
                log::warn!("could not finish gameplay clip {}: {error}", self.output.display());
            }
            self.finished = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_screen_frame_centers_the_bottom_screen_under_the_top() {
        let top = (Arc::new(vec![255, 0, 0, 255].repeat(4)), 4, 1);
        let bottom = (Arc::new(vec![0, 0, 255, 255].repeat(2)), 2, 1);
        let frame = compose(&top, &bottom).unwrap();
        assert_eq!((frame.width(), frame.height()), (4, 2));
        assert_eq!(frame.get_pixel(0, 0).0, [255, 0, 0, 255]);
        assert_eq!(frame.get_pixel(0, 1).0, [0, 0, 0, 255]);
        assert_eq!(frame.get_pixel(1, 1).0, [0, 0, 255, 255]);
        assert_eq!(frame.get_pixel(2, 1).0, [0, 0, 255, 255]);
    }
}
