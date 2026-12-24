# Mario Kart 7 Recompiled

<a href="https://recomplauncher.com/game/mk7recomp"><picture><source media="(prefers-color-scheme: dark)" srcset="https://recomplauncher.com/assets/press/launcher/badge-light.svg"><img alt="Get it on RecompLauncher" src="https://recomplauncher.com/assets/press/launcher/badge-dark.svg" height="48"></picture></a>

A game-specific desktop build based on [Zakuro](https://github.com/fearkov/zakuro), a high-level-emulation Nintendo 3DS runtime, and [3dsrecomp](https://github.com/fearkov/3dsrecomp), its ahead-of-time ARM code recompiler.

This fork is deliberately limited to **Mario Kart 7 for Nintendo 3DS**. Other games are hidden from the library and cannot be launched through the application.

## Supported game dumps

| Region | Nintendo 3DS title ID |
|---|---|
| Japan | 0004000000030600 |
| Europe | 0004000000030700 |
| USA | 0004000000030800 |
| Korea | 0004000000030A00 |
| Taiwan | 000400000008B400 |
| China | 000400000008B500 |

The application expects a legally obtained, decrypted dump of the game. It does not include the ROM, game code, textures, music, or other game assets.

## One-NAND online setup and native network development

The desktop importer now contains a local extraction path for a single `NAND.zip`: one NAND image, its embedded/attached `essential.exefs`, and the matching same-console `nand.fat16.xorpad`. It extracts the signed device data, the Friends FPAC/FPMD records, the console's shared Mii component resource (`CFL_Res.dat` from title `0004009B/00010202`), and the personal Mii database (`CFL_DB.dat` from shared extdata `f000000b`) into the local locations used by FRD and Mii rendering. A ZIP or raw NAND can also supply `CFL_DB.dat` directly (or beside the NAND) without the XORpad. An Old 3DS bare NAND can be decrypted when the user supplies a `boot9.bin` or `boot9_prot.bin` dump inside the ZIP or beside the NAND; New 3DS consoles still need the matching same-console `nand.fat16.xorpad`. A plain NAND image without either is only a partial identity import. Real-console Mii rendering and the live Pretendo path still need validation on real hardware. The Wi-Fi MAC is stored outside ordinary NAND files, so the importer currently creates a stable virtual adapter address; Pretendo acceptance of that value has not been confirmed. The signed friend-code seed and serial are never changed.

Separately, the optional MK7Recomp Network service is planned to provide native account-only matchmaking without requiring Pretendo credentials. Initial per-install identity storage is implemented, but the independent account/NEX/matchmaking service and full two-client race path are not yet available. See [the network architecture and milestone tracker](docs/mk7recomp-network.md).

## Regional update data and CTGP-7

Place an update `.cia` beside its matching base-game dump in the same library folder. The launcher recognizes update title IDs in the `0004000E` namespace by their regional suffix, attaches the update to the matching base game, and selects the highest installed update version. The CTGP-7 v1.2 update title IDs are:

| Region | Mario Kart 7 update title ID | Update version |
|---|---|---:|
| Japan | `0004000E00030600` | 3152 |
| Europe | `0004000E00030700` | 3152 |
| USA | `0004000E00030800` | 3152 |
| Korea | `0004000E00030A00` | 3088 |

**CTGP-7 support is experimental and may or may not work.** The 3GX loader is integrated, but CTGP-7 has not been validated end-to-end. The runtime has a startup bootloader, plugin memory mapping, title compatibility checks, the `plg:ldr` service, and a CSND software mixer for PCM8, PCM16, and IMA-ADPCM. PSG/noise synthesis and CSND capture DMA are not implemented. Plugins must contain an embedded executable-check function; external `SetLoadExeParam` injection is not supported yet.

For a title-specific plugin, place the `.3gx` file in the emulated SD-card folder `user/sdmc/luma/plugins/<16-digit-title-id>/` inside the application's configured data directory. The runtime also accepts `user/sdmc/plugins/<16-digit-title-id>/` and the older top-level `luma/plugins/<16-digit-title-id>/` or `plugins/<16-digit-title-id>/` layouts. For Mario Kart 7 USA, use title ID `0004000000030800`. A fallback plugin can be placed at `user/sdmc/luma/plugins/default.3gx` or `user/sdmc/plugins/default.3gx`. The CTGP-7 plugin path `user/sdmc/CTGP-7/resources/CTGP-7.3gx` is also searched automatically. Put the complete extracted `CTGP-7` folder in the `user/sdmc` folder inside the application's data directory; `user/sdmc` is the emulator's guest-visible SD-card root, so the plugin and its additional resources are both visible. The plugin is mapped before the game's main thread starts.

Open the emulated SD-card folder from **Mods → Open SD card folder** to reach `user/sdmc` directly. By default the application data folder is `%APPDATA%\mario-kart-7` on Windows, `~/Library/Application Support/mario-kart-7` on macOS, and `${XDG_DATA_HOME:-~/.local/share}/mario-kart-7` on Linux, unless RecompLauncher or `--data` sets another folder. Put the complete extracted `CTGP-7` folder at `user/sdmc/CTGP-7` (so `CTGP-7.3gx` is at `user/sdmc/CTGP-7/resources/CTGP-7.3gx`). Do not copy only the `.3gx` file: CTGP-7 also needs its other resources.

Version 1.2.9 adds the remaining startup SVCs and extended memory layout so CTGP-7 loads its resources and begins rendering in an automated emulator run with a USA dump and the matching v1.2 update. It also fixes garbled text in CTGP-7 menus and removes the periodic stall from rechecking patched game code: the generated shared font now uses the console's sheet layout so CTRPF can read its glyph cells, and the runtime rechecks recompiled functions only after a write reaches executable code. It can also compile the loaded CTGP-7 plugin into native code, cached beside the recompiled game library; in a 900-frame headless run this raised native code coverage from about 36% to about 95% and cut runtime from about 41s to 27s with software rendering. Use **Mods → Recompile CTGP-7 plugin for native speed** (or the optional CTGP-7 setup input in RecompLauncher) and restart the game after it finishes. The plugin load path is still experimental and has not been validated end-to-end on real hardware or through gameplay. Its sound behavior, plugin features, and real-console behavior still need validation against the real CTGP-7 plugin and matching v1.2 update.

## Input recording and replay

- Press **F12** while a game is running to restart it and begin recording controller, keyboard, circle-pad and touch input from frame zero. Press F12 again to stop and flush the recording.
- The pause menu and library toolbar open the **Input Recordings** browser. Search the local list, replay a selected session, import a recording file, or delete an old local recording after confirmation.
- Recordings are stored as `.zkr` files in the application's `replays` data folder. Playback restarts the currently loaded ROM and restores the saved emulated clock. Use the same game dump, region, update, mods and relevant settings that were active when recording; the file does not bundle game data.
- Existing `ZAKURO_RECORD` and `ZAKURO_REPLAY` environment-variable workflows remain supported.

## Gameplay clips and screenshots

- Press **Ctrl+F12** (or **Command+F12** on macOS) to start an MP4 gameplay clip; press it again to stop and encode the clip. The pause menu has matching Record MP4 / Stop MP4 clip controls.
- Clips combine both emulator screens into one upright video at the emulator's exact ~59.83 FPS refresh cadence and include the game's stereo audio, captured directly from the emulated audio stream. The recording excludes the desktop, window borders and menu overlay.
- The Windows, Linux and macOS release packages include **FFmpeg 9.1** with the required `libx264` and AAC encoders, so no separate FFmpeg installation is needed. The bundled copy is used automatically; set `ZAKURO_FFMPEG` to override it with another compatible executable. Frames are kept as temporary lossless PNGs and audio as a WAV until the clip is finalized, so allow enough disk space for longer sessions.
- Final MP4 clips are saved under the application's `clips` data folder, accessible from the pause menu. Temporary source frames are removed after a successful encode; if encoding fails, the source files remain for recovery.
- Press **Ctrl+F11** (or **Command+F11** on macOS) to save a combined two-screen PNG screenshot in the application's `screenshots` folder. The pause menu's **Browse media gallery** and the library's **Media** button open one searchable in-app Media Gallery for both screenshots and MP4 clips. Select a PNG for an in-app preview, or choose **Play** on an MP4 to open it in the computer's default video player. Deletion requires confirmation and is restricted to files in the application's own screenshots and clips folders.

## Playing

1. Download the package for your operating system from [Releases](https://github.com/nvd123-YT/MK7Recomp/releases).
2. Extract the download and start Mario Kart 7 Recompiled.
3. Choose the folder containing your decrypted Mario Kart 7 dump. RecompLauncher can instead set up from the dump file directly.
4. Select the game and press **Recompile**. The ARM code is recompiled locally on your computer. This is a one-time step for each game dump/build; recompile again when the runtime reports the installed code is outdated.
5. Start the game. The application uses the local recompiled code where available and falls back to its interpreter for code that is not covered.

The title-specific recompiled output stays on the user's computer. It is not included in this repository, CI artifacts, or GitHub Releases.

### Choosing another data folder

The desktop runtime accepts **`--data <directory>`** to put game saves, the emulated SD card, save states, logs, screenshots, clips, input recordings, downloaded tools and locally recompiled libraries on another drive. For example:

- Windows: `mario-kart-7.exe --data "E:\Mario Kart 7 Data"`
- macOS: `open -a "Mario Kart 7 Recompiled" --args --data "/Volumes/Games/Mario Kart 7 Data"`
- Linux: `./mario-kart-7 --data "/mnt/games/Mario Kart 7 Data"`

Close the game before moving an existing data folder, copy its contents to the new location, then launch with the new path. RecompLauncher supplies its own data folder automatically through the same mechanism.

**Display shape:** Settings → Graphics → Top screen shape offers the console's native ratio plus 16:9, 21:9 and 32:9 output widths. Widescreen profiles change the host viewport; a compatible in-game widescreen patch/code is still needed for the game itself to render a genuinely wider field of view.

**Frame pacing:** VSync is enabled by default and is also exposed in RecompLauncher. Enabling **Unlock frame rate** automatically turns VSync on, but you can turn VSync off separately afterward. The 3DS game simulation, physics and audio always retain their normal 59.83 FPS timing; unlocked mode only removes the host presentation-loop cap. With VSync off, the emulator can report hundreds or thousands of presented FPS when the host can submit that many, even on a 60Hz monitor. The monitor still scans out only at its physical refresh rate, so this does not create more than 60 visible full-screen updates on a 60Hz panel and tearing may occur. With VSync on, presentation is synchronized to the monitor. On supported 120Hz Vulkan setups, hardware interpolation can add one intermediate 3D image between guest frames; 2D elements are not interpolated.

3GX plugin loading (including CTGP-7) is **disabled by default** in the runtime and RecompLauncher settings. Installing or updating any modpack or `.chpack` file never enables 3GX loading automatically, even when `CTGP-7.3gx` is present. The Mods window reports whether CTGP-7 resources are available; enable plugins manually under Compatibility settings only when intentionally testing CTGP-7. CTGP-7 remains experimental and has not been validated end-to-end in this runtime.

**Mod installation and switching:** Open Mario Kart 7 Recompiled to its Mario Kart 7 start screen, choose **Mods** on the Mario Kart 7 row, and use **Install ZIP archive…** or **Install extracted folder…**. The manager accepts one LayeredFS package containing files under `romfs/` or `romfs_ext/`, supported code files such as `exefs/code.bin`, `exefs/code.ips`, `exefs/code.bps`, or `exefs/exheader.bin`, a raw single `Course/` folder (automatically wrapped as `romfs/Course/`), or loose `.szs` course files (automatically placed under `romfs/Course/`; identical duplicate copies are collapsed). Common uppercase `RomFS`/`ExeFS` directory names are normalized during import. Each managed package is stored separately under `mods/<title ID>/<mod folder>`; turn it on/off or remove it from that window. Changes apply on the next game start. Manual packages placed directly in the title-ID folder or in unmarked child folders remain active and are identified separately in the inventory, but are not individually switchable or removable here.

The RecompLauncher profile keeps its **Open game mods folder** shortcut and adds an optional **Complete CTGP-7 folder or ZIP** setup input. When picked, setup installs the files into `user/sdmc/CTGP-7` and compiles the CTGP-7 plugin for native speed; skip it if you do not use CTGP-7. The manifest does not expose a custom Nintendo 3DS LayeredFS installer or per-mod switches, so the in-app manager is the supported LayeredFS management UI. That manager switches all managed LayeredFS packages on or off at once without touching manual files and has a **Recompile CTGP-7 plugin for native speed** button in the CTGP-7 section (also shown at the top of the Mods window when CTGP-7 is present). The GameBanana browser can hide listings explicitly marked CTGP-7/Chpack-specific; check each download's instructions because unmarked listings may still mention optional CTGP-7 use. The separate character-pack section installs supported ZIP/`.chpack` submissions into `user/sdmc/CTGP-7/MyStuff/Characters/`, alongside local imports. RAR and 7z archives are not supported by the launcher yet. CTGP-7 `.3gx` plugins remain a separate, experimental feature.


## RecompLauncher

Mario Kart 7 Recompiled is listed on [RecompLauncher](https://recomplauncher.com/game/mk7recomp). It accepts your decrypted `.3ds`, `.cci`, `.cxi` or `.cia` dump, runs the local preparation step, and launches the game without opening the normal library window. The launcher exposes supported graphics, display, emulation and audio settings. It also backs up the game's save archives, extra data, system save data, save states, cheats and settings. RecompLauncher keeps the newest ten local backups and offers cloud saves to signed-in players; individual files larger than 64 MB are not backed up by its save service.

The launcher starts in fullscreen automatically in Big Picture mode. The normal desktop default remains windowed; choose Fullscreen in the launcher's Window mode setting to change it.

## Included runtime features

This fork keeps the underlying Zakuro runtime and focuses it on Mario Kart 7:

- Ahead-of-time code recompilation through 3dsrecomp, with interpreter fallback.
- Keyboard, mouse/touchscreen, and common game-controller input.
- Configurable key and controller mappings.
- 3DS screen layouts, scaling, and graphics settings.
- Audio and per-game settings.
- Local save data stored separately under the Mario Kart 7 application-data directory.

Features inherited from the runtime remain subject to the support and behaviour of this particular game.

## Downloads

- **Windows:** unzip mario-kart-7-windows-x86_64.zip and run mario-kart-7.exe.
- **macOS Apple silicon:** unzip mario-kart-7-macos-arm64.zip and open Mario Kart 7 Recompiled.app.
- **macOS Intel:** unzip mario-kart-7-macos-x86_64.zip and open Mario Kart 7 Recompiled.app.
- **Linux:** use mario-kart-7-linux-x86_64.AppImage, or extract mario-kart-7-linux-x86_64.tar.gz and run ./mario-kart-7.

The macOS app is not notarized. On first launch, macOS may block it; allow it through **System Settings → Privacy & Security → Open Anyway**. The Linux AppImage needs the host system's ALSA sound library.

## Building from source

The project uses the Rust workspace and requires Rust 1.95 or newer.

~~~
cargo build --release --locked -p zakuro
cargo test --release --workspace
~~~

The desktop binary is written to target/release/mario-kart-7 (or .exe on Windows). The macOS package script bundles MoltenVK into the app:

~~~
packaging/macos-app.sh target/release/mario-kart-7 target/bundle-ffmpeg/ffmpeg 1.2.9 mario-kart-7-macos-arm64.zip
~~~
## Version 1.2.9 changes

- Fixes garbled text in CTGP-7 menus. The built-in shared font stand-in now uses the console font's sheet layout: 128×32 sheets with five 24×30 glyph cells per sheet and FINF width 25. CTRPF reads glyph cells directly with integer division and resamples them using FINF's width, so the old 256×256 ten-by-ten layout sheared the glyphs. A regression test checks the CTRPF slot geometry.
- Removes the periodic recheck that stalled the game every 60 frames. The memory system now marks physical pages that hold executable game code and sends writes through writable aliases through the slow path. The runtime rechecks recompiled functions only when game code changes. In a local CTGP-7 run, the first check after launch found 398 functions and the late plugin patches triggered a few checks that settled at 404, with no further periodic checks.
- Fixes CTGP-7 loading through its startup resources. Direct launch now supplies the expected CTGP-7 launch configuration (`config[2]`, revision checksum marker, `config[10]`, and `no_flash`), enables Luma Mode 3 extended memory (80 MiB on Old3DS, 124 MiB on New3DS), implements Luma SVCs 0x7D `QueryProcessMemory` and 0x90 `ConvertVAToPA`, signals the process memory-change event after memory layout changes, returns memory-change event handles for `svcControlProcess` op 2, accepts op 7, and handles the `0x80000000 | PA` physical-memory alias. A 900-frame headless emulator run with a USA dump, matching v1.2 update, and the real CTGP-7 plugin loaded its resources and rendered frames without the SARC error. Real-hardware and gameplay validation remain outstanding.
- Adds optional native compilation for the loaded CTGP-7 3GX plugin: the launcher app can build the plugin library from its decrypted image, caches it beside the game library, and loads it beside the recompiled game code. The Mods window has a **Recompile CTGP-7 plugin for native speed** button, and `recomplauncher.json` accepts an optional complete CTGP-7 folder or ZIP during setup. A 900-frame headless emulator run with a USA dump, matching v1.2 update and the real CTGP-7 plugin completed with native plugin code enabled (about 95% native instructions, down from about 64% interpreted time). Real-hardware and gameplay validation remain outstanding.
- Bumps the Rust workspace to version 1.2.9.

## Version 1.2.8 changes

- Fixes the CTGP-7 startup check that reported `Invalid game .code checksum`. The kernel SVC return ABI now matches libctru: system, process, thread, handle, ID, and list query calls return their values in r1/r2 instead of overwriting the wrapper's saved output pointer. This was verified with new wrapper-style SVC tests, but a full CTGP-7 boot still needs validation on real hardware with the user's own game and update dumps.
- Fixes wheel pedals that rest at either end of the axis: `Auto` now learns the resting value for each pedal axis, and the Invert option flips the raw axis before mapping its range. This targets Moza/wheel pedals that were stuck reversing.
- Applies the Intel Arc Vulkan fixes: end the active rendering pass before replacing surface images, mark native images as sampled, reset cached bindings after a rebind, and enable helper-invocation demotion.
- Adds Windows Switch Pro Controller HID support and centers sticks at their resting position.
- Fits the first window inside the monitor's usable area and wraps the library top bar, so small screens such as 1280×800 can reach the Play button.
- Adds local-only FRD Approach Context commands 0x33–0x35 and local friend-key listing for contexts created by the emulator. These are not compatible with Nintendo's server-side encryption or real consoles, and the Friends server list remains unfinished.
- Adds an **Open SD card folder** button and clearer CTGP-7 installation paths and steps in the Mods window and README.
- Updates the network checklist: SOC commands used by libctru are implemented; remaining work is live Pretendo validation, server-side Friends data, the AC infrastructure-connection probe, and the independent MK7Recomp Network backend.
- Bumps the Rust workspace to version 1.2.8.

## Version 1.2.7 changes

- Adds a Boot9-derived CTRNAND decryption path for Old 3DS-family NAND backups. A `boot9.bin` or `boot9_prot.bin` dump can be placed inside `NAND.zip` or beside a raw NAND image. The importer reads the encrypted OTP and NAND CID from that backup's embedded `essential.exefs`, validates the OTP, derives the console's CTRNAND normal key locally, and decrypts the FAT16 region. It never copies, installs or redistributes the Boot9 dump or derived keys. New 3DS consoles still use the matching `nand.fat16.xorpad`, because their CTRNAND keyY is set by NATIVE_FIRM rather than Boot9.
- Independently verifies the `LocalFriendCodeSeed_B` RSA-2048 PKCS#1 v1.5 SHA-256 signature against Nintendo's public key during NAND inspection. The import result reports and warns when the seed signature cannot be verified instead of presenting that identity as trusted.
- Updates the network documentation and checklist. Live Pretendo NASC/NEX/matchmaking/race validation, server-side Friends friend-list/presence/invitations, Approach Context commands, virtual MAC acceptance, and the independent MK7Recomp Network backend remain unfinished and unvalidated.
- Bumps the Rust workspace to version 1.2.7.

## Version 1.2.6 changes

- Imports the console's real personal Mii from shared-extdata `CFL_DB.dat` during NAND import (CTRNAND, a bundled `CFL_DB.dat` in the ZIP, a sibling file, or an Azahar-style NAND layout). The CFOG header, version, record checksums and invitations checksum are validated before use. This fixes the Mii issue where the selector and FRD only used a synthesized fallback Mii; Azahar/Citra's selector reads `CFL_DB.dat` but its default frontend still returned the standard fallback Mii.
- Loads the imported personal Mii into the Mii selector and FRD `GetMyMii`; FRD `GetMyScreenName` now returns the personal Mii's name. Preserves the real console identity bytes (flags, system ID, Mii ID and MAC) when the Mii is edited, randomized or exported. A virtual-console or blank Mii database is replaced by the imported one; an existing real saved Mii database is kept.
- Replaces the external `curl` helper for UID-HMAC repair and all remaining `http:C` requests with in-process Rustls HTTPS. No host `curl` executable is needed for Pretendo or guest HTTP.
- Automatically repairs Pretendo's legacy UID-HMAC response code 153 once, with a backup of the original Friends account, and retries NASC LOGIN/SVCLOC. UID-HMAC repair is on by default for new installs and RecompLauncher configurations; the online settings text now matches clean-NAND registration and existing-account behavior.
- Updates the network documentation and milestone list with the remaining unfinished Pretendo items (live NASC/NEX validation, friend-list/invitation service, unsupported SOC commands, AC reachability probe, Boot9 auto-decrypt, independent LocalFriendCodeSeed signature check, virtual MAC acceptance, and the MK7Recomp Network backend).
- Bumps the Rust workspace to version 1.2.6.

## Version 1.2.5 changes

- Extracts the console's shared Mii component resource (`CFL_Res.dat`) from title `0004009B/00010202` during NAND import, and accepts user-dumped decrypted `.app`/`.app.romfs` archives in `sysdata` or the Azahar NAND layout. This supplies the console's own Mii geometry and textures instead of relying only on the bundled fallback.
- Stops requiring `romid_hex` for cartridge NASC LOGIN/SVCLOC requests. The optional 17-byte cartridge ROM ID is validated and sent only when explicitly configured, matching Pretendo's current NASC handling.
- Updates the RecompLauncher legacy help text to match automatic Friends-save and Mii extraction, and separates `romid_hex` from the required example configuration.
- Bumps the Rust workspace to version 1.2.5.

## Version 1.2.4 changes

- Fixes Mario Kart 7 cup achievement detection by resolving the active SystemSaveData through the researched GameScene → SystemEngine → SaveDataManager object chain instead of a stale hard-coded save pointer.
- Requires the Grand Prix record's completed bit before awarding gold-cup and three-star achievements, with regression tests for incomplete trophy/rank bytes.
- Adds a 32:9 top-screen output profile alongside the existing 16:9 and 21:9 settings.
- Documents the existing `--data <directory>` option for moving saves and other local game data to another drive.
- Bumps the Rust workspace to version 1.2.4.

## Version 1.2.3 changes

- Fixes RecompLauncher launch metadata across Windows, macOS, Linux AppImage and Linux tarball packages, with the game dump input explicitly identified.
- Adds automated validation of the manifest and extracted platform package contents to CI and release builds.
- Bumps the Rust workspace to version 1.2.3.

## Version 1.2.2 changes

- Decouples host presentation from guest simulation: the 3DS game clock, physics, timers and audio remain at their normal 59.83 FPS while the host can present as quickly as the renderer allows.
- Makes **Unlock frame rate** an uncapped host-presentation option, not an accelerated-emulation option. With VSync off, the F3 HUD can report hundreds or thousands of presents per second on a fast host, regardless of monitor refresh; the panel still scans out at its physical refresh rate.
- Keeps VSync as a separate presentation control. It can be enabled automatically with Unlock frame rate and then switched off separately; disabling it may introduce tearing but no longer speeds up the game.
- Retains supported Vulkan 30->60Hz and 60->120Hz 3D interpolation. 2D elements remain un-interpolated.
- Updates the F3 HUD and copied performance report to show emulated FPS separately from presented FPS.
- Bumps the Rust workspace to version 1.2.2.

## Version 1.2.1 changes

- Adds a separate VSync setting for OpenGL and Vulkan presentation, enabled by default and exposed in RecompLauncher.
- Enabling **Unlock frame rate** automatically enables VSync. With VSync on, guest simulation remains at 59.83 FPS; version 1.2.2 adds intermediate presentation for supported high-refresh displays.
- VSync can still be switched off separately to allow intentionally accelerated, uncapped emulation; audio follows the faster game clock.
- Bumps the Rust workspace to version 1.2.1.

## Version 1.2.0 changes

- Introduced the optional uncapped emulation path and audio-rate following. Version 1.2.1 makes VSync independent and ensures normal game timing while it is enabled.

## Version 1.1.9 changes

- Reduces Kalimari Desert's course-specific train-object search from every frame to a six-frame cadence, avoiding repeated 256-object pointer walks during collision reactions.
- Repairs legacy blank Mii databases by seeding the Settings Mii profile only when no valid Mii record exists; populated Mii databases remain untouched. Incomplete dumped `CFL_Res.dat` files no longer mask the bundled open-source replacement.
- Makes FS:Flush and file close sync host-backed save files, and propagates write failures instead of acknowledging failed writes. This improves the durability path used by time-trial ghost data.
- Bundles a checksum-verified FFmpeg 9.1 executable with Windows, Linux, and macOS packages; MP4 recording no longer requires a separate FFmpeg installation.
- Adds a rolling 120-frame frame-time graph to the F3 performance HUD, with a 16.7 ms target line for diagnosing stutter.
- Reduces per-draw GPU texture bookkeeping overhead by removing heap allocation from texture-range lookup and skipping repeated texture-cache write-range scans when no intervening writes have occurred.
- Bumps the Rust workspace to version 1.1.9.

## Version 1.1.8 changes

- Adds the open-source 3DS Mii component archive fallback and initializes the shared Mii Maker database from the Settings Mii Editor profile when no saved Mii database exists. Existing user databases are preserved.
- Adds a persistent Mii editor with standard 3DS `.mii` import and export, a one-click randomized appearance generator that preserves profile identity, and connects the edited profile to the Mii selector and FRD services.
- Extends the ZIP mod installer to accept standalone `.szs` course files, wrap them into `romfs/Course/`, and safely collapse byte-identical duplicate files.
- Adds a combined in-app Media Gallery for screenshots and MP4 clips, with searchable PNG previews, one-click MP4 playback in the default video player, and confirmation-protected deletion.
- Bumps the Rust workspace to version 1.1.8.

## Version 1.1.7 changes

- Keeps 3GX plugin loading disabled when installing or updating any modpack or CTGP-7 character pack. 3GX remains an explicit manual opt-in under Compatibility settings.
- Adds a GameBanana filter that hides listings explicitly marked CTGP-7/Chpack-specific, plus a visible marker for those listings.
- Adds Enable all / Disable all controls for launcher-managed LayeredFS packages; manually installed content is untouched.
- Replaces the unnecessary multi-game search/favorites controls with persistent Mario Kart 7 playtime, launch-session count and last-played information. Time spent paused or in menus is excluded.
- Adds quick access to MP4 clips and screenshots from the library and recordings window.
- Updates `recomplauncher.json` to the current named `inputs` format, fixes cross-platform app launch targets, and defines the one-time recompilation step.
- Uses RecompLauncher's supplied data directory for saves, settings, compilers and recompiled libraries. The one-time prepare step writes a versioned completion marker.
- Bumps the Rust workspace to version 1.1.7.

## Version 1.1.6 changes

- Shows a desktop achievement-unlocked notification for each newly earned achievement when running without RecompLauncher. Notifications are queued so achievements unlocked together are all shown instead of replacing one another.
- Expands the standalone Achievements window with a completion bar, title/description search, All/Unlocked/Locked filters, Game order/Name/Points sorting, and a copyable progress report.
- Continues to use the shared `recomp-achievements.json` manifest; there is still one 30-achievement catalogue for both launch modes.
- Bumps the Rust workspace to version 1.1.6.

## Version 1.1.5 changes

- Fixes the extdata quota path used by Mario Kart 7 Time Trial ghost storage: CreateExtSaveData now retains its size limit and SMDH icon size, and GetExtDataBlockSize reports total/free 4 KiB blocks with the documented physical-directory allocation model. Existing extdata created by earlier builds receives a conservative migration quota.
- Adds regression coverage for extdata block accounting, including a 0x36C0-byte SMDH icon, the `replay/` directory and a full-size Mario Kart 7 ghost file.
- Persists the same 30 RecompAchievements events locally for normal standalone launches, while continuing to forward events to RecompLauncher when connected.
- Adds an Achievements window to the desktop launcher library and in-game pause menu, using the root `recomp-achievements.json` catalog as the single source of truth.
- Bumps the Rust workspace to version 1.1.5.

For a normal user, the prebuilt packages on the Releases page are the easiest option.

## Mii editor

- Open **Settings → Mii Profile → Edit Mii** to create the console's Mii without importing a NAND.
- Customize identity, gender, birthday, shirt color, height/build, face, hairstyle, eyes, eyebrows, nose, mouth, facial hair, glasses and mole. The profile is saved in `settings.toml`.
- Import/export checksummed 0x60-byte `.mii` records. Damaged or unsupported records are rejected before replacing the current profile. Imported records keep their real console identity bytes when edited or exported.
- Mario Kart 7 receives the Mii through the 3DS Mii selector applet and FRD `GetMyMii`. Changes apply on the next Mii request without restarting the game.
- Importing a NAND backup extracts the console's personal Mii from shared-extdata `CFL_DB.dat` and loads it into the Mii editor, selector and FRD. A `CFL_DB.dat` in the ZIP, beside the NAND, or in an Azahar-style `nand/data` layout is also accepted. The real database is validated before installation, and an existing real saved Mii database is never overwritten.
- The user's own extracted `sysdata/CFL_Res.dat`, or a decrypted Mii `.app`/`.app.romfs` archive, takes priority; importing a NAND with the matching XORpad extracts `CFL_Res.dat` automatically. Otherwise the runtime uses the attributed open-source component archive bundled with this PR.

## Attribution and legal notes

This project is an unofficial, game-specific fork of [fearkov/zakuro](https://github.com/fearkov/zakuro) and uses [fearkov/3dsrecomp](https://github.com/fearkov/3dsrecomp). The original Zakuro project and the existing MIT-licensed portions retain their original notices in [LICENSE-MIT](LICENSE-MIT). The project is now distributed under GPL-3.0-or-later to permit integration of GPL-compatible 3DS runtime components; see [LICENSE](LICENSE).

Mario Kart 7 is a trademark of Nintendo. This project is unofficial and is not affiliated with or endorsed by Nintendo. No game ROM, generated title-specific C code, compiled game library, copyrighted game assets, or other game data is distributed. Users must provide their own lawful game dump and keep the resulting local recompilation on their own device.
