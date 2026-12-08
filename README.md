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

## Version 1.1.4 changes

- Integrates the official RecompAchievements SDK and the 30-entry event achievement list. The game emits progress events; RecompLauncher retains unlock persistence and account syncing.
- Detects Mario Kart 7 USA 1.2 cup, ghost, battle, track and item events from researched save/race state.
- Supports per-device raw HID button and signed unmapped-axis bindings for wheel controls and hat switches without an SDL mapping, including MOZA R5.
- Makes Auto treat zero and negative drift as pedal rest; bipolar and reverse-polarity axes have explicit selectable modes, alongside per-pedal inversion.
- Bumps the Rust workspace and GameBanana client identity to version 1.1.4.

## Version 1.1.3 changes

- Adds an image-specific Vulkan dependency after PICA shadow-map atomics, ensuring later shader samples, writes and transfers see completed shadow-map data. The dependency is applied to both normal render targets and feedback/twin surfaces.
- Fixes custom-track ZIP imports that contain a raw `Course/` folder instead of a complete LayeredFS root. A single raw course folder is now wrapped as `romfs/Course/`; normal `RomFS`, `RomFS.ext`, and `ExeFS` casing from Windows-created ZIPs is recognized and normalized to runtime-compatible directory names.
- Makes the Mods inventory report managed LayeredFS packages, manually installed title-ID content, and CTGP-7 character packs separately. Unmanaged folders are no longer silently represented as an empty installed-mod list.
- Improves CTGP-7 character-pack readiness. After an explicit character-pack install, 3GX loading is enabled automatically only when the CTGP-7 plugin file is present; otherwise the manager clearly reports the missing plugin. The 3GX option remains off by default on a fresh install.
- Adds regression tests for raw `Course/` imports, case-insensitive LayeredFS directory names, and manual-mod inventory detection.

## Version 1.1.2 changes

- Reworks the in-app GameBanana browser to browse the full Mario Kart 7 mod hub instead of a single skin/character category. It uses GameBanana's v11 API, loads the complete nested category tree, searches the game's catalog, supports category filtering and page navigation with the API-reported page size, and shows thumbnails and category/author details.
- The entire Mods window now has one always-visible vertical scroll bar, keeping local LayeredFS controls, GameBanana browsing and CTGP-7 pack management reachable on shorter displays. Adds a local installed-mod filter and quick actions to clear searches, refresh the catalog and open the GameBanana hub.
- Online GameBanana ZIP submissions are routed by content: archives containing `.chpack` files install into CTGP-7's Characters folder; supported LayeredFS ZIPs install as independently switchable game mods. Installed state persists for both, with Update buttons and regression coverage for installed-state detection. Updating a LayeredFS item replaces its previous managed folder after the new folder is installed.
- RAR/7z and standalone patch uploads remain outside the in-app online installer. ZIPs and direct `.chpack` files are supported; local LayeredFS folder/ZIP imports and local character-pack ZIP imports remain available.


- Fixes the Old 2DS CTRNAND Friends-save import path by checking every bounded MBR partition candidate instead of trusting only a small list of partition-type values, then validating the documented Old/New 3DS FAT16 offsets as a fallback. FAT16 `. ` and `.. ` navigation entries are ignored so they cannot be mistaken for real folders. Adds regression coverage for unusual MBR type bytes, the documented Old 3DS offset, and dot entries.
- Improves the CTGP-7 GameBanana browser with submission thumbnails, a clearer card-based layout, a direct open-in-browser action that works through the Linux desktop opener, and persistent per-submission installed/update status. A submission is shown as installed only while all of its tracked `.chpack` files still exist.

## Version 1.1.1 changes

- Fixes legacy/unfixed Decrypt9 CTRNAND imports that include an MBR before the FAT16 volume. The importer now decrypts from the CTRNAND partition start, detects a supported primary FAT16 partition, bounds reads to that volume, and includes a regression test for an MBR-backed Old 2DS-style image.
- Adds CTGP-7 character-pack management to the in-app Mods window. Browse the public GameBanana CTGP-7 character category (page-by-page, with a local page filter), open a submission, download its newest ZIP or direct `.chpack`, and install/update its packs into the guest Characters folder. Local `.chpack` files and ZIP archives are also supported; installed packs can be listed, opened in Finder/Explorer, and removed without touching saves or LayeredFS mods. Imports and downloads are size/count limited. CTGP-7 and its 3GX plugin must already be installed and enabled; packs take effect after restarting the game.
- Keeps unknown HID buttons filtered before they reach Gilrs, so controllers and wheels with unmapped controls are ignored rather than triggering an unknown-button lookup.
- Adds a PICA D24S8 texture-format correction for Shadow2D/ShadowCube maps (the likely source of the dark Rainbow Road shadows), plus a regression test; translates Linux BTN_LEFT trackpad clicks into egui primary clicks for Steam Deck; and preserves generated C sources plus captures the first compiler diagnostic when recompilation fails. The rendering, Steam Deck, and recompilation changes still need real-user retests. The no-HUD request remains open because hiding Mario Kart 7's own in-race HUD needs a verified game-code patch; the unrelated emulator performance overlay is not the requested HUD.

## Version 1.1.0 changes

- Fixes NAND import for trimmed GodMode9 SysNAND dumps: the NCSD media-capacity field is no longer mistaken for the actual file length when all declared partitions are present. Imports still reject missing/truncated partition data. Raw `nand.bin` imports can use sibling `essential.exefs` and, when present, `nand.fat16.xorpad` to extract the Friends save.
- Initializes the Gilrs controller backend after the application window receives focus, avoiding early Windows Gaming Input setup before a focused window exists and improving Bluetooth/wireless controller discovery.


- Ignores unmapped controller buttons reported as `Unknown`. Wheels and HID devices with extra controls no longer reach gilrs's panic-on-Unknown button lookup.
- Adds eleven RecompLauncher known-good fingerprints (base and revision images) from the [No-Intro decrypted Nintendo 3DS DAT](https://github.com/libretro/libretro-database/blob/master/metadat/no-intro/Nintendo%20-%20Nintendo%203DS.dat) and its [decrypted digital DAT](https://github.com/libretro/libretro-database/blob/master/metadat/no-intro/Nintendo%20-%20Nintendo%203DS%20%28Digital%29.dat), covering all six supported regions: USA, Europe, Japan, Korea, Taiwan, and China. The check is an exact CRC32/size match. CIA/CCI/CXI files without a matching published fingerprint are still checked by the game's own parser and preparation step, but are not labelled as a verified cartridge dump.
- Adds an in-app LayeredFS mod manager: install one mod from a ZIP archive or extracted folder, turn individual packages on/off, and remove packages without touching saves. Multiple enabled packages layer in stable order; the global **Game mods** switch remains the master switch, and 3GX loading stays off by default.
- Keeps the existing save data and configuration paths unchanged.

**Mod installation and switching:** Open Mario Kart 7 Recompiled directly to its game library, choose **Mods** on the Mario Kart 7 row, and use **Install ZIP archive…** or **Install extracted folder…**. The manager accepts one LayeredFS package containing files under `romfs/` or `romfs_ext/`, supported code files such as `exefs/code.bin`, `exefs/code.ips`, `exefs/code.bps`, or `exefs/exheader.bin`, and a raw single `Course/` folder (automatically wrapped as `romfs/Course/`). Common uppercase `RomFS`/`ExeFS` directory names are normalized during import. Each managed package is stored separately under `mods/<title ID>/<mod folder>`; turn it on/off or remove it from that window. Changes apply on the next game start. Manual packages placed directly in the title-ID folder or in unmarked child folders remain active and are identified separately in the inventory, but are not individually switchable or removable here.

The RecompLauncher profile keeps its **Open game mods folder** shortcut. Its current public manifest format does not expose a custom Nintendo 3DS LayeredFS installer or per-mod switches, so the in-app manager is the supported LayeredFS management UI. The separate CTGP-7 character-pack section browses the GameBanana character category and downloads supported ZIP/`.chpack` submissions into `user/sdmc/CTGP-7/MyStuff/Characters/`, alongside local imports. RAR and 7z archives are not supported by the launcher yet. CTGP-7 `.3gx` plugins remain a separate, experimental feature.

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

## Unreleased improvements

- Adds an experimental **legacy Pretendo routing** setting, guest IPv4 TCP/UDP and DNS, an asynchronous HTTP client for NASC-style requests, local FRD login events, and an AC connection probe that signals the guest only after the Pretendo NASC endpoint is reachable. This is not the intended account-only recomp online experience; Pretendo requires real-console signed identity data for emulator use. The separate MK7Recomp Network design and development status are tracked in [docs/mk7recomp-network.md](docs/mk7recomp-network.md).

- **NAND import is a single file-selection workflow, not yet a one-file NAND-only decrypt.** Select one `NAND.zip` containing one `NAND.bin`/SysNAND image with GodMode9's embedded (or separately included) `essential.exefs`, plus the matching `nand.fat16.xorpad` generated on that same 3DS with Decrypt9WIP's **CTRNAND Padgen**. The app validates NCSD and essential-backup structure/hashes, extracts the signed friend-code seed and device records, applies the supplied XORpad to decrypt CTRNAND, finds the Friends system save under the console's ID0, and parses DISA/DPFS/IVFC to install FPAC `account` and FPMD `mydata` locally. It creates `nasc.json` and a persistent virtual network-adapter address automatically. The NAND image is not copied or uploaded; decrypted temporary files are private and removed after import. A plain NAND dump without its matching XORpad still imports device identity only, and the UI reports that partial state. A raw dump alone does not contain the AES keystream needed to decrypt CTRNAND; using Boot9-derived keys instead is a separate path that is not implemented yet. A PNID is optional for most 3DS game servers.

- **UID-HMAC repair is opt-in and off by default.** Enable **Repair UID-HMAC automatically** only when you want the imported PrincipalID and NEX password sent to `https://api.pretendo.cc/v1/repair-uidhmac` over HTTPS. The returned eight-character HMAC is written at the documented account-record offset; the original is preserved as `account.pretendo-backup`. The password is sent to the HTTPS client through stdin and is never written into logs. You can leave the option off to use the HMAC already in your imported record. This endpoint only repairs an existing Pretendo NEX account whose PID and 16-character password already match; it does not create a missing account. The game LOGIN also requires that PID to exist on Pretendo before NASC can issue a token.

- The matching XORpad must come from the same console as the NAND image. The importer recognizes Decrypt9's fixed-offset and legacy unfixed pad sizes, keeps the signed seed and serial unchanged, and never rotates its persistent virtual adapter address during a retry. The virtual MAC/AP data is not the console's physical Wi-Fi MAC, which is stored outside ordinary NAND files; NASC acceptance of this virtual value has not been demonstrated with a real account. The importer checks DISA/DPFS/IVFC hash structure and the FPAC/FPMD record headers before installing the Friends records. This is local extraction only, not a confirmed online login: Pretendo must accept the device data and a real NEX session/matchmaking path must succeed separately. Cartridge dumps additionally need the exact 17-byte ROM ID as 34 hexadecimal digits in `romid_hex`; digital CIA dumps do not. MK7Recomp bundles the shared 3DS ClCertA TLS credential for HTTPS, but that shared credential is not a substitute for the console's signed device identity.

- Adds F4 toggleable fast-forward: switch between normal speed and uncapped emulation without holding Tab or a controller trigger; the existing hold-to-fast-forward controls remain available.

- Adds configurable racing-wheel input for devices exposed by the system through Gilrs: bind steering, accelerator and brake independently (including across separate wheel/pedal devices), select pedal axis range, invert individual axes, and tune steering deadzone. Steering drives the circle pad; accelerator and brake map to A and B. Force feedback is not implemented, and device availability depends on OS/driver enumeration.
- Applies a rescaled radial deadzone to controller sticks, filtering drift while preserving full travel.
- Reduces controller polling overhead by sharing Pro Controller report snapshots instead of cloning their button vectors every frame.
- Buffers input recordings and flushes periodically rather than synchronously flushing after every changed input.
- Improves SDMC compatibility: reports the 1 GiB free-space stub, returns the same unknown-result sentinel for unsupported SDMC format information, propagates SD-root creation failures, and uses the measured SDMC read/open latency model.
- Adds Auto / GPU / CPU Vulkan vertex-shading selection, including per-game overrides, for A/B testing geometry-heavy tracks. Auto retains the existing device heuristic.
- Replaces the F3 FPS-only counter with a copyable performance HUD showing rolling average, p95 and worst frame time, emulation time, GPU-command host time, draw calls and vertices per frame.

## One-NAND online setup and native network development

The desktop importer now contains a local extraction path for a single `NAND.zip`: one NAND image, its embedded/attached `essential.exefs`, and the matching same-console `nand.fat16.xorpad`. It extracts the signed device data and the Friends FPAC/FPMD records into the locations consumed by FRD. A plain NAND image without the matching pad is only a partial identity import. Automatic Boot9-key decryption from a bare NAND image is not implemented, and the new extraction path still needs CI and real-device validation. The Wi-Fi MAC is stored outside ordinary NAND files, so the importer currently creates a stable virtual adapter address; Pretendo acceptance of that value has not been confirmed. The signed friend-code seed and serial are never changed.

Separately, the optional MK7Recomp Network service is planned to provide native account-only matchmaking without requiring Pretendo credentials. Initial per-install identity storage is implemented, but the independent account/NEX/matchmaking service and full two-client race path are not yet available. See [the network architecture and milestone tracker](docs/mk7recomp-network.md).

## Version 1.0.7 changes

- Adds independent audio options to mute music while keeping sound effects, or mute supported embedded BCWAV sound effects while keeping streamed BCSTM music. Both options are off by default.

## Version 1.0.6 changes

- Adds timestamped backups of replaced save-state slots, automatically retaining the newest ten backups per slot.
- Adds one-click restoration of the newest backup; the current running state is backed up first, so restoration can be undone.
- Adds F6/F7 save-slot cycling, F5/F8 quick save/load, F2 mute toggle, and F3 FPS-counter toggle.
- Adds pause-menu shortcuts to browse save files and their recovery backups.

## Version 1.0.5 changes

- Fixes strided GPU texture copies used by in-game display surfaces, resolving the corrupted/misaligned in-game displays seen in affected courses.
- Adds regression coverage for differing source/destination strides and contiguous-to-strided transfers.

## Version 1.0.4 changes

- Routes NCCH ExeFS requests for an installed update to that update's own `.code` content, while NCCH Code continues to expose the runtime-mapped update and modded executable image.

- Returns decompressed executable bytes for NCCH Code archive requests, matching the image mapped into game memory and avoiding checksum mismatches on compressed `.code` files.
- Disables speculative vertex-shading look-ahead by default on macOS, preventing stale prefetches when a draw reads vertex data produced by an earlier GPU draw. Set `ZAKURO_SHADE_AHEAD=1` to opt back in; the Vulkan rasterizer remains enabled.

## Version 1.0.3 changes

- Keeps encrypted or damaged Mario Kart 7 CIA dumps visible in the library with an explanatory warning instead of silently hiding them.

## Version 1.0.2 changes

- Adds RecompLauncher setup and direct game launching on Windows, Linux and macOS, with the manifest shipped in every release package.
- Adds `--game <path>` while keeping positional game paths, plus windowless `--prepare` and borderless `--fullscreen` support.
- Adds launcher-editable graphics, display, emulation and sound settings, with Big Picture mode starting fullscreen.
- Declares game save archives, extra data, system saves, save states, cheats and launcher settings for RecompLauncher backups and cloud saves.
- Uses a lower 2× default 3D rendering resolution to reduce GPU load; higher resolutions remain available.

## Version 1.0.1 changes

- Adds a 3GX startup loader with checked plugin parsing, title and compatibility checks, plugin executable/heap mapping, ARM bootloader handoff, and cleanup when the game exits.
- Implements plg:ldr service commands used by normal plugin loading and discovers Luma and CTGP-7 plugin paths from the emulated SD card.
- Adds GSP framebuffer address translation for the 3GX plugin framebuffer range.
- Adds CSND PCM8, PCM16, and IMA-ADPCM playback, command-list handling, and service-session resource cleanup.
- Preserves compatibility with 1.0.0 save-state data.
- CTGP-7 support is experimental and may or may not work. PSG/noise synthesis, CSND capture DMA, and external SetLoadExeParam injection are not implemented; the loader currently requires an embedded executable-check function.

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

The CTGP-7 plugin has not yet been run end-to-end in this build. Its launcher flow, plugin dependencies, sound behavior, and gameplay still need validation against the real CTGP-7 plugin and matching v1.2 update on macOS.

## Input recording and replay

- Press **F12** while a game is running to restart it and begin recording input from frame zero. Press F12 again to stop and flush the recording.
- The pause menu has the same **Restart & record**, **Stop recording**, **Play recording**, and **Open recordings** controls. The library toolbar also opens the recordings browser, which can search and replay saved sessions.
- Recordings are stored as `.zkr` files in the application's `replays` data folder. They contain input changes and the emulated start clock, not the game ROM or copyrighted game data.
- Playback restarts the currently loaded ROM and restores the recorded clock before replaying input. Use the same game dump, region, update, and relevant mods/settings that were active when recording; the recording file does not bundle those assets.
- Existing `ZAKURO_RECORD` and `ZAKURO_REPLAY` environment-variable workflows remain supported for automated capture and playback.

## Gameplay clips and screenshots

- Press **Ctrl+F12** (or **Command+F12** on macOS) to start an MP4 gameplay clip; press it again to stop and encode the clip. The pause menu has matching Record MP4 / Stop MP4 clip controls.
- Clips combine both emulator screens into one upright video at 60 FPS and include the game's stereo audio, captured directly from the emulated audio stream. The recording does not include the desktop, window borders, or menu overlay.
- MP4 encoding requires **FFmpeg** with the H.264 encoder available. The app checks for FFmpeg before it starts recording. Put `ffmpeg` on PATH or set `ZAKURO_FFMPEG` to the executable path. Frames are kept as temporary lossless PNGs and audio as a WAV until the clip is finalized, so allow enough free disk space for long sessions.
- Final MP4 clips are saved under the application's `clips` data folder, accessible from the pause menu. Temporary source frames are removed after a successful encode; if encoding fails, the source files are kept so the clip can be recovered manually.
- Press **Ctrl+F11** (or **Command+F11** on macOS) to save a combined two-screen PNG screenshot. Screenshots are stored in the application's `screenshots` folder. The pause menu also has a Screenshot button.
- MP4 capture is separate from the deterministic F12 input recorder: video clips preserve what was rendered and heard, while `.zkr` recordings preserve input for replay.

## Playing

1. Download the package for your operating system from [Releases](https://github.com/nvd123-YT/MK7Recomp/releases).
2. Extract the download and start Mario Kart 7 Recompiled.
3. Choose the folder containing your decrypted Mario Kart 7 dump. RecompLauncher can instead set up from the dump file directly.
4. Select the game and press **Recompile**. The ARM code is recompiled locally on your computer. This is a one-time step for each game dump/build; recompile again when the runtime reports the installed code is outdated.
5. Start the game. The application uses the local recompiled code where available and falls back to its interpreter for code that is not covered.

The title-specific recompiled output stays on the user's computer. It is not included in this repository, CI artifacts, or GitHub Releases.

3GX plugin loading (including CTGP-7) is **disabled by default** in the runtime and RecompLauncher settings. Installing a CTGP-7 character pack explicitly opts in automatically only when `CTGP-7.3gx` is present; otherwise the Mods window reports that the plugin/resources are missing. You can also enable it manually in Settings. CTGP-7 remains experimental and has not been validated end-to-end in this runtime.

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
packaging/macos-app.sh target/release/mario-kart-7 1.1.1 mario-kart-7-macos-arm64.zip
~~~

For a normal user, the prebuilt packages on the Releases page are the easiest option.

## GitHub Actions and releases

- **CI** runs on pushes and pull requests. It builds and tests the Rust workspace on Windows, macOS, and Linux. It also keeps a Windows executable as a temporary Actions artifact. Main-branch pushes run this CI without launching duplicate package builds.
- **macOS Test Build** runs for pull requests or when started manually from Actions. The normal CI matrix already builds and tests the macOS target on main pushes.
- **Release** is manual-only. Run **Actions → Mario Kart 7 Recompiled Release**, enter the release tag (for example `v1.1.4`), leave `build_ref` as `main`, and set `publish` to `true` to build all four desktop packages and publish the GitHub Release. Main pushes and tag creation do not start release builds automatically.
- For a non-publishing branch test, enter the branch name (such as `main`) in `tag` and set `publish` to `false`.

### Creating version 1.1.4 on GitHub

1. Open the repository and select **Releases → Draft a new release**.
2. In **Choose a tag**, type `v1.1.4`, then select **Create new tag: v1.1.4**.
3. Set **Target** to `main` so the release tag points to the current 1.1.4 implementation.
4. Select **Save draft** to create the tag. Creating the tag does not start the release workflow. Open **Actions → Mario Kart 7 Recompiled Release**, choose **Run workflow** on `main`, enter the release tag (`v1.1.4`), leave `build_ref` as `main`, and set `publish` to `true`. The workflow builds all four packages from `main`, moves the tag to that exact tested commit, and publishes the GitHub Release after every build succeeds.

The Rust workspace version is `1.1.4`. The matching release tag is `v1.1.4`; leave all previous version tags unchanged.

## Attribution and legal notes

This project is an unofficial, game-specific fork of [fearkov/zakuro](https://github.com/fearkov/zakuro) and uses [fearkov/3dsrecomp](https://github.com/fearkov/3dsrecomp). The original Zakuro project and the existing MIT-licensed portions retain their original notices in [LICENSE-MIT](LICENSE-MIT). The project is now distributed under GPL-3.0-or-later to permit integration of GPL-compatible 3DS runtime components; see [LICENSE](LICENSE).

Mario Kart 7 is a trademark of Nintendo. This project is unofficial and is not affiliated with or endorsed by Nintendo. No game ROM, generated title-specific C code, compiled game library, copyrighted game assets, or other game data is distributed. Users must provide their own lawful game dump and keep the resulting local recompilation on their own device.
