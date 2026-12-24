# MK7Recomp Network: account-only online design

Status: first-time Pretendo Friends/NEX account bootstrap, game-side NASC login plumbing, shared-extdata personal Mii import, in-process HTTPS, Old 3DS Boot9-derived CTRNAND decryption, and independent `LocalFriendCodeSeed_B` RSA signature verification are implemented locally. Clean-NAND registration against the live service, real Pretendo game authentication, matchmaking, server-side Friends data, and an actual two-client race are not yet validated. There is no MK7Recomp-hosted NEX service, and online races are not currently confirmed playable.

## Product requirement

A player who has supplied a legitimate Mario Kart 7 game dump should be able to:

1. Optionally import **one NAND backup** from their own 3DS in the RecompLauncher setup flow.
2. Have MK7Recomp automatically extract the signed device seed, serial/model data, and Friends system-save records it needs. No separate file selection or hand-written JSON.
3. Optionally link a Pretendo Network ID where a game feature actually needs one. Most 3DS game servers do not require a PNID.
4. Launch the game and use its normal online menus.

The approved user-facing requirement is one NAND backup, not an entire manually reconstructed 3DS installation. The application must not ask the player to separately locate LocalFriendCodeSeed_B, SecureInfo_A, Friends account/mydata files, serial number, MAC address, BSSID, AP slot, or nasc.json.

The NAND import is optional for offline play and only used when the player enables legacy Pretendo connectivity. The device identity must be the user's own signed seed and matching serial from the same backup. A per-install virtual network-adapter address may be generated and persisted where needed; it must never replace or modify the signed seed or serial. It must not be rotated to evade a ban.

A PNID is not a prerequisite for most 3DS game servers; the game-facing NEX account is separate. The importer preserves an existing Friends/NEX account when present. For a clean or unregistered NAND, FRD `Login` now performs Pretendo's Friends-system NASC initial-registration request (`gameid=00003200`, title `0004013000003202`, generated 16-character password, and no `userid`/`uidhmac`), then uses the returned NEX token to log in to the Friends service as its public guest account and call `AccountManagement::NintendoCreateAccount`. That RPC supplies the server-assigned PID and eight-character PID-HMAC. The emulator derives the matching local friend code and writes a normal `FPAC` record; it refuses to replace a non-empty existing account. This bootstrap is now implemented, but a live clean-NAND signup has not yet been confirmed end-to-end. The later game-level `RequestGameAuthentication` continues to use the actual MK7 title ID and the newly stored PID/HMAC. The UID-HMAC repair endpoint only repairs an existing account; it is on by default for new installs, runs before login when an account exists, and also runs automatically once if NASC returns legacy code 153. A clean NAND with no account skips repair and registers normally.

## Two separate network ecosystems

### Pretendo

Pretendo remains a distinct provider. Its published policy says that emulator users still need relevant data from their own real 3DS. The current NASC implementation validates the signed LocalFriendCodeSeed and checks the supplied serial and MAC format/OUI. Pretendo binds the device record to the seed hash and serial; a PNID is not required for most 3DS game servers.

MK7Recomp must extract the real signed seed and matching serial from the player's one NAND backup. It must not fabricate or rewrite the Nintendo-signed seed or substitute a random serial. The real Wi-Fi MAC is a separate value read from the 3DS Wi-Fi card's EEPROM rather than an ordinary CTRNAND file. The current public Pretendo NASC middleware validates the request MAC against its Nintendo OUI allowlist. For an existing device record it looks up the signed FCD-certificate hash and checks the serial; it does not compare the incoming MAC hash to the stored MAC hash. If no device record exists, it stores the request MAC hash when creating one. The importer therefore supplies a stable virtual adapter MAC with an allowed Nintendo OUI and uses that same value for NASC and guest SOCU; the user is not asked to find or type the Wi-Fi EEPROM MAC. This matches the published validator's current logic, but still requires a real NASC acceptance test.

References:
- https://pretendo.network/ (FAQ: emulator and real-console requirements)
- https://github.com/PretendoNetwork/website/issues/317 (Pretendo developer explanation)
- https://github.com/PretendoNetwork/account/blob/main/src/middleware/nasc.ts (NASC validation)
- https://github.com/PretendoNetwork/mario-kart-7 (public MK7 authentication and secure server)

### One-archive NAND import

The desktop build has an **Import NAND…** action. Choose one \`NAND.zip\` containing exactly one recognized NAND image (\`NAND.bin\`, \`SysNAND.bin\`, \`EmuNAND.bin\`, or \`NANDmin.bin\`) and either the matching \`nand.fat16.xorpad\` or, for an Old 3DS-family console, the user's own \`boot9.bin\`/\`boot9_prot.bin\`. The GodMode9 \`essential.exefs\` may be embedded in the NAND image or included as a separate ZIP entry.

The XORpad is a console-specific decryption stream and is not part of an ordinary raw NAND dump. Decrypt9WIP documents **CTRNAND Padgen** as the on-console operation for generating it from the same 3DS whose NAND was dumped. The importer supports the fixed-offset pad sizes and the legacy unfixed pad sizes. For a raw Old 3DS NAND, a sibling \`boot9.bin\`/\`boot9_prot.bin\` is also detected; the importer derives the CTRNAND key from that Boot9 dump and the backup's own OTP and NAND CID, validates the OTP magic and SHA-256 hash, and decrypts the FAT16 region directly. Boot9 files and derived keys are never copied into application data or distributed. New 3DS consoles still require the matching XORpad because their CTRNAND keyY is set by NATIVE_FIRM rather than Boot9.

The importer now performs these local steps:

- Validates the NAND NCSD header, partition table, declared image size, presence of FIRM, embedded essential backup layout, and its SHA-256 digests.
- Extracts \`LocalFriendCodeSeed_B\`, \`SecureInfo_A\`, \`movable.sed\`, NAND CID, and OTP into the private application data folder.
- Applies the supplied CTRNAND XORpad to produce a temporary FAT16 image, discovers \`/data/<ID0>/sysdata/00010032/00000000\`, and extracts the Friends system-save DISA archive.
- Validates the DISA partition table, DPFS/IVFC hash hierarchy, SAVE filesystem, and the `FPAC` account / `FPMD` mydata records before installing them into the same local paths read by FRD.
- Locates the shared Mii component title `/title/0004009b/00010202/content/00000000.app` on the same decrypted CTRNAND, decodes its `CFL_Res.dat` RomFS resource, and installs it as `sysdata/CFL_Res.dat`. A missing or damaged Mii title is logged and does not block identity or Friends-save import.
- Locates `/data/<ID0>/extdata/00048000/f000000b/user/CFL_DB.dat` on the decrypted CTRNAND, validates its CFOG header, version, main CRC-16 and CFRA invitations CRC-16, and installs it as `user/extdata/shared/00000000F000000B/CFL_DB.dat`. The first saved Mii in that database is the console's personal Mii. A `CFL_DB.dat` supplied directly in the ZIP, beside a raw NAND, or in an Azahar-style `nand/data/<ID0>/extdata/00048000/f000000b/user/CFL_DB.dat` layout is also accepted. The personal Mii is loaded into the Mii editor, Mii selector and FRD `GetMyMii`; FRD `GetMyScreenName` returns the personal Mii's name, and editing keeps the real console identity bytes. A virtual-console or blank database is replaced, while an existing real saved Mii database is kept.
- Creates \`nasc.json\` and a persistent per-install virtual network-adapter address. Retrying an import with the missing XORpad can add Friends records without overwriting a different console's existing signed identity or rotating the generated adapter address.

The selected archive is read in place. The multi-gigabyte NAND is not copied to application storage or uploaded. The extracted XORpad and decrypted FAT16 image are held in owner-private temporary files and removed after the import attempt. A raw NAND image or ZIP without the matching XORpad can still import the embedded device identity and an optional bundled/sibling `CFL_DB.dat`, but it cannot complete Friends account or `CFL_Res.dat` extraction; the UI reports that as a partial import.

**Local NAND extraction is implemented, but this is not a claim that online races now work.** The importer validates NAND structure, SHA-256 integrity, and the RSA-2048 PKCS#1 v1.5 SHA-256 signature on \`LocalFriendCodeSeed_B\` against Nintendo's public key. A seed whose signature does not verify is reported as unverified in the import result and log warning, and should not be treated as a trusted console identity. Pretendo still performs its own signed-certificate checks during NASC login. A virtual MAC accepted by the protocol, imported account credentials, and a valid `UID-HMAC` still need to pass the real server's checks. Cartridge NASC omits the `romid` field unless `romid_hex` is explicitly configured; Pretendo's current NASC middleware ignores that field, while older Nintendo NASC endpoints required it.

The local NEX mock test's `AccountExtraInfo` parser has also been corrected to consume the outer holder length and inner Buffer length exactly once each; this is test-harness validation, not proof of live Pretendo matchmaking. The NEX test now models a reciprocal PIA exchange with distinct host/joiner PIDs, CIDs, and RVCIDs, and routes each probe to the peer RVCID. The AutoMatchmake helper now sends the complete open public `MatchmakeSession` structure required by Pretendo's NEX 2.4.3 handler and validates that same response structure. The mock PIA NAT peer now routes a joining client's outbound probe by the host RVCID, then replies from the host PID to the client PID and targets the client's RVCID. The regression fixture uses distinct peer CID=88 and RVCID=77 so the traversal-result report must carry CID rather than RVCID.

**Runtime topology and current limits:** the game's NEX/PIA requests run in guest code over the emulated SOC IPv4 TCP/UDP bridge; the host-side `nex_session.rs` client is a protocol test harness, not the game's live NEX client. Guest FRD drives NASC LOGIN/SVCLOC through the imported device/account records. Pretendo routing is opt-in and defaults to Off in Settings. The Friends service's public friend-list/invitation operations remain server-backed work, while FRD Approach Context commands 0x33–0x35 and a local friend-key list are implemented only for contexts made by this emulator; they are not Nintendo-compatible encryption and do not contact a friends server. This provides experimental packet routing, not confirmed matchmaking or races. The guest DNS bridge now formats SOCU's `HostByNameData` buffer with Citra's 16-bit address-family/address-length/count/alias-count fields, 24 sixteen-byte IPv4 rows, and the hostname/address offsets used by libctru. A regression test checks that libctru's 32-bit read at offset `+4` still decodes the same count because the alias-count halfword is zero.

**PIA protocol-layer status:** the code now includes legacy PIA 3.3–3.10 Station datagram, StationLocation, StationConnectionInfo, both v2/v3 connection-request variants, connection responses, PlayerInfo and ACK codecs, alongside the NAT probe codec and local two-peer UDP tests. These are local wire-format/transport tests only; they do not authenticate to Pretendo or demonstrate a real MK7 room or race.

The NASC HTTP client follows the documented LOGIN/SVCLOC form fields, custom-base64 encoding, production endpoint, client certificate, and duplicated `Content-Type` header. The separate NEX TicketGranting LoginEx username is the decimal PrincipalID expected by Pretendo's MK7 account lookup; UID-HMAC is supplied to NASC and is not used as the LoginEx username. NASC, the guest's general-purpose `http:C` service (with or without the ClCertA client certificate), and the UID-HMAC repair helper all use in-process Rustls HTTP/1.1. No host `curl` executable is needed, and the ClCertA PEM identity is built in memory, avoiding the Windows Schannel split-DER problem. UID-HMAC repair uses HTTPS POST to `api.pretendo.cc/v1/repair-uidhmac`; NASC return code 153 (legacy UID-HMAC) triggers one automatic repair with a backup of the original Friends account and a retry, and the pre-login repair option is on by default for new installs. This still requires real-server validation. The NAND import tests verify that its stable virtual MAC/BSSID uses one of the eight Nintendo OUIs accepted by the current Pretendo NASC validator.

The remaining end-to-end online work is after the local import:

1. Confirm the NASC request and response handling against Pretendo with an imported real console record.
2. Complete FRD login and NEX authentication, including the title's actual \`SVCLOC\` service discovery behavior.
3. Complete secure-server connection, PRUDP sessions, matchmaking, VS/battle room creation and joining, peer connectivity/NAT traversal, and real gameplay packet flow.
4. Verify two independent clients can enter the same race, finish it, and leave cleanly. A successful HTTP probe or authenticated account alone is not a race test.

## Pretendo runtime diagnostics

With Pretendo selected, FRD records the RequestGameAuthentication title/server/media-type handoff, the NASC LOGIN/SVCLOC return code and HTTP status, and the game endpoint returned by NASC. Authentication and service tokens are never written to the log.

The SOC UDP bridge records at most twelve outbound and twelve inbound UDP packet-header summaries per guest socket. For PRUDP these summaries identify SYN, CONNECT, DATA, or DISCONNECT packets, stream/virtual ports, session and packet IDs, and datagram length. For other UDP traffic they only say that the datagram is not PRUDP. Payloads, packet signatures, passwords, device certificates, PrincipalIDs, UID-HMACs, and tokens are not logged.

Use the sequence in the log to isolate the failing layer:

- No RequestGameAuthentication entry: the game did not reach FRD's game-auth request.
- NASC LOGIN rejected or could not start: inspect the reported return code or local validation error before investigating NEX.
- NASC LOGIN accepted but no UDP packets follow: the guest did not begin the returned NEX endpoint connection.
- Outbound SYN with no inbound SYN acknowledgement: investigate endpoint reachability, host networking, or the transport.
- SYN/CONNECT succeeds but DATA exchanges stop: investigate NEX authentication/RMC.
- Authentication progresses but room search/join or peer probes fail: investigate secure-session, matchmaking, NAT, and PIA separately.

For a support report, share only the relevant sanitized zakuro.log section around RequestGameAuthentication, NASC LOGIN/SVCLOC, and the PRUDP packet summaries. Never share the NAND, Friends account file, LocalFriendCodeSeed_B, passwords, HMACs, or token values.

The importer must never upload the raw NAND or system saves to a server. Extraction stays local. Only the protocol fields needed for a connection are sent to Pretendo over HTTPS, as the original service protocol requires.

References for the NAND preparation flow:
- [GodMode9 NAND handling and embedded essential backups](https://github.com/d0k3/GodMode9)
- [Decrypt9WIP CTRNAND Padgen](https://github.com/d0k3/Decrypt9WIP)
- [3DSFAT16tool NAND/XORpad format and offsets](https://github.com/d0k3/3DSFAT16tool)
- [3DS DISA/DIFF and save filesystem format](https://github.com/wwylele/3ds-save-tool)
## MK7Recomp Network

This is a separate, explicitly branded service with its own account, identity, and game-server backend. It must use its own hostnames and must never present its credentials as Pretendo or Nintendo credentials.

The client-side identity groundwork is in `crates/zakuro-core/src/network_identity.rs`:

- A random 128-bit installation ID and 256-bit installation secret are created on first use.
- The identity persists under `network/mk7recomp/identity.json` inside the application's data directory.
- On Unix, the identity directory is owner-only (0700) and the identity file is owner-read/write (0600).
- Existing malformed identity files fail closed and are not silently replaced.
- Debug output redacts the secret.
- These values are only for an MK7Recomp-owned service. They are not console credentials and are never valid for Pretendo NASC.

## Proposed online bootstrap contract

This contract is a design proposal, not an existing public API. Do not hard-code an endpoint until the service is deployed and its API is implemented.

1. The client establishes authenticated TLS with the configured MK7Recomp Network service.
2. It proves possession of its installation secret using a challenge-response exchange. The secret itself must not be sent as a bearer token in a URL or logged.
3. The service returns a stable MK7Recomp player principal and a short-lived session token.
4. The service provisions a game-specific NEX account for that principal and returns only the game credentials required by the MK7Recomp NEX client.
5. The game-facing FRD layer consumes this service-issued identity locally; it does not make an ordinary Pretendo NASC login with fabricated console information.
6. Optional account linking is handled by the MK7Recomp account service. It is used for recovery and cross-device continuity, not as a prerequisite to play.

The service must not derive identity from public hardware attributes such as a MAC address or serial number. It should store a separate stable record for each installation. If the player links multiple installations to one account, the service can associate them without making them share a device identity.

## Server architecture

A complete race requires more than an account endpoint. The planned service components are:

- **Identity and account API:** challenge-response authentication, anonymous account creation, optional account linking, session issuance, and per-installation principals.
- **NEX 2 / PRUDP v0-v1 services:** authentication and secure endpoints compatible with Mario Kart 7's actual protocol and service methods.
- **Mario Kart 7 game services:** matchmaking, VS rooms, battle rooms, friend joins, communities/rankings where supported, and ghost data as implementation permits.
- **Connectivity:** NAT discovery, peer traversal, and a relay fallback for restrictive networks. A player must not be told a race is joinable until a real session can be established.
- **Operations and moderation:** per-account and per-installation rate limits, abuse reports, ban appeals, service health, and privacy-conscious logs.

Pretendo's public Mario Kart 7 server is a useful protocol reference and is AGPL-3.0. Any code reuse or modification must preserve the applicable license and notices. Its server expects its account service's NEX data and is not, by itself, a turnkey account-only service for this recomp. Review upstream code and configuration before integrating it.

## Identity, privacy, and enforcement

- An installation identity is generated automatically and persists across normal application updates.
- A reinstall or moving data to another computer may create a new installation unless the user uses the optional account recovery flow.
- Do not include the secret in logs, crash reports, screenshots, diagnostics, or analytics.
- Do not transmit the identity to Pretendo, Nintendo, or unrelated services.
- Do not create rotating identities, auto-reset identities after bans, or market the identity system as a ban bypass. Enforcement belongs to the independent service and must be scoped to the responsible account/installation with an appeal path.
- The server must have abuse controls from its first public test; account-only onboarding must not mean anonymous, unmoderated access.

## Delivery milestones

- [x] Add secure, persistent per-install identity storage in the runtime.
- [x] Cover stable reload, independent installs, corrupt-file handling, redacted diagnostics, and Unix file permissions with unit tests.
- [x] Add a single-selection NAND ZIP import flow, validate NCSD and GodMode9 essential.exefs structure/hashes, and extract LocalFriendCodeSeed_B, SecureInfo, movable.sed, NAND CID and OTP.
- [x] Implement CTRNAND FAT16 decryption using the matching console's Decrypt9 fixed-offset or unfixed `nand.fat16.xorpad` included in the same ZIP.
- [x] Locate the Friends system-save DISA file under `/data/<ID0>/sysdata/00010032/00000000`, parse DPFS/IVFC and the SAVE filesystem, and install the validated FPAC `account` and FPMD `mydata` records into the paths consumed by FRD.
- [x] Locate `/title/0004009b/00010202/content/00000000.app` on the same decrypted CTRNAND, extract its `CFL_Res.dat` component resource during import, and add synthetic NCCH/RomFS/FAT16 tests. Real-console Mii rendering validation is still pending.
- [x] Locate and validate shared-extdata `CFL_DB.dat`, import its personal Mii into the Mii selector and FRD, preserve real console identity bytes on edits, and accept direct ZIP/sibling/Azahar-layout databases. Real-console Mii rendering validation is still pending.
- [x] Add synthetic tests for XOR decryption, FAT16 path discovery and end-to-end DISA/Friends record extraction. CI and real-console validation are still pending; a green build and a successful import from an actual NAND have not yet been observed.
- [x] Implement legacy PIA 3.3–3.10 Station/NAT packet codecs (including v2/v3 request formats) and local protocol/UDP tests; this does not count as a live Pretendo matchmaking or race test.
- [x] Add an automatic Old 3DS Boot9-derived CTRNAND decrypt path so a bare NAND dump with embedded essentials can be imported without a separately generated XORpad. A user-supplied `boot9.bin`/`boot9_prot.bin` is auto-detected in the ZIP or beside a raw NAND; no copyrighted firmware keys or Boot9 files are redistributed. New 3DS consoles still require the matching XORpad because their CTRNAND keyY comes from NATIVE_FIRM. Real-console Boot9 import validation is still pending.
- [x] Independently verify the LocalFriendCodeSeed_B signature against the Nintendo public key before presenting the extracted identity as trusted; the import result reports a warning when verification fails. Real-console validation with an actual signed seed is still pending.
- [ ] Confirm that Pretendo accepts the generated stable virtual adapter MAC; the real 3DS Wi-Fi MAC is not present in the ordinary NAND image.
- [ ] Validate NASC LOGIN and SVCLOC with a real imported device record, including UID-HMAC requirements and optional cartridge ROM ID handling.
- [ ] Complete the end-to-end NEX secure-server session, matchmaking, room creation/join, NAT/peer path, and two-client race validation.
- [x] Preserve existing local Friends/NEX accounts and implement clean-NAND account creation through Pretendo's Friends NASC and guest NEX registration protocol.
- [ ] Implement the server-side Friends friend-list, presence and invitation operations; the current FRD friend list and invitations remain local-only. FRD friend-code conversion/validation and empty-list comment/unscramble calls are implemented locally.
- [x] Implement local-only FRD Approach Context commands 0x33–0x35 (self context, local friend add, decrypt) and local friend-key listing, with unit tests. These use an emulator-local marker instead of Nintendo's server-side encryption, are not interoperable with real consoles, and do not replace server-side Friends data.
- [x] Implement SOC socket-service commands used by libctru (0x0001–0x001A, 0x0020, 0x0021, 0x0023). The remaining 0x001B–0x001F ICMP/resolver-info commands are unsupported, as they are in Azahar.
- [ ] Replace the AC service's TCP reachability probe with full infrastructure-connection behavior if titles require it.
- [ ] Validate the in-process Rustls NASC, `http:C`, and UID-HMAC repair paths against the live Pretendo service on Windows, macOS and Linux.
- [ ] Add an opt-in MK7Recomp Network provider and launcher setup flow, then implement and deploy its independent account/NEX/game-server backend.
- [ ] Implement the identity challenge/response and account bootstrap service.
- [ ] Implement or integrate an independently hosted MK7 NEX authentication and secure server.
- [ ] Connect the game's FRD/NEX login path to the new provider without manual Friends-save import.
- [ ] Complete race-path diagnostics for authentication, room creation, matchmaking, NAT, and peer connectivity.
- [ ] Run two independent recomp clients through a complete VS race, then test battle rooms, disconnect/reconnect, and persistence.
- [ ] Deploy and operate a stable public service, with monitoring, moderation, and a published privacy policy.

Until the final two-client race test passes, the service must be labelled **experimental / not yet playable online**. A successful TCP connection or NEX login alone is not proof that race matchmaking works.
