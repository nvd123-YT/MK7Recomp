# Open-source Mii component archive

This file, `mii.app.romfs`, is an open-source replacement for the Nintendo 3DS shared Mii component archive. It contains a RomFS with a non-empty `CFL_Res.dat`, including replacement component geometry and textures used to construct Mii heads.

## Source and attribution

The archive bytes are the `MII_DATA` resource published by the Azahar Emulator project in [externals/open_source_archives/include/mii.app.romfs.h](https://github.com/azahar-emu/azahar/blob/56bf53da3cc991018243fbb22be0dc356333c708/externals/open_source_archives/include/mii.app.romfs.h). That resource is generated from the Mii component data and builder in [B3n30/citra_system_archives](https://github.com/B3n30/citra_system_archives), at source revision `5e6b5df2f58811b75f62a526f6602732e2ad26db`.

The Mii archive builder identifies its code as **GPL-2.0-or-later**. This separate resource is redistributed under the same terms. See [COPYING](COPYING).

This is not Nintendo's original Mii resource data. It is a fallback used only when a user's own extracted `CFL_Res.dat` is unavailable. The user's own resource file takes precedence.
