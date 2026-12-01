# Achievement Eligible

Standalone [TesmioLoader](https://github.com/MaxLegend/TesmioLoader) plugin for
**Workers & Resources: Soviet Republic 1.2.0.9**.

Keeps Steam achievements **eligible and unlockable** when a save was flagged
ineligible. Shows a green **Eligible for achievements** notice. Nothing is
written to the save; you still earn each achievement yourself.

This is its **own mod**, not a republish of the Steam Workshop item
[Achievement Unlocker (TesmioLoader Mod)](https://steamcommunity.com/sharedfiles/filedetails/?id=3814944519)
by oimicum (that build targets WRSR 1.1.1.9 and breaks on 1.2.0.9). Derived under
GPL-3.0 — see `NOTICE.txt` and `LICENSE`.

## Requirements

- WRSR **1.2.0.9** (64-bit `SOVIET64.exe`, PE timestamp `0x6B05A574`)
- TesmioLoader **0.4.6** (API 4)

## Install

1. Install TesmioLoader and launch through `tesmiolauncher.exe` at least once.
2. Copy `achieve_eligible.dll` and `achieve_eligible.ini` into:

   ```text
   <tesmioloader>\plugins\
   ```

   A prebuilt DLL is in the repo root and in `dist/`.
3. In `tesmioloader.ini` under `[plugins]`, ensure:

   ```ini
   achieve_eligible=1
   ```

   If you still subscribe to Workshop Achievement Unlocker, set `achieve=0` so
   the broken 1.1.1.9 plugin is not loaded at the same time.
4. Launch via `tesmiolauncher.exe`.

**Uninstall:** delete the two `achieve_eligible.*` files from `plugins\`.

## Settings (`achieve_eligible.ini`)

| Key | Default | Meaning |
|---|---|---|
| `enabled` | 1 | 0 unloads without patching |
| `force_push` | 1 | ensure an earned achievement is pushed to Steam |
| `clear_flags` | 1 | clear eligibility flags once at startup |
| `relabel` | 1 | green "Eligible" notice |
| `log_unlock` | 1 | log unlock decisions to `tesmioloader.log` |
| `probe` | 0 | log bytes at each patch site (after a game update) |

INI must be UTF-8 **without BOM**.

## Verify

In `tesmioloader.log`:

```text
plugin   achieve_eligible 1.0.1
achieve_eligible  ... gate removed
achieve_eligible  Unlock hooked
achieve_eligible  active v1.0.1
```

## Build

Visual Studio 2022 Build Tools (MSVC x64):

```bat
build.bat
```

Produces `achieve_eligible.dll` next to the sources (`/MT`, API 4).

## How it works

On WRSR 1.2.0.9 the plugin:

- NOPs five verified eligibility gate branches
- clears the two eligibility flag bytes at startup
- inline-hooks `SOVIET_AchievementControl::Unlock` so Steam push is not gated by the push byte when Steam is present
- patches the eligibility notice colour/caption immediates

Every site is checked byte-for-byte before writing. A game update makes patches
refuse instead of corrupting the process (PE timestamp / SizeOfImage gate too).

## License

GPL-3.0. Not affiliated with Tesmio, oimicum, or 3Division. No warranty; back up
saves before experimenting with anything that touches game memory.
