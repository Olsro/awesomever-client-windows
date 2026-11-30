# Applying the patch by hand (Windows and Linux)

The easiest way to play on awesomever.fr is the installer on
<https://awesomever.fr/join>: it sets up the game, applies the patch and
launches it for you. This page is for players who prefer to patch their own
copy of the game manually with the published BPS patch.

This page applies to the **direct-game** package (schema 5): its BPS is
applied to the game executable on disk. The package currently published by
awesomever.fr is the **memory-launch** package (schema 6): its BPS is
reconstructed and verified only in memory by the launcher, and its
`INSTALL.txt` must be followed instead — do not apply that BPS to a file.

## What this changes on your PC

- With the direct-game package, exactly one file of the game changes:
  `Awesomenauts.exe`. Every other original file and folder stays untouched.
  With the memory-launch package, no game file changes at all.
- The game connects to the community server named in the build and to
  nothing else; the addresses are visible in the package's `manifest.json`.
- Your sign-in is your Steam session. There is no AwesomEver account and no
  password to create. The certificate the server issues is obtained fresh
  from the server when the game starts, and the saved ranking settings are
  stored encrypted for your own Windows user account.
- No companion program, background process or permanent service is
  installed, and no file is added outside the game folder.
- To undo: direct-game, put your copy of the original `Awesomenauts.exe`
  back; memory launch, simply delete the folder.

Terms in bold or in the package files you do not know are defined in the
[glossary](glossary.md).

## What you need

- A Steam account that owns Awesomenauts, with Steam open and signed in.
  There is no separate AwesomEver account.
- A complete copy of the original Windows game (build 3280710). All original
  files must be present: the `Data` folder and the Steam DLLs. The patch does
  not contain or download the game.
- The patch package published by the server (`authenticated.zip`).
- A standard BPS patcher, such as [Flips](https://github.com/Alcaro/Flips)
  (graphical and command-line).

## Steps

1. Make a fresh copy of the whole game folder, outside your Steam library
   (`steamapps`). Steam updates would otherwise overwrite the patched
   executable. Existing installs are never migrated in place.
2. Extract `authenticated.zip`. It contains `Awesomenauts.exe.bps`,
   `INSTALL.txt`, `manifest.json`, `SHA256SUMS` and the third-party notices.
3. Apply the BPS patch to the original executable. With the Flips command
   line:

   ```sh
   flips --apply Awesomenauts.exe.bps Awesomenauts.exe Awesomenauts.exe.new
   ```

   In the Flips window: pick `Awesomenauts.exe.bps`, choose the original
   `Awesomenauts.exe`, and save the result. Then replace the original
   executable with the result and keep a copy of the original.
4. Check the hashes if you want to be sure of each file. The source, patched
   and patch SHA-256 values are listed in `INSTALL.txt`, and `SHA256SUMS`
   covers every file of the package (`sha256sum -c SHA256SUMS`).
5. Launch the patched `Awesomenauts.exe` directly, or make a normal Windows
   shortcut to it with the game folder as the working directory. No command
   window, separate launcher or background companion is needed.

Only `Awesomenauts.exe` changes; keep every other original game file as is.

## Linux

The game runs through Proton. Use the same patched executable as the game
binary of your Proton setup; the Windows memory launcher is not used on Linux.

## Troubleshooting

- **Missing `d3dx9_43.dll` or `D3DCompiler_43.dll`:** run the official
  Microsoft DirectX installer shipped with the game, at
  `Data\DirectXRedist\DXSETUP.exe`, then start the game again. Do not download
  individual DLLs from third-party websites.
- **Wrong executable:** the patch applies only to the Windows build 3280710.
  Check the SHA-256 of your original `Awesomenauts.exe` against the value in
  `INSTALL.txt`; a BPS patcher refuses to apply the patch to any other file.
- **Undo:** restore your copy of the original `Awesomenauts.exe`.
