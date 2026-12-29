# `chromium_core` — Chromium 158 Antidetect Core, Patches & Cloud Build

> License: **BSD-3-Clause** (zero AGPL dependencies).
> Host policy: Never clone full Chromium source (`~120 GiB`) onto low-disk workstations; develop & unit-test locally (`< 50 MB`) and build Release binaries in GitHub Actions (`macos-15-intel`).

## Directory Structure

```text
chromium_core/
├── native/                     # Standalone C++17 core (PRNG, Schema v2 JSON config, Canvas/Audio/Rects noise)
├── patches/
│   ├── series                  # Ordered Chromium 158 patch manifest (000..080)
│   └── 000..080-*.patch        # 10 single-responsibility BSD-3-Clause unified diffs
├── config/
│   ├── args.macos_x64.gn       # macOS Intel x86_64 Release GN args (proprietary_codecs + Chrome ffmpeg)
│   └── args.linux_x64.gn       # Linux x86_64 Release GN args
├── scripts/
│   ├── apply_patches.py        # Patch series validator, git-apply dry-run, applier with rollback
│   └── verify_chromium_binary.py  # 14-point fingerprint & runtime compatibility harness
└── ci/
    └── build-macos-x64.yml     # GitHub Actions cloud build pipeline (macos-15-intel)
```

## Local Verification Commands

Run all commands from the repository root (`<repo-root>`):

1. **Compile & test standalone C++17 core (`clang++ -std=c++17 -O2 -Wall -Wextra -Werror`)**:
   ```bash
   make -C chromium_core/native clean && make -C chromium_core/native test
   ```

2. **Validate `series` integrity & unified diff hunk counts**:
   ```bash
   python3 chromium_core/scripts/apply_patches.py --verify-series --json
   ```

3. **Run 14-point verification harness offline self-test**:
   ```bash
   PYTHONPATH=. python3 -W error::RuntimeWarning -m chromium_core.scripts.verify_chromium_binary --self-test --json
   ```

4. **Run live isolated headless baseline probe (uses temp profiles only; never touches `~/.antidetect_profiles/`)**:
   ```bash
   PYTHONPATH=. python3 -W error::RuntimeWarning -m chromium_core.scripts.verify_chromium_binary \
     --engine camoufox --runs 3 --headless --json
   ```

5. **Run `chromium_core` Python unit tests**:
   ```bash
   PYTHONPATH=. python3 -W error::RuntimeWarning -m unittest discover -s tests -p "test_chromium_core.py" -q
   ```

## Cloud Build (GitHub Actions `macos-15-intel`)

1. Copy [build-macos-x64.yml](ci/build-macos-x64.yml) into `.github/workflows/build-macos-x64.yml` on your GitHub repository.
2. Trigger manually via GitHub Actions UI or CLI:
   ```bash
   gh workflow run build-macos-x64.yml -f chromium_version=158.0.7390.0
   ```
3. Download the uploaded artifact bundle containing `ChromiumAntidetect-macos-x64.tar.gz` and `ChromiumAntidetect-macos-x64.tar.gz.sha256`.

## Local Binary Installation & Engine Wiring

Verify SHA-256 and unpack (~200 MB) into the default discovery path:

```bash
shasum -a 256 -c ChromiumAntidetect-macos-x64.tar.gz.sha256
mkdir -p ~/.antidetect_engines/chromium-158
tar -xzf ChromiumAntidetect-macos-x64.tar.gz -C ~/.antidetect_engines/chromium-158
```

Verify discovery via `browser_infra`:

```bash
PYTHONPATH=. python3 -W error::RuntimeWarning -m browser_infra.cli resolve-engine chromium-antidetect
```

Or override the binary path explicitly with `ANTIDETECT_CHROMIUM_BIN`:

```bash
ANTIDETECT_CHROMIUM_BIN=~/.antidetect_engines/chromium-158/Chromium.app/Contents/MacOS/Chromium \
PYTHONPATH=. python3 -W error::RuntimeWarning -m chromium_core.scripts.verify_chromium_binary \
  --engine chromium-antidetect --runs 3 --headless --json
```
