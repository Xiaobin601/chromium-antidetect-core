#!/usr/bin/env bash
# Copyright 2026 The Antidetect Chromium Authors
# SPDX-License-Identifier: BSD-3-Clause
#
# Single-shard executor for partitioned Chromium 158 macOS Intel (x86_64) builds
# on GitHub Actions `macos-15-intel` (4 vCPU / 14 GiB RAM / >=125 GiB reclaimed).
#
# Key Intel macOS optimizations:
#   - Avoids Homebrew source builds (Intel bottles discontinued in 2026):
#       * ninja       -> pre-installed on runner (1.13.x)
#       * go          -> official darwin-amd64 binary tarball (~5s)
#       * typescript  -> npm install typescript (~3s)
#       * esbuild     -> Homebrew bottle (~1s)
#       * coreutils   -> tiny Python shims for greadlink/gtimeout/gsplit/gtouch
#       * archive     -> native gzip -1 + Python 1.8 GiB splitter
#   - Rewrites Apple-Silicon `/opt/homebrew/bin/{tsc,esbuild}` refs added by
#     ungoogled-chromium-macos patches to the actual resolved binary paths.
#   - Streams a live Ninja progress heartbeat every 60 seconds.

set -euo pipefail

SHARD_INDEX="${SHARD_INDEX:?SHARD_INDEX required}"
CHROMIUM_VERSION="${CHROMIUM_VERSION:-158.0.8127.107}"
UG_TAG="${UG_TAG:-158.0.8127.107-1}"
UG_MACOS_TAG="${UG_MACOS_TAG:-158.0.8127.88-1.1}"
PATCH_TRACK="${PATCH_TRACK:-clearcote-macos}"
CLEARCOTE_SHA="${CLEARCOTE_SHA:?CLEARCOTE_SHA required}"
CACHE_TAG="${CACHE_TAG:-ci-cache-cr158-clearcote-macos}"
RELEASE_TAG="${RELEASE_TAG:-cr158-clearcote-macos-x64}"
BUILD_JOBS="${BUILD_JOBS:-4}"
SAFETY_MARGIN_MIN="${SAFETY_MARGIN_MIN:-20}"
GO_VERSION="1.27.5"
FIXED_EPOCH=1767225600  # 2026-01-01T00:00:00Z

EPOCH_START="$(date +%s)"
WORK_ROOT="${RUNNER_TEMP}/chromium_build"
SRC="${WORK_ROOT}/build/src"
SHIM_BIN="${WORK_ROOT}/bin"
CACHE_DL="${RUNNER_TEMP}/cache_dl"
CACHE_UP="${RUNNER_TEMP}/cache_up"
DIST_DIR="${GITHUB_WORKSPACE}/dist"
ERR_DIR="${GITHUB_WORKSPACE}/shard_logs"
mkdir -p "${WORK_ROOT}/download_cache" "${WORK_ROOT}/build/src" "${SHIM_BIN}" "${CACHE_DL}" "${CACHE_UP}" "${DIST_DIR}" "${ERR_DIR}"

echo "=== Shard ${SHARD_INDEX} start | track=${PATCH_TRACK} | clearcote=${CLEARCOTE_SHA} | jobs=${BUILD_JOBS} ==="
SHARD_STATUS="failed"
trap 'echo "status=${SHARD_STATUS}" >> "${GITHUB_OUTPUT}"' EXIT

# 0. Install zero-compile Python shims for greadlink / gtimeout / gsplit / gtouch
cat > "${SHIM_BIN}/greadlink" <<'SH'
#!/usr/bin/env bash
if [ "${1:-}" = "-f" ]; then shift; fi
python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1"
SH
cat > "${SHIM_BIN}/gtouch" <<'SH'
#!/usr/bin/env python3
import os, sys
if len(sys.argv) < 4 or sys.argv[1] != "-d" or not sys.argv[2].startswith("@"):
    sys.exit(2)
ts = float(sys.argv[2][1:])
for p in sys.argv[3:]:
    if os.path.exists(p) and not os.path.islink(p):
        os.utime(p, (ts, ts), follow_symlinks=False)
SH
chmod +x "${SHIM_BIN}/greadlink" "${SHIM_BIN}/gtouch"
export PATH="${SHIM_BIN}:${PATH}"

# 1. Fast disk reclaim (skip deleting all 8 Xcodes; ~130 GiB is >2x our ~58 GiB peak)
sudo mdutil -a -i off || true
TARGET_XCODE="$(python3 -c 'import glob, os, re
c = [p for p in glob.glob("/Applications/Xcode*.app") if not os.path.islink(p)]
p26 = [p for p in c if "Xcode_26" in p]
pool = p26 or c
key = lambda s: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", s)]
print(sorted(pool, key=key)[-1] if pool else "")')"
if [ -n "${TARGET_XCODE}" ]; then
  echo "Selecting Xcode: ${TARGET_XCODE}"
  sudo xcode-select --switch "${TARGET_XCODE}" || true
fi
sudo rm -rf "${ANDROID_HOME:-/nonexistent}" "${ANDROID_SDK_ROOT:-/nonexistent}" /usr/local/lib/android 2>/dev/null || true
sudo rm -rf /Applications/Xcode_16.1.app /Applications/Xcode_16.2.app /Applications/Xcode_16.3.app 2>/dev/null || true
echo "=== DISK AFTER FAST CLEANUP ==="
df -h

# 2. Fast prebuilt toolchain setup (NO Homebrew source builds!)
# 2a. Go official binary tarball (~5s)
if ! command -v go >/dev/null 2>&1; then
  echo "=== Fetching prebuilt Go ${GO_VERSION} darwin-amd64 ==="
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.darwin-amd64.tar.gz" -o "${WORK_ROOT}/go.tar.gz"
  tar -C "${WORK_ROOT}" -xzf "${WORK_ROOT}/go.tar.gz"
  rm -f "${WORK_ROOT}/go.tar.gz"
  export PATH="${WORK_ROOT}/go/bin:${PATH}"
fi
go version

# 2b. esbuild (verified Homebrew sonoma bottle, ~1s)
if ! command -v esbuild >/dev/null 2>&1; then
  HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 brew install esbuild
fi
ESBUILD_BIN="$(command -v esbuild)"
ESBUILD_VER="$("${ESBUILD_BIN}" --version)"
echo "esbuild=${ESBUILD_BIN} (${ESBUILD_VER})"

# 2c. TypeScript via npm (~3s, avoids 35 Homebrew source formulae!)
TS_PREFIX="${WORK_ROOT}/ts-node"
npm install --prefix "${TS_PREFIX}" --no-save --package-lock=false \
  --ignore-scripts --no-audit --no-fund "typescript@7"
TSC_BIN="${TS_PREFIX}/node_modules/.bin/tsc"
if [ ! -x "${TSC_BIN}" ]; then
  TSC_BIN="$(command -v tsc)"
fi
echo "tsc=${TSC_BIN} ($("${TSC_BIN}" --version || true))"

# 2d. Verify pre-installed ninja & install tiny pure-Python/wheel packages
ninja --version
python3 -m pip install --break-system-packages PySocks httplib2
xcodebuild -version || true
clang++ --version || true

# 3. Fetch pinned ungoogled-chromium, macOS overlay, clearcote, and Chromium 158 lite tarball
echo "=== Fetching Chromium ${CHROMIUM_VERSION} source tarball and patch repos ==="
cd "${WORK_ROOT}"
git clone --depth=1 --branch "${UG_TAG}" \
  https://github.com/ungoogled-software/ungoogled-chromium.git ungoogled-chromium
git clone --depth=1 --branch "${UG_MACOS_TAG}" \
  https://github.com/ungoogled-software/ungoogled-chromium-macos.git ungoogled-chromium-macos
if [ "${PATCH_TRACK}" = "clearcote-macos" ]; then
  git clone --filter=blob:none --no-checkout \
    https://github.com/clearcotelabs/clearcote-browser.git clearcote-browser
  git -C clearcote-browser checkout --detach "${CLEARCOTE_SHA}"
fi

python3 ungoogled-chromium/utils/downloads.py retrieve \
  -c download_cache -i ungoogled-chromium/downloads.ini
python3 ungoogled-chromium/utils/downloads.py unpack \
  -c download_cache -i ungoogled-chromium/downloads.ini -- build/src
rm -rf download_cache

if [ "${PATCH_TRACK}" = "vanilla-custom-native" ]; then
  echo "=== Applying ONLY macOS build-fix patches on vanilla Chromium ${CHROMIUM_VERSION} (NO ug-base / NO prune / NO domain_sub) ==="
  python3 - <<'PY'
import os, subprocess
from pathlib import Path
work = Path(os.environ["RUNNER_TEMP"]) / "chromium_build"
src = work / "build" / "src"
ug_mac = work / "ungoogled-chromium-macos" / "patches"
skip = {
    "ungoogled-chromium/macos/fix-disabling-safebrowsing.patch",
    "ungoogled-chromium/macos/disable-crashpad-handler.patch",
    "ungoogled-chromium/macos/set-bundle-identifier.patch",
}
applied = 0
for raw in (ug_mac / "series").read_text(encoding="utf-8").splitlines():
    name = raw.split("#", 1)[0].strip()
    if not name or name in skip:
        continue
    subprocess.run(
        ["patch", "-p1", "--batch", "--fuzz=0", "-s", "-d", str(src), "-i", str(ug_mac / name)],
        check=True,
    )
    applied += 1
print(f"Applied {applied} build-only ug-macos patches cleanly (skipped {len(skip)})")
PY
  echo "=== Removing lite-tarball-absent gpu_shader_cache.bin entry from chrome/BUILD.gn ==="
  python3 - "${SRC}/chrome/BUILD.gn" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")
needle = '      "//ui/gl/resources/angle-metal/gpu_shader_cache.bin",\n'
if needle in txt and not (p.parents[1] / "ui/gl/resources/angle-metal/gpu_shader_cache.bin").is_file():
    p.write_text(txt.replace(needle, "", 1), encoding="utf-8")
    print("Removed absent gpu_shader_cache.bin from chrome/BUILD.gn")
else:
    print("gpu_shader_cache.bin entry unchanged")
PY
else
  python3 ungoogled-chromium/utils/prune_binaries.py \
    build/src ungoogled-chromium/pruning.list
  python3 ungoogled-chromium/utils/patches.py apply \
    build/src ungoogled-chromium/patches ungoogled-chromium-macos/patches
fi

# 3b. Rewrite Apple-Silicon /opt/homebrew/bin/{tsc,esbuild} hardcoded paths for Intel macOS
echo "=== Patching /opt/homebrew/bin paths to resolved Intel binaries ==="
python3 - "${SRC}" "${TSC_BIN}" "${ESBUILD_BIN}" <<'PY'
import sys
from pathlib import Path

src = Path(sys.argv[1])
tsc_bin = sys.argv[2]
esbuild_bin = sys.argv[3]

es_parts = [p for p in esbuild_bin.split("/") if p]
es_js_expr = ", ".join(["'/'"] + [repr(p) for p in es_parts])

targets = [
    ("third_party/devtools-frontend/src/scripts/build/typescript/typescript_vars.gni",
     [("/opt/homebrew/bin/tsc", tsc_bin)]),
    ("third_party/devtools-frontend/src/third_party/typescript/typescript.py",
     [("/opt/homebrew/bin/tsc", tsc_bin)]),
    ("third_party/devtools-frontend/src/scripts/build/ninja/bundle.gni",
     [("/opt/homebrew/bin/esbuild", esbuild_bin)]),
    ("third_party/devtools-frontend/src/scripts/devtools_paths.py",
     [("/opt/homebrew/bin/esbuild", esbuild_bin)]),
    ("third_party/devtools-frontend/src/scripts/build/esbuild.js",
     [("'/',\n    'opt',\n    'homebrew',\n    'bin',\n    binaryName", es_js_expr)]),
]
for rel, pairs in targets:
    p = src / rel
    txt = p.read_text(encoding="utf-8")
    changed = False
    for old, new in pairs:
        if old in txt:
            txt = txt.replace(old, new)
            changed = True
    if changed:
        p.write_text(txt, encoding="utf-8")
        print(f"Updated Intel path in {rel}")
    else:
        print(f"No /opt/homebrew match in {rel}")
PY

# 4. Apply selected patch track
if [ "${PATCH_TRACK}" = "clearcote-macos" ]; then
  python3 - <<'PY'
import os, subprocess
from pathlib import Path
work = Path(os.environ["RUNNER_TEMP"]) / "chromium_build"
src = work / "build" / "src"
cc_patches = work / "clearcote-browser" / "patches"
skip_win = {
    "900-windows-build-fixes.patch",
    "901-windows-sdk-26100-build.patch",
    "905-rc-invoked-guard.patch",
    "965-ucrt-tanh-windows-persona.patch",
    "968-webgl-precision-d3d11.patch",
    "969-webgl-drop-d3d-impossible-extensions.patch",
    "971-system-ui-font-windows-persona.patch",
}
applied = 0
for raw in (cc_patches / "series").read_text(encoding="utf-8").splitlines():
    name = raw.split("#", 1)[0].strip()
    if not name or name in skip_win:
        continue
    subprocess.run(
        ["patch", "-p1", "--batch", "-s", "-d", str(src), "-i", str(cc_patches / name)],
        check=True,
    )
    applied += 1
print(f"Applied {applied} clearcote-macos patches cleanly (skipped {len(skip_win)} win-only)")
PY
elif [ "${PATCH_TRACK}" = "custom-native" ] || [ "${PATCH_TRACK}" = "vanilla-custom-native" ]; then
  mkdir -p "${SRC}/components/antidetect"
  for f in antidetect_prng.h antidetect_config.h antidetect_config.cc antidetect_noise.h antidetect_noise.cc; do
    cp "${GITHUB_WORKSPACE}/chromium_core/native/${f}" "${SRC}/components/antidetect/${f}"
  done
  python3 "${GITHUB_WORKSPACE}/chromium_core/scripts/apply_patches.py" \
    --patches-dir "${GITHUB_WORKSPACE}/chromium_core/patches" \
    --chromium-src "${SRC}" \
    --apply \
    --json > "${ERR_DIR}/custom-apply.json"
  cat "${ERR_DIR}/custom-apply.json"
else
  echo "Unsupported PATCH_TRACK=${PATCH_TRACK}" >&2
  exit 2
fi

# 5. Apply ungoogled domain substitution ONLY for ungoogled-based tracks
if [ "${PATCH_TRACK}" != "vanilla-custom-native" ]; then
  python3 ungoogled-chromium/utils/domain_substitution.py apply \
    -r ungoogled-chromium/domain_regex.list \
    -f ungoogled-chromium/domain_substitution.list \
    "${SRC}"
else
  echo "=== Skipping ungoogled domain_substitution for vanilla-custom-native ==="
fi

# 6. Fetch pre-built LLVM/Rust toolchain and prepare esbuild node_modules
echo "=== Fetching prebuilt LLVM/Rust toolchains ==="
cd "${WORK_ROOT}/ungoogled-chromium-macos"
mkdir -p build
rm -rf build/src ungoogled-chromium
ln -sfn "${SRC}" build/src
ln -sfn "${WORK_ROOT}/ungoogled-chromium" ungoogled-chromium
ls -la ungoogled-chromium/utils/downloads.py
mkdir -p "${SRC}/third_party/llvm-build/Release+Asserts" \
         "${SRC}/third_party/rust-toolchain/bin"
python3 retrieve_and_unpack_resource.py -p x86_64
rm -rf build/download_cache

cd "${SRC}"
ESBUILD_MOD="${WORK_ROOT}/esbuild-node/node_modules/esbuild"
npm install --prefix "${WORK_ROOT}/esbuild-node" --no-save --package-lock=false \
  --no-bin-links --ignore-scripts --omit=optional --no-audit --no-fund "esbuild@${ESBUILD_VER}"
rm -rf third_party/devtools-frontend/src/node_modules/esbuild
cp -R "${ESBUILD_MOD}" third_party/devtools-frontend/src/node_modules/esbuild

# 7. Restore cached out/Release (+ crubit binary) if present and matching metadata
HAVE_RESUME=0
if gh release view "${CACHE_TAG}" --repo "${GITHUB_REPOSITORY}" >/dev/null 2>&1; then
  echo "=== Found resume cache release ${CACHE_TAG}, downloading ==="
  gh release download "${CACHE_TAG}" --repo "${GITHUB_REPOSITORY}" --dir "${CACHE_DL}" --pattern "*"
  if [ -f "${CACHE_DL}/cache_meta.json" ] && [ -f "${CACHE_DL}/out_parts.sha256" ]; then
    META_OK="$(python3 - "${CACHE_DL}/cache_meta.json" "${CHROMIUM_VERSION}" "${CLEARCOTE_SHA}" "${PATCH_TRACK}" <<'PY'
import json, sys
m = json.loads(open(sys.argv[1]).read())
ok = (
    m.get("chromium_version") == sys.argv[2]
    and m.get("clearcote_sha") == sys.argv[3]
    and m.get("patch_track") == sys.argv[4]
)
print("1" if ok else "0")
PY
)"
    if [ "${META_OK}" = "1" ]; then
      (cd "${CACHE_DL}" && shasum -a 256 -c out_parts.sha256)
      echo "=== Anchoring source timestamps BEFORE restoring out/Release ==="
      python3 - "${SRC}" "${FIXED_EPOCH}" <<'PY'
import os, sys
src, ts = sys.argv[1], int(sys.argv[2])
for root, dirs, files in os.walk(src, followlinks=False):
    if root == src and "out" in dirs:
        dirs.remove("out")
    for name in files:
        p = os.path.join(root, name)
        try:
            if not os.path.islink(p):
                os.utime(p, (ts, ts), follow_symlinks=False)
        except OSError:
            pass
PY
      cat "${CACHE_DL}"/out_part_* | gzip -dc | tar -C "${SRC}" -xpf -
      if [ -f "${SRC}/out/Release/.cached_cc_bindings_from_rs" ]; then
        mkdir -p "${SRC}/third_party/rust-toolchain/crubit/bin"
        cp -p "${SRC}/out/Release/.cached_cc_bindings_from_rs" \
              "${SRC}/third_party/rust-toolchain/crubit/bin/cc_bindings_from_rs"
        chmod +x "${SRC}/third_party/rust-toolchain/crubit/bin/cc_bindings_from_rs"
        gtouch -d "@${FIXED_EPOCH}" "${SRC}/third_party/rust-toolchain/crubit/bin/cc_bindings_from_rs" 2>/dev/null || true
      fi
      mkdir -p "${SRC}/third_party/rust-toolchain/bin"
      if [ -f "${SRC}/out/Release/.cached_bindgen" ]; then
        cp -p "${SRC}/out/Release/.cached_bindgen" \
              "${SRC}/third_party/rust-toolchain/bin/bindgen"
        echo "=== Restored bindgen from cache ==="
      else
        echo "=== Rebuilding missing bindgen for resumed shard ==="
        ./tools/rust/build_bindgen.py --skip-test
        rm -rf "${SRC}/third_party/rust-toolchain-intermediate"
        cp -p "${SRC}/third_party/rust-toolchain/bin/bindgen" \
              "${SRC}/out/Release/.cached_bindgen"
      fi
      chmod +x "${SRC}/third_party/rust-toolchain/bin/bindgen"
      gtouch -d "@${FIXED_EPOCH}" "${SRC}/third_party/rust-toolchain/bin/bindgen" \
            "${SRC}/out/Release/.cached_bindgen" 2>/dev/null || true
      python3 - "${TSC_BIN}" "${FIXED_EPOCH}" <<'PY'
import os, sys
p = os.path.realpath(sys.argv[1])
ts = float(sys.argv[2])
if os.path.exists(p):
    os.utime(p, (ts, ts))
PY
      HAVE_RESUME=1
      echo "=== Resumed out/Release successfully ==="
      echo "=== Resume dry-run check (remaining steps preview) ==="
      ninja -n -C out/Release chrome > "${RUNNER_TEMP}/ninja_dry.txt" 2>&1 || true
      echo "dry_run_lines=$(wc -l < "${RUNNER_TEMP}/ninja_dry.txt")"
      head -n 3 "${RUNNER_TEMP}/ninja_dry.txt" || true
      tail -n 3 "${RUNNER_TEMP}/ninja_dry.txt" || true
      rm -f "${RUNNER_TEMP}/ninja_dry.txt"
    else
      echo "Cache metadata mismatch; starting fresh."
    fi
  fi
  rm -rf "${CACHE_DL}"
fi

# 8. Fresh configure path when no valid cache exists
if [ "${HAVE_RESUME}" != "1" ]; then
  echo "=== Anchoring source timestamps BEFORE gn gen ==="
  python3 - "${SRC}" "${FIXED_EPOCH}" <<'PY'
import os, sys
src, ts = sys.argv[1], int(sys.argv[2])
for root, dirs, files in os.walk(src, followlinks=False):
    if root == src and "out" in dirs:
        dirs.remove("out")
    for name in files:
        p = os.path.join(root, name)
        try:
            if not os.path.islink(p):
                os.utime(p, (ts, ts), follow_symlinks=False)
        except OSError:
            pass
PY

  mkdir -p "${SRC}/out/Release"
  if [ "${PATCH_TRACK}" = "vanilla-custom-native" ]; then
    cp "${GITHUB_WORKSPACE}/chromium_core/config/args.macos_x64.gn" \
       "${SRC}/out/Release/args.gn"
  else
    cat "${WORK_ROOT}/ungoogled-chromium/flags.gn" \
        "${GITHUB_WORKSPACE}/chromium_core/config/args.macos_x64.gn" \
        > "${SRC}/out/Release/args.gn"
  fi

  echo "=== Bootstrapping GN ==="
  CXX=clang++ ./tools/gn/bootstrap/bootstrap.py -o out/Release/gn --skip-generate-buildfiles
  echo "=== Building bindgen ==="
  ./tools/rust/build_bindgen.py --skip-test
  rm -rf "${SRC}/third_party/rust-toolchain-intermediate"
  gtouch -d "@${FIXED_EPOCH}" "${SRC}/third_party/rust-toolchain/bin/bindgen" 2>/dev/null || true
  cp -p "${SRC}/third_party/rust-toolchain/bin/bindgen" \
        "${SRC}/out/Release/.cached_bindgen"
  echo "=== Building crubit cc_bindings_from_rs ==="
  "${WORK_ROOT}/ungoogled-chromium-macos/build_crubit.sh"
  gtouch -d "@${FIXED_EPOCH}" "${SRC}/third_party/rust-toolchain/crubit/bin/cc_bindings_from_rs" 2>/dev/null || true
  cp -p "${SRC}/third_party/rust-toolchain/crubit/bin/cc_bindings_from_rs" \
        "${SRC}/out/Release/.cached_cc_bindings_from_rs"
  rm -rf "${SRC}/out/crubit"

  echo "=== Running gn gen out/Release ==="
  ./out/Release/gn gen out/Release 2>&1 | tee "${ERR_DIR}/gn_gen.log"
  echo "=== EFFECTIVE KEY GN ARGS ==="
  for k in target_cpu is_official_build symbol_level use_thin_lto chrome_pgo_phase proprietary_codecs ffmpeg_branding enable_widevine bundle_widevine_cdm; do
    ./out/Release/gn args out/Release --short --list="${k}" || true
  done
fi

# 9. Time-budgeted Ninja build with live 60s progress heartbeat
ulimit -n 65536 2>/dev/null || ulimit -n "$(ulimit -Hn)" || true
NOW="$(date +%s)"
REMAINING=$(( 360*60 - SAFETY_MARGIN_MIN*60 - (NOW - EPOCH_START) ))
if [ "${REMAINING}" -lt 600 ]; then
  echo "Insufficient remaining time budget (${REMAINING}s)" >&2
  exit 1
fi
echo "=== Starting ninja -j${BUILD_JOBS} with budget ${REMAINING}s (~$((REMAINING/60))m) ==="
df -h

BUILD_LOG="${RUNNER_TEMP}/ninja_shard_${SHARD_INDEX}.log"
set +e
python3 - "${REMAINING}" "${BUILD_LOG}" "${BUILD_JOBS}" <<'PY'
import os, shutil, signal, subprocess, sys, time

budget_sec = int(sys.argv[1])
log_path = sys.argv[2]
jobs = sys.argv[3]
deadline = time.time() + budget_sec
start = time.time()
timed_out = False

with open(log_path, "wb") as lf:
    proc = subprocess.Popen(
        ["ninja", f"-j{jobs}", "-C", "out/Release", "chrome"],
        stdout=lf,
        stderr=subprocess.STDOUT,
    )
    next_beat = time.time() + 60.0
    while True:
        rc = proc.poll()
        if rc is not None:
            break
        now = time.time()
        if now >= deadline:
            timed_out = True
            print(f"[{time.strftime('%H:%M:%SZ', time.gmtime())}] Budget reached; sending SIGTERM to ninja", flush=True)
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=300)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            break
        if now >= next_beat:
            try:
                with open(log_path, "rb") as rf:
                    rf.seek(0, os.SEEK_END)
                    size = rf.tell()
                    rf.seek(max(0, size - 4096))
                    tail = rf.read().decode("utf-8", errors="replace").splitlines()
                    last = next((ln.strip() for ln in reversed(tail) if ln.strip()), "(waiting)")
            except OSError:
                last = "(starting)"
            free_gb = shutil.disk_usage(".").free / (1024 ** 3)
            elapsed_m = (now - start) / 60.0
            print(f"[{time.strftime('%H:%M:%SZ', time.gmtime())}] +{elapsed_m:.1f}m free={free_gb:.1f}GiB | {last[:180]}", flush=True)
            next_beat = now + 60.0
        time.sleep(5)

if timed_out:
    sys.exit(124)
sys.exit(proc.returncode or 0)
PY
BUILD_RC=$?
set -e

echo "=== Ninja exit code: ${BUILD_RC} ==="
echo "=== Last 120 lines of build log ==="
tail -n 120 "${BUILD_LOG}" | tee "${ERR_DIR}/ninja_tail_shard_${SHARD_INDEX}.log"
df -h
du -sh "${SRC}/out/Release" || true

# 10. Handle completion, clean pause for resume, or hard failure
if [ "${BUILD_RC}" -eq 0 ]; then
  APP_BUNDLE="${SRC}/out/Release/Chromium.app"
  test -d "${APP_BUNDLE}"
  "${APP_BUNDLE}/Contents/MacOS/Chromium" --version | tee "${DIST_DIR}/VERSION.txt" || true
  tar -C "${SRC}/out/Release" -czf "${DIST_DIR}/ChromiumAntidetect-macos-x64.tar.gz" Chromium.app
  (cd "${DIST_DIR}" && shasum -a 256 ChromiumAntidetect-macos-x64.tar.gz > ChromiumAntidetect-macos-x64.tar.gz.sha256)
  ls -lh "${DIST_DIR}"
  cat "${DIST_DIR}/ChromiumAntidetect-macos-x64.tar.gz.sha256"

  if gh release view "${RELEASE_TAG}" --repo "${GITHUB_REPOSITORY}" >/dev/null 2>&1; then
    gh release upload "${RELEASE_TAG}" --repo "${GITHUB_REPOSITORY}" --clobber \
      "${DIST_DIR}/ChromiumAntidetect-macos-x64.tar.gz" \
      "${DIST_DIR}/ChromiumAntidetect-macos-x64.tar.gz.sha256" \
      "${DIST_DIR}/VERSION.txt"
  else
    gh release create "${RELEASE_TAG}" --repo "${GITHUB_REPOSITORY}" \
      --title "Chromium 158 Antidetect macOS x64 (${PATCH_TRACK})" \
      --notes "Built from Chromium ${CHROMIUM_VERSION} (${PATCH_TRACK}, base_ref=${UG_TAG}, macos_build_fixes=${UG_MACOS_TAG}, clearcote_sha=${CLEARCOTE_SHA}) on macos-15-intel." \
      "${DIST_DIR}/ChromiumAntidetect-macos-x64.tar.gz" \
      "${DIST_DIR}/ChromiumAntidetect-macos-x64.tar.gz.sha256" \
      "${DIST_DIR}/VERSION.txt"
  fi
  gh release delete "${CACHE_TAG}" --repo "${GITHUB_REPOSITORY}" --cleanup-tag --yes || true
  SHARD_STATUS="finished"
  echo "=== BUILD FINISHED & PUBLISHED TO RELEASE ${RELEASE_TAG} ==="
  exit 0
fi

if [ "${BUILD_RC}" -eq 124 ]; then
  echo "=== Budget reached; packing out/Release into <=1.8 GiB gzip Release parts ==="
  sync
  SPLIT_PY="${WORK_ROOT}/split_stdin.py"
  cat > "${SPLIT_PY}" <<'PY'
import sys
prefix = sys.argv[1]
chunk_max = int(sys.argv[2]) if len(sys.argv) > 2 else 1800 * 1024 * 1024
idx = 0
written = 0
total = 0
out = None
while True:
    buf = sys.stdin.buffer.read(4 * 1024 * 1024)
    if not buf:
        break
    total += len(buf)
    if out is None or written + len(buf) > chunk_max:
        if out is not None:
            out.close()
        out = open(f"{prefix}{idx:03d}", "wb")
        idx += 1
        written = 0
    out.write(buf)
    written += len(buf)
if out is not None:
    out.close()
print(f"Wrote {idx} cache part(s), total={total} bytes")
if idx == 0 or total == 0:
    sys.exit(1)
PY
  tar -C "${SRC}" -cf - out/Release | gzip -1 | python3 "${SPLIT_PY}" "${CACHE_UP}/out_part_"
  rm -f "${SPLIT_PY}"
  ls -lh "${CACHE_UP}"/out_part_*
  (cd "${CACHE_UP}" && shasum -a 256 out_part_* > out_parts.sha256 && shasum -a 256 -c out_parts.sha256)
  python3 - "${CACHE_UP}/cache_meta.json" "${CHROMIUM_VERSION}" "${CLEARCOTE_SHA}" "${PATCH_TRACK}" "${SHARD_INDEX}" <<'PY'
import json, sys
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump({
        "chromium_version": sys.argv[2],
        "clearcote_sha": sys.argv[3],
        "patch_track": sys.argv[4],
        "last_shard": int(sys.argv[5]),
    }, f, indent=2)
PY
  ls -lh "${CACHE_UP}"

  if gh release view "${CACHE_TAG}" --repo "${GITHUB_REPOSITORY}" >/dev/null 2>&1; then
    OLD_ASSETS="$(gh release view "${CACHE_TAG}" --repo "${GITHUB_REPOSITORY}" --json assets --jq '.assets[].name')"
    for asset in ${OLD_ASSETS}; do
      gh release delete-asset "${CACHE_TAG}" "${asset}" --repo "${GITHUB_REPOSITORY}" --yes || true
    done
    gh release upload "${CACHE_TAG}" --repo "${GITHUB_REPOSITORY}" --clobber "${CACHE_UP}"/*
  else
    gh release create "${CACHE_TAG}" --repo "${GITHUB_REPOSITORY}" \
      --prerelease \
      --title "CI Resume Cache: Chromium ${CHROMIUM_VERSION} (${PATCH_TRACK})" \
      --notes "Temporary partitioned out/Release cache after shard ${SHARD_INDEX}." \
      "${CACHE_UP}"/*
  fi
  rm -rf "${CACHE_UP}"
  SHARD_STATUS="running"
  echo "=== SHARD ${SHARD_INDEX} CHECKPOINTED; HANDING OFF TO NEXT SHARD ==="
  exit 0
fi

SHARD_STATUS="failed"
echo "=== HARD BUILD FAILURE rc=${BUILD_RC} ===" >&2
exit "${BUILD_RC}"
