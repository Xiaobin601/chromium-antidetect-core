#!/usr/bin/env bash
# Copyright 2026 The Antidetect Chromium Authors
# SPDX-License-Identifier: BSD-3-Clause
#
# Single-shard executor for partitioned Chromium 158 macOS Intel (x86_64) builds
# on GitHub Actions `macos-15-intel` (4 vCPU / 14 GiB RAM / 159 GiB reclaimed).
#
# Resume contract:
#   - Only `out/Release` (+ cached crubit binary) is archived in <=1.8 GiB zstd
#     parts on a GitHub Release (`CACHE_TAG`) to stay under GitHub's 2 GiB/asset
#     Release cap while avoiding Actions artifact size/timeout limits.
#   - Every shard pins `build/src` regular-file timestamps (excluding `out/`)
#     to `2026-01-01T00:00:00Z` so restored `out/Release/*.o` files stay newer
#     than regenerated sources and Ninja resumes cleanly without full rebuilds.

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
SAFETY_MARGIN_MIN="${SAFETY_MARGIN_MIN:-60}"
FIXED_EPOCH=1767225600  # 2026-01-01T00:00:00Z

EPOCH_START="$(date +%s)"
WORK_ROOT="${RUNNER_TEMP}/chromium_build"
SRC="${WORK_ROOT}/build/src"
CACHE_DL="${RUNNER_TEMP}/cache_dl"
CACHE_UP="${RUNNER_TEMP}/cache_up"
DIST_DIR="${GITHUB_WORKSPACE}/dist"
ERR_DIR="${GITHUB_WORKSPACE}/shard_logs"
mkdir -p "${WORK_ROOT}/download_cache" "${WORK_ROOT}/build/src" "${CACHE_DL}" "${CACHE_UP}" "${DIST_DIR}" "${ERR_DIR}"

echo "=== Shard ${SHARD_INDEX} start | track=${PATCH_TRACK} | clearcote=${CLEARCOTE_SHA} | jobs=${BUILD_JOBS} ==="
SHARD_STATUS="failed"
trap 'echo "status=${SHARD_STATUS}" >> "${GITHUB_OUTPUT}"' EXIT

# 1. Reclaim runner disk & select latest Xcode 26.x (never hardcode minor)
sudo mdutil -a -i off || true
ls -ld /Applications/Xcode*.app || true
TARGET_XCODE="$(python3 -c 'import glob, os, re
c = [p for p in glob.glob("/Applications/Xcode*.app") if not os.path.islink(p)]
p26 = [p for p in c if "Xcode_26" in p]
pool = p26 or c
key = lambda s: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", s)]
print(sorted(pool, key=key)[-1] if pool else "")')"
if [ -n "${TARGET_XCODE}" ]; then
  echo "Keeping Xcode: ${TARGET_XCODE}"
  for x in /Applications/Xcode*.app; do
    if [ "${x}" != "${TARGET_XCODE}" ] && [ ! -L "${x}" ]; then
      sudo rm -rf "${x}" || true
    fi
  done
  sudo xcode-select --switch "${TARGET_XCODE}" || true
  sudo xcrun simctl delete all 2>/dev/null || true
fi
sudo rm -rf /Library/Developer/CoreSimulator/Volumes/* 2>/dev/null || true
sudo rm -rf "${ANDROID_HOME:-/nonexistent}" "${ANDROID_SDK_ROOT:-/nonexistent}" 2>/dev/null || true
sudo rm -rf /usr/local/share/dotnet /opt/ghc /usr/local/lib/android 2>/dev/null || true
brew cleanup --prune=all 2>/dev/null || true
echo "=== DISK AFTER CLEANUP ==="
df -h

# 2. Install host build tools
brew install go ninja coreutils esbuild typescript zstd --overwrite
pip3 install PySocks httplib2 --break-system-packages
xcodebuild -version || true
clang++ --version || true
ninja --version
zstd --version

# 3. Fetch pinned ungoogled-chromium, macOS overlay, clearcote, and Chromium 158 lite tarball
cd "${WORK_ROOT}"
git clone --depth=1 --branch "${UG_TAG}" \
  https://github.com/ungoogled-software/ungoogled-chromium.git ungoogled-chromium
git clone --depth=1 --branch "${UG_MACOS_TAG}" \
  https://github.com/ungoogled-software/ungoogled-chromium-macos.git ungoogled-chromium-macos
git clone --filter=blob:none --no-checkout \
  https://github.com/clearcotelabs/clearcote-browser.git clearcote-browser
git -C clearcote-browser checkout --detach "${CLEARCOTE_SHA}"

python3 ungoogled-chromium/utils/downloads.py retrieve \
  -c download_cache -i ungoogled-chromium/downloads.ini
python3 ungoogled-chromium/utils/downloads.py unpack \
  -c download_cache -i ungoogled-chromium/downloads.ini -- build/src
rm -rf download_cache

python3 ungoogled-chromium/utils/prune_binaries.py \
  build/src ungoogled-chromium/pruning.list
python3 ungoogled-chromium/utils/patches.py apply \
  build/src ungoogled-chromium/patches ungoogled-chromium-macos/patches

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
elif [ "${PATCH_TRACK}" = "custom-native" ]; then
  mkdir -p "${SRC}/components/antidetect"
  for f in antidetect_prng.h antidetect_config.h antidetect_config.cc antidetect_noise.h antidetect_noise.cc; do
    cp "${GITHUB_WORKSPACE}/chromium_core/native/${f}" "${SRC}/components/antidetect/${f}"
  done
  python3 "${GITHUB_WORKSPACE}/chromium_core/scripts/apply_patches.py" \
    --patches-dir "${GITHUB_WORKSPACE}/chromium_core/patches" \
    --chromium-src "${SRC}" \
    --apply \
    --json > "${ERR_DIR}/custom-apply.json"
else
  echo "Unsupported PATCH_TRACK=${PATCH_TRACK}" >&2
  exit 2
fi

# 5. Apply ungoogled domain substitution (matches official macOS & Clearcote builds)
python3 ungoogled-chromium/utils/domain_substitution.py apply \
  -r ungoogled-chromium/domain_regex.list \
  -f ungoogled-chromium/domain_substitution.list \
  "${SRC}"

# 6. Fetch pre-built LLVM/Rust toolchain and prepare esbuild
cd "${WORK_ROOT}/ungoogled-chromium-macos"
mkdir -p build
ln -sfn "${SRC}" build/src
ln -sfn "${WORK_ROOT}/ungoogled-chromium" ungoogled-chromium
mkdir -p "${SRC}/third_party/llvm-build/Release+Asserts" \
         "${SRC}/third_party/rust-toolchain/bin"
python3 retrieve_and_unpack_resource.py -p x86_64
rm -rf build/download_cache

cd "${SRC}"
ESBUILD_BIN="$(command -v esbuild)"
ESBUILD_VER="$("${ESBUILD_BIN}" --version)"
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
      cat "${CACHE_DL}"/out_part_* | zstd -dc | tar -C "${SRC}" -xpf -
      if [ -f "${SRC}/out/Release/.cached_cc_bindings_from_rs" ]; then
        mkdir -p "${SRC}/third_party/rust-toolchain/crubit/bin"
        cp -p "${SRC}/out/Release/.cached_cc_bindings_from_rs" \
              "${SRC}/third_party/rust-toolchain/crubit/bin/cc_bindings_from_rs"
        chmod +x "${SRC}/third_party/rust-toolchain/crubit/bin/cc_bindings_from_rs"
        gtouch -d "@${FIXED_EPOCH}" "${SRC}/third_party/rust-toolchain/crubit/bin/cc_bindings_from_rs" 2>/dev/null || true
      fi
      HAVE_RESUME=1
      echo "=== Resumed out/Release successfully ==="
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
  cat "${WORK_ROOT}/ungoogled-chromium/flags.gn" \
      "${GITHUB_WORKSPACE}/chromium_core/config/args.macos_x64.gn" \
      > "${SRC}/out/Release/args.gn"

  CXX=clang++ ./tools/gn/bootstrap/bootstrap.py -o out/Release/gn --skip-generate-buildfiles
  ./tools/rust/build_bindgen.py --skip-test
  "${WORK_ROOT}/ungoogled-chromium-macos/build_crubit.sh"
  gtouch -d "@${FIXED_EPOCH}" "${SRC}/third_party/rust-toolchain/crubit/bin/cc_bindings_from_rs" 2>/dev/null || true
  cp -p "${SRC}/third_party/rust-toolchain/crubit/bin/cc_bindings_from_rs" \
        "${SRC}/out/Release/.cached_cc_bindings_from_rs"
  rm -rf "${SRC}/out/crubit"

  ./out/Release/gn gen out/Release 2>&1 | tee "${ERR_DIR}/gn_gen.log"
  echo "=== EFFECTIVE KEY GN ARGS ==="
  for k in target_cpu is_official_build symbol_level use_thin_lto chrome_pgo_phase proprietary_codecs ffmpeg_branding; do
    ./out/Release/gn args out/Release --short --list="${k}" || true
  done
fi

# 9. Time-budgeted Ninja build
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
gtimeout -k 5m -s SIGTERM "${REMAINING}s" ninja -j"${BUILD_JOBS}" -C out/Release chrome > "${BUILD_LOG}" 2>&1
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
      --notes "Built from Chromium ${CHROMIUM_VERSION} (${UG_TAG} + ${UG_MACOS_TAG} + ${PATCH_TRACK}, Clearcote ${CLEARCOTE_SHA}) on macos-15-intel." \
      "${DIST_DIR}/ChromiumAntidetect-macos-x64.tar.gz" \
      "${DIST_DIR}/ChromiumAntidetect-macos-x64.tar.gz.sha256" \
      "${DIST_DIR}/VERSION.txt"
  fi
  # Clean up intermediate cache release
  gh release delete "${CACHE_TAG}" --repo "${GITHUB_REPOSITORY}" --cleanup-tag --yes || true
  SHARD_STATUS="finished"
  echo "=== BUILD FINISHED & PUBLISHED TO RELEASE ${RELEASE_TAG} ==="
  exit 0
fi

if [ "${BUILD_RC}" -eq 124 ]; then
  echo "=== Budget reached; packing out/Release into <=1.8 GiB zstd Release parts ==="
  # Ensure Ninja logs and deps are flushed
  sync
  tar -C "${SRC}" -cf - out/Release | zstd -6 -T0 | gsplit -b 1800M - "${CACHE_UP}/out_part_"
  (cd "${CACHE_UP}" && shasum -a 256 out_part_* > out_parts.sha256)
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
    # Delete stale part assets so part counts never collide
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

# Hard compile failure: preserve tail log and fail loudly
SHARD_STATUS="failed"
echo "=== HARD BUILD FAILURE rc=${BUILD_RC} ===" >&2
exit "${BUILD_RC}"
