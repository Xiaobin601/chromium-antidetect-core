#!/usr/bin/env python3
# Copyright 2026 The Antidetect Chromium Authors
# SPDX-License-Identifier: BSD-3-Clause
"""14-point fingerprint and runtime compatibility verification harness.

Implements all 14 quantitative criteria defined in
`docs/custom_chromium_antidetect_plan.md` Section 6, cleanly separating pure
evaluation logic (`evaluate_verification_report`) from live browser probe
collection (`collect_browser_probe`).
"""

from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

REPO_ROOT = Path(__file__).resolve().parents[2]

CHROMIUM_ENGINES = frozenset(
    {
        "chromium-antidetect",
        "patchright-chrome",
        "chrome",
        "chromium",
        "custom-chromium",
        "fingerprint-chromium",
        "clearcote",
    }
)

CRITERIA_SPECS: tuple[tuple[int, str, str], ...] = (
    (1, "cpp_core_unit_tests", "C++ core library unit tests"),
    (2, "longitudinal_stability", "Longitudinal cold-boot stability (0 drift)"),
    (3, "sibling_diversity", "Sibling profile horizontal diversity"),
    (4, "worker_parity", "Main thread vs WebWorker parity"),
    (5, "native_prototype_tostring", "Native prototype chain & toString()"),
    (6, "cdp_webdriver_stealth", "CDP / navigator.webdriver stealth"),
    (7, "canvas_idempotency_and_solid_bg", "Canvas readback idempotency & solid-bg"),
    (8, "media_codec_parity", "Media codec parity (H.264 / AAC)"),
    (9, "os_gpu_coherence", "OS / GPU renderer coherence"),
    (10, "screen_window_geometry", "Screen / Window geometry invariants"),
    (11, "timezone_webrtc_alignment", "Timezone alignment & WebRTC RFC1918 filter"),
    (12, "browser_infra_compatibility", "browser_infra plugin regression suite"),
    (13, "outlook_e2e_acceptance", "External E2E acceptance (Outlook)"),
    (14, "muse_e2e_acceptance", "External E2E acceptance (Meta Muse)"),
)


def is_private_or_linklocal_ip(ip_str: str) -> bool:
    """Return True if `ip_str` is an RFC1918 private or link-local IP address."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        rfc1918_10 = ipaddress.ip_network("10.0.0.0/8")
        rfc1918_172 = ipaddress.ip_network("172.16.0.0/12")
        rfc1918_192 = ipaddress.ip_network("192.168.0.0/16")
        link_local = ipaddress.ip_network("169.254.0.0/16")
        return (
            addr in rfc1918_10
            or addr in rfc1918_172
            or addr in rfc1918_192
            or addr in link_local
        )
    return bool(addr.is_private or addr.is_link_local)


def _normalize_ua_data(ua_data: Any) -> dict[str, Any] | None:
    if not isinstance(ua_data, dict):
        return None
    brands = ua_data.get("brands")
    norm_brands = []
    if isinstance(brands, list):
        for item in brands:
            if isinstance(item, dict):
                norm_brands.append(
                    (str(item.get("brand", "")), str(item.get("version", "")))
                )
    he = ua_data.get("highEntropy") or {}
    return {
        "brands": norm_brands,
        "mobile": ua_data.get("mobile"),
        "platform": ua_data.get("platform"),
        "platformVersion": he.get("platformVersion") if isinstance(he, dict) else None,
        "architecture": he.get("architecture") if isinstance(he, dict) else None,
        "bitness": he.get("bitness") if isinstance(he, dict) else None,
    }


def _extract_webgl_pair(probe: dict[str, Any]) -> tuple[str, str]:
    webgl = probe.get("webgl") or {}
    vendor = str(webgl.get("unmaskedVendor") or webgl.get("vendor") or "")
    renderer = str(webgl.get("unmaskedRenderer") or webgl.get("renderer") or "")
    return vendor, renderer


def _extract_longitudinal_signature(probe: dict[str, Any]) -> dict[str, Any]:
    screen = probe.get("screen") or {}
    window = probe.get("window") or {}
    canvas = probe.get("canvas") or {}
    audio = probe.get("audio") or {}
    rects = probe.get("clientRects") or {}
    vendor, renderer = _extract_webgl_pair(probe)
    return {
        "userAgent": str(probe.get("userAgent") or ""),
        "userAgentData": _normalize_ua_data(probe.get("userAgentData")),
        "screen": (
            screen.get("width"),
            screen.get("height"),
            screen.get("availWidth"),
            screen.get("availHeight"),
            screen.get("colorDepth"),
        ),
        "outerWindow": (window.get("outerWidth"), window.get("outerHeight")),
        "hardwareConcurrency": probe.get("hardwareConcurrency"),
        "deviceMemory": probe.get("deviceMemory"),
        "webgl": (vendor, renderer),
        "canvasHash": str(canvas.get("hash1") or ""),
        "audioHash": str(audio.get("hash") or ""),
        "clientRectsHash": str(rects.get("hash") or ""),
    }


def _make_criterion(
    cid: int,
    key: str,
    name: str,
    *,
    status: str,
    details: dict[str, Any] | None = None,
    issues: list[str] | None = None,
) -> dict[str, Any]:
    passed: bool | None
    if status == "pass":
        passed = True
    elif status == "fail":
        passed = False
    else:
        passed = None
    return {
        "id": cid,
        "key": key,
        "name": name,
        "status": status,
        "passed": passed,
        "details": details or {},
        "issues": issues or [],
    }


def _eval_external_suite(
    cid: int,
    key: str,
    name: str,
    result: dict[str, Any] | None,
    *,
    require_zero_warnings: bool = False,
) -> dict[str, Any]:
    if result is None:
        return _make_criterion(cid, key, name, status="skip", details={"reason": "not executed"})
    issues: list[str] = []
    if not bool(result.get("passed")):
        issues.append(str(result.get("error") or result.get("detail") or f"{key} failed"))
    if "returncode" in result and int(result["returncode"]) != 0:
        issues.append(f"non-zero exit code: {result['returncode']}")
    if require_zero_warnings and int(result.get("runtime_warnings", 0)) > 0:
        issues.append(f"RuntimeWarning count > 0: {result['runtime_warnings']}")
    return _make_criterion(
        cid,
        key,
        name,
        status="pass" if not issues else "fail",
        details=dict(result),
        issues=issues,
    )


def evaluate_verification_report(
    *,
    engine: str,
    longitudinal_runs: list[dict[str, Any]],
    sibling_probe: dict[str, Any] | None = None,
    expected_timezone: str = "",
    expected_os: str = "macos",
    cpp_test_result: dict[str, Any] | None = None,
    python_test_result: dict[str, Any] | None = None,
    e2e_results: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure 14-point evaluation engine implementing plan Section 6 criteria."""
    criteria: list[dict[str, Any]] = []
    primary = longitudinal_runs[0] if longitudinal_runs else None

    # 1. C++ core unit tests
    criteria.append(
        _eval_external_suite(1, *CRITERIA_SPECS[0][1:], cpp_test_result)
    )

    # 2. Longitudinal cold-boot stability
    if not longitudinal_runs:
        criteria.append(
            _make_criterion(
                2,
                *CRITERIA_SPECS[1][1:],
                status="fail",
                issues=["no browser probe runs collected"],
            )
        )
    elif len(longitudinal_runs) < 2:
        criteria.append(
            _make_criterion(
                2,
                *CRITERIA_SPECS[1][1:],
                status="fail",
                details={"runs": len(longitudinal_runs)},
                issues=["at least 2 cold-boot runs are required to verify longitudinal stability"],
            )
        )
    else:
        base_sig = _extract_longitudinal_signature(longitudinal_runs[0])
        drifts: list[dict[str, Any]] = []
        issues_2: list[str] = []
        for idx, run_probe in enumerate(longitudinal_runs[1:], start=1):
            cur_sig = _extract_longitudinal_signature(run_probe)
            for field_name, base_val in base_sig.items():
                cur_val = cur_sig[field_name]
                if cur_val != base_val:
                    drifts.append(
                        {
                            "run": idx,
                            "field": field_name,
                            "expected": base_val,
                            "actual": cur_val,
                        }
                    )
                    issues_2.append(
                        f"run {idx} drifted on {field_name}: {base_val!r} != {cur_val!r}"
                    )
        criteria.append(
            _make_criterion(
                2,
                *CRITERIA_SPECS[1][1:],
                status="pass" if not issues_2 else "fail",
                details={"runs": len(longitudinal_runs), "drifts": drifts},
                issues=issues_2,
            )
        )

    # 3. Sibling diversity (2 isolated profiles)
    if primary is None:
        criteria.append(
            _make_criterion(
                3,
                *CRITERIA_SPECS[2][1:],
                status="fail",
                issues=["missing primary profile probe"],
            )
        )
    elif sibling_probe is None:
        criteria.append(
            _make_criterion(
                3,
                *CRITERIA_SPECS[2][1:],
                status="skip",
                details={"reason": "sibling profile probe not provided"},
            )
        )
    else:
        sig_a = _extract_longitudinal_signature(primary)
        sig_b = _extract_longitudinal_signature(sibling_probe)
        issues_3: list[str] = []
        for hash_field in ("canvasHash", "audioHash", "clientRectsHash"):
            va, vb = sig_a[hash_field], sig_b[hash_field]
            if not va or not vb:
                issues_3.append(f"{hash_field} missing ({va!r} vs {vb!r})")
            elif va == vb:
                issues_3.append(f"sibling collision on {hash_field}: {va!r}")

        hw_fields = ("webgl", "screen", "outerWindow", "hardwareConcurrency")
        hw_diffs = {f: (sig_a[f] != sig_b[f]) for f in hw_fields}
        if not any(hw_diffs.values()):
            issues_3.append(
                "sibling profiles exposed identical hardware specs (webgl/screen/outerWindow/hardwareConcurrency)"
            )
        criteria.append(
            _make_criterion(
                3,
                *CRITERIA_SPECS[2][1:],
                status="pass" if not issues_3 else "fail",
                details={
                    "hash_diffs": {
                        f: (sig_a[f] != sig_b[f])
                        for f in ("canvasHash", "audioHash", "clientRectsHash")
                    },
                    "hardware_diffs": hw_diffs,
                },
                issues=issues_3,
            )
        )

    # 4. Main thread vs WebWorker parity
    if primary is None:
        criteria.append(
            _make_criterion(4, *CRITERIA_SPECS[3][1:], status="fail", issues=["missing probe"])
        )
    else:
        worker = primary.get("worker")
        issues_4: list[str] = []
        if not isinstance(worker, dict) or worker.get("error"):
            issues_4.append(
                f"worker probe failed: {worker.get('error') if isinstance(worker, dict) else 'missing'}"
            )
        else:
            pairs = (
                ("userAgent", primary.get("userAgent"), worker.get("userAgent")),
                (
                    "hardwareConcurrency",
                    primary.get("hardwareConcurrency"),
                    worker.get("hardwareConcurrency"),
                ),
                ("deviceMemory", primary.get("deviceMemory"), worker.get("deviceMemory")),
                ("languages", primary.get("languages"), worker.get("languages")),
                ("timezone", primary.get("timezone"), worker.get("timezone")),
            )
            for field_name, main_val, worker_val in pairs:
                if main_val != worker_val:
                    issues_4.append(
                        f"worker mismatch on {field_name}: main={main_val!r} worker={worker_val!r}"
                    )
        criteria.append(
            _make_criterion(
                4,
                *CRITERIA_SPECS[3][1:],
                status="pass" if not issues_4 else "fail",
                details={"worker": worker},
                issues=issues_4,
            )
        )

    # 5. Native prototype chain & toString()
    if primary is None:
        criteria.append(
            _make_criterion(5, *CRITERIA_SPECS[4][1:], status="fail", issues=["missing probe"])
        )
    else:
        nts = primary.get("nativeToString") or {}
        issues_5: list[str] = []
        required_native = ("webdriverDescriptorGet", "canvasToDataURL")
        for key_name in required_native:
            val = str(nts.get(key_name) or "")
            if "[native code]" not in val:
                issues_5.append(f"{key_name} is not [native code]: {val!r}")
        for opt_key in ("canvasGetImageData", "webglGetParameter"):
            if opt_key in nts and nts[opt_key]:
                if "[native code]" not in str(nts[opt_key]):
                    issues_5.append(f"{opt_key} is not [native code]: {nts[opt_key]!r}")
        criteria.append(
            _make_criterion(
                5,
                *CRITERIA_SPECS[4][1:],
                status="pass" if not issues_5 else "fail",
                details={"nativeToString": nts},
                issues=issues_5,
            )
        )

    # 6. CDP / navigator.webdriver stealth
    if primary is None:
        criteria.append(
            _make_criterion(6, *CRITERIA_SPECS[5][1:], status="fail", issues=["missing probe"])
        )
    else:
        cdp = primary.get("cdpStealth") or {}
        issues_6: list[str] = []
        if cdp.get("webdriver") is not False:
            issues_6.append(f"navigator.webdriver is not false: {cdp.get('webdriver')!r}")
        cdc_vars = list(cdp.get("cdcVars") or [])
        if cdc_vars:
            issues_6.append(f"residual automation globals found: {cdc_vars}")
        if bool(cdp.get("runtimeEnableTriggered")):
            issues_6.append("CDP Runtime.enable side-channel probe triggered")
        criteria.append(
            _make_criterion(
                6,
                *CRITERIA_SPECS[5][1:],
                status="pass" if not issues_6 else "fail",
                details={"cdpStealth": cdp},
                issues=issues_6,
            )
        )

    # 7. Canvas double-readback idempotency & solid-background preservation
    if primary is None:
        criteria.append(
            _make_criterion(7, *CRITERIA_SPECS[6][1:], status="fail", issues=["missing probe"])
        )
    else:
        canvas = primary.get("canvas") or {}
        issues_7: list[str] = []
        h1 = str(canvas.get("hash1") or "")
        h2 = str(canvas.get("hash2") or "")
        if not h1 or not h2:
            issues_7.append("canvas readback hashes missing")
        elif h1 != h2 or canvas.get("idempotent") is not True:
            issues_7.append(f"canvas double readback not idempotent: {h1!r} != {h2!r}")
        if canvas.get("solidBgPreserved") is not True:
            issues_7.append(
                f"solid background pixels altered: got {canvas.get('solidBgPixels')!r}, "
                f"expected {canvas.get('solidBgExpected')!r}"
            )
        criteria.append(
            _make_criterion(
                7,
                *CRITERIA_SPECS[6][1:],
                status="pass" if not issues_7 else "fail",
                details={"canvas": canvas},
                issues=issues_7,
            )
        )

    # 8. Media codec parity (H.264 / AAC)
    if primary is None:
        criteria.append(
            _make_criterion(8, *CRITERIA_SPECS[7][1:], status="fail", issues=["missing probe"])
        )
    else:
        codecs = primary.get("mediaCodecs") or {}
        issues_8: list[str] = []
        h264 = str(codecs.get("h264") or "")
        if h264 != "probably":
            issues_8.append(f"H.264 canPlayType expected 'probably', got {h264!r}")
        if "aac" in codecs and str(codecs.get("aac") or "") not in ("probably", "maybe"):
            issues_8.append(f"AAC canPlayType unsupported: {codecs.get('aac')!r}")
        criteria.append(
            _make_criterion(
                8,
                *CRITERIA_SPECS[7][1:],
                status="pass" if not issues_8 else "fail",
                details={"mediaCodecs": codecs},
                issues=issues_8,
            )
        )

    # 9. OS / GPU coherence
    if primary is None:
        criteria.append(
            _make_criterion(9, *CRITERIA_SPECS[8][1:], status="fail", issues=["missing probe"])
        )
    else:
        vendor, renderer = _extract_webgl_pair(primary)
        issues_9: list[str] = []
        combined_lower = f"{vendor} {renderer}".lower()
        if not renderer:
            issues_9.append("WebGL renderer string is empty")
        if expected_os.lower() in ("macos", "mac"):
            if "direct3d11" in combined_lower or "direct3d" in combined_lower or "d3d11" in combined_lower:
                issues_9.append(f"macOS persona leaked Windows Direct3D renderer: {renderer!r}")
            eng_norm = engine.strip().lower()
            if eng_norm in CHROMIUM_ENGINES:
                if "angle metal renderer" not in renderer.lower():
                    issues_9.append(
                        f"macOS Chromium expected 'ANGLE Metal Renderer', got {renderer!r}"
                    )
            elif eng_norm == "camoufox":
                if "angle (" in combined_lower:
                    issues_9.append(
                        f"macOS Camoufox/Firefox leaked Chromium ANGLE string: {renderer!r}"
                    )
        criteria.append(
            _make_criterion(
                9,
                *CRITERIA_SPECS[8][1:],
                status="pass" if not issues_9 else "fail",
                details={"vendor": vendor, "renderer": renderer, "expected_os": expected_os},
                issues=issues_9,
            )
        )

    # 10. Screen / Window geometry invariants
    if primary is None:
        criteria.append(
            _make_criterion(10, *CRITERIA_SPECS[9][1:], status="fail", issues=["missing probe"])
        )
    else:
        screen = primary.get("screen") or {}
        win = primary.get("window") or {}
        issues_10: list[str] = []
        try:
            iw, ow = float(win["innerWidth"]), float(win["outerWidth"])
            aw, sw = float(screen["availWidth"]), float(screen["width"])
            ih, oh = float(win["innerHeight"]), float(win["outerHeight"])
            ah, sh = float(screen["availHeight"]), float(screen["height"])
        except (KeyError, TypeError, ValueError) as exc:
            issues_10.append(f"missing or non-numeric geometry fields: {exc}")
        else:
            if min(iw, ow, aw, sw, ih, oh, ah, sh) <= 0:
                issues_10.append(
                    f"non-positive geometry dimension: inner=({iw},{ih}) outer=({ow},{oh}) "
                    f"avail=({aw},{ah}) screen=({sw},{sh})"
                )
            if not (iw <= ow <= aw <= sw):
                issues_10.append(
                    f"horizontal geometry invariant violated: innerWidth({iw}) <= outerWidth({ow}) "
                    f"<= availWidth({aw}) <= screen.width({sw})"
                )
            if not (ih <= oh <= ah <= sh):
                issues_10.append(
                    f"vertical geometry invariant violated: innerHeight({ih}) <= outerHeight({oh}) "
                    f"<= availHeight({ah}) <= screen.height({sh})"
                )
        criteria.append(
            _make_criterion(
                10,
                *CRITERIA_SPECS[9][1:],
                status="pass" if not issues_10 else "fail",
                details={"screen": screen, "window": win},
                issues=issues_10,
            )
        )

    # 11. Timezone alignment & WebRTC RFC1918 leak check
    if primary is None:
        criteria.append(
            _make_criterion(11, *CRITERIA_SPECS[10][1:], status="fail", issues=["missing probe"])
        )
    else:
        tz = str(primary.get("timezone") or "")
        rtc_ips = [str(ip) for ip in (primary.get("webrtcIps") or [])]
        leaked_ips = [ip for ip in rtc_ips if is_private_or_linklocal_ip(ip)]
        issues_11: list[str] = []
        if not tz:
            issues_11.append("Intl.DateTimeFormat resolved timezone is empty")
        elif expected_timezone and tz != expected_timezone:
            issues_11.append(
                f"timezone mismatch: got {tz!r}, expected {expected_timezone!r}"
            )
        if leaked_ips:
            issues_11.append(f"WebRTC RFC1918/link-local IP leak detected: {leaked_ips}")
        criteria.append(
            _make_criterion(
                11,
                *CRITERIA_SPECS[10][1:],
                status="pass" if not issues_11 else "fail",
                details={
                    "timezone": tz,
                    "expected_timezone": expected_timezone,
                    "webrtcIps": rtc_ips,
                    "leakedIps": leaked_ips,
                },
                issues=issues_11,
            )
        )

    # 12. browser_infra regression suite
    criteria.append(
        _eval_external_suite(
            12,
            *CRITERIA_SPECS[11][1:],
            python_test_result,
            require_zero_warnings=True,
        )
    )

    # 13 & 14. External E2E acceptance records (offline/provided results only)
    e2e = e2e_results or {}
    criteria.append(
        _eval_external_suite(13, *CRITERIA_SPECS[12][1:], e2e.get("outlook"))
    )
    criteria.append(
        _eval_external_suite(14, *CRITERIA_SPECS[13][1:], e2e.get("muse"))
    )

    passed_count = sum(1 for c in criteria if c["status"] == "pass")
    failed_count = sum(1 for c in criteria if c["status"] == "fail")
    skipped_count = sum(1 for c in criteria if c["status"] == "skip")
    evaluated_count = passed_count + failed_count
    core_browser = [c for c in criteria if 2 <= c["id"] <= 11]
    core_passed = sum(1 for c in core_browser if c["status"] == "pass")
    core_evaluated = sum(1 for c in core_browser if c["status"] != "skip")

    return {
        "schema_version": 1,
        "engine": engine,
        "summary": {
            "total": len(criteria),
            "passed": passed_count,
            "failed": failed_count,
            "skipped": skipped_count,
            "evaluated": evaluated_count,
            "core_browser_passed": core_passed,
            "core_browser_evaluated": core_evaluated,
            "core_browser_total": len(core_browser),
            "overall_passed": failed_count == 0 and evaluated_count > 0,
            "full_14_passed": passed_count == 14 and failed_count == 0,
        },
        "criteria": criteria,
    }


_BROWSER_PROBE_JS = r"""async () => {
    const hashString = async (input) => {
        try {
            if (window.crypto && window.crypto.subtle) {
                const buf = await window.crypto.subtle.digest(
                    'SHA-256',
                    new TextEncoder().encode(input)
                );
                return Array.from(new Uint8Array(buf))
                    .map((b) => b.toString(16).padStart(2, '0'))
                    .join('')
                    .slice(0, 24);
            }
        } catch (_err) {}
        let h = 2166136261;
        for (let i = 0; i < input.length; i++) {
            h ^= input.charCodeAt(i);
            h = Math.imul(h, 16777619);
        }
        return (h >>> 0).toString(16).padStart(8, '0');
    };

    // 1. UserAgentData (Client Hints)
    let userAgentData = null;
    try {
        if (navigator.userAgentData) {
            let highEntropy = {};
            try {
                highEntropy = await navigator.userAgentData.getHighEntropyValues([
                    'architecture',
                    'bitness',
                    'model',
                    'platformVersion',
                    'fullVersionList',
                ]);
            } catch (_err) {}
            userAgentData = {
                brands: (navigator.userAgentData.brands || []).map((b) => ({
                    brand: b.brand,
                    version: b.version,
                })),
                mobile: Boolean(navigator.userAgentData.mobile),
                platform: String(navigator.userAgentData.platform || ''),
                highEntropy,
            };
        }
    } catch (_err) {}

    // 2. WebGL
    const webgl = {
        vendor: '',
        renderer: '',
        unmaskedVendor: '',
        unmaskedRenderer: '',
        maxTextureSize: null,
        maxViewportDims: null,
    };
    try {
        const cv = document.createElement('canvas');
        const gl = cv.getContext('webgl') || cv.getContext('experimental-webgl');
        if (gl) {
            webgl.vendor = String(gl.getParameter(gl.VENDOR) || '');
            webgl.renderer = String(gl.getParameter(gl.RENDERER) || '');
            webgl.maxTextureSize = gl.getParameter(gl.MAX_TEXTURE_SIZE);
            const vp = gl.getParameter(gl.MAX_VIEWPORT_DIMS);
            webgl.maxViewportDims = vp ? Array.from(vp) : null;
            const ext = gl.getExtension('WEBGL_debug_renderer_info');
            if (ext) {
                webgl.unmaskedVendor = String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || '');
                webgl.unmaskedRenderer = String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '');
            }
        }
    } catch (_err) {}

    // 3. Canvas double-readback idempotency & solid-background preservation
    const canvasInfo = {
        hash1: '',
        hash2: '',
        idempotent: false,
        solidBgExpected: [32, 64, 96, 255],
        solidBgPixels: [],
        solidBgPreserved: false,
    };
    try {
        const cv = document.createElement('canvas');
        cv.width = 260;
        cv.height = 80;
        const ctx = cv.getContext('2d');
        if (ctx) {
            // Flat solid opaque background
            ctx.fillStyle = 'rgb(32, 64, 96)';
            ctx.fillRect(0, 0, 260, 80);
            // Textured foreground restricted to left side so right side stays flat solid
            ctx.textBaseline = 'top';
            ctx.font = '15px Arial, sans-serif';
            const grad = ctx.createLinearGradient(8, 8, 170, 52);
            grad.addColorStop(0, '#ff6600');
            grad.addColorStop(1, '#0099cc');
            ctx.fillStyle = grad;
            ctx.fillRect(8, 8, 162, 44);
            ctx.fillStyle = '#063970';
            ctx.fillText('ChromiumCore#158!AaBb', 12, 16);
            ctx.fillStyle = 'rgba(102, 204, 0, 0.72)';
            ctx.fillText('ChromiumCore#158!AaBb', 14, 20);

            const d1 = cv.toDataURL('image/png');
            const d2 = cv.toDataURL('image/png');
            canvasInfo.hash1 = await hashString(d1);
            canvasInfo.hash2 = await hashString(d2);
            canvasInfo.idempotent = d1 === d2 && canvasInfo.hash1 === canvasInfo.hash2;

            const sampleCoords = [
                [215, 25],
                [230, 45],
                [245, 65],
            ];
            const sampled = [];
            let allMatch = true;
            for (const [sx, sy] of sampleCoords) {
                const px = Array.from(ctx.getImageData(sx, sy, 1, 1).data);
                sampled.push(px);
                if (
                    px[0] !== 32 ||
                    px[1] !== 64 ||
                    px[2] !== 96 ||
                    px[3] !== 255
                ) {
                    allMatch = false;
                }
            }
            canvasInfo.solidBgPixels = sampled;
            canvasInfo.solidBgPreserved = allMatch;
        }
    } catch (_err) {}

    // 4. WebAudio deterministic fingerprint
    const audioInfo = { hash: '', error: '' };
    try {
        const OAC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (OAC) {
            const ctx = new OAC(1, 5000, 44100);
            const osc = ctx.createOscillator();
            osc.type = 'triangle';
            osc.frequency.setValueAtTime(10000, 0);
            const comp = ctx.createDynamicsCompressor();
            comp.threshold.setValueAtTime(-50, 0);
            comp.knee.setValueAtTime(40, 0);
            comp.ratio.setValueAtTime(12, 0);
            comp.attack.setValueAtTime(0, 0);
            comp.release.setValueAtTime(0.25, 0);
            osc.connect(comp);
            comp.connect(ctx.destination);
            osc.start(0);
            const rendered = await ctx.startRendering();
            let acc = '';
            try {
                const ch = rendered.getChannelData(0);
                for (let i = 4500; i < 4700; i++) {
                    acc += ch[i].toFixed(7) + ',';
                }
            } catch (_xrayErr) {
                // Firefox Playwright isolated worlds restrict direct TypedArray indexing across Xrays.
                try {
                    const localCopy = new Float32Array(200);
                    rendered.copyFromChannel(localCopy, 0, 4500);
                    for (let i = 0; i < localCopy.length; i++) {
                        acc += localCopy[i].toFixed(7) + ',';
                    }
                } catch (_copyErr) {
                    acc = await new Promise((resolve) => {
                        const evtName = '__antidetect_audio_probe_' + Math.random().toString(36).slice(2);
                        const onDone = (e) => {
                            window.removeEventListener(evtName, onDone);
                            resolve(String((e && e.detail) || ''));
                        };
                        window.addEventListener(evtName, onDone);
                        const s = document.createElement('script');
                        s.textContent = `
                            (async () => {
                                try {
                                    const OAC2 = window.OfflineAudioContext || window.webkitOfflineAudioContext;
                                    const c2 = new OAC2(1, 5000, 44100);
                                    const o2 = c2.createOscillator();
                                    o2.type = 'triangle';
                                    o2.frequency.setValueAtTime(10000, 0);
                                    const cp2 = c2.createDynamicsCompressor();
                                    cp2.threshold.setValueAtTime(-50, 0);
                                    cp2.knee.setValueAtTime(40, 0);
                                    cp2.ratio.setValueAtTime(12, 0);
                                    cp2.attack.setValueAtTime(0, 0);
                                    cp2.release.setValueAtTime(0.25, 0);
                                    o2.connect(cp2);
                                    cp2.connect(c2.destination);
                                    o2.start(0);
                                    const buf2 = await c2.startRendering();
                                    const d2 = buf2.getChannelData(0);
                                    let out = '';
                                    for (let i = 4500; i < 4700; i++) out += d2[i].toFixed(7) + ',';
                                    window.dispatchEvent(new CustomEvent(${JSON.stringify(evtName)}, { detail: out }));
                                } catch (_e) {
                                    window.dispatchEvent(new CustomEvent(${JSON.stringify(evtName)}, { detail: '' }));
                                }
                            })();
                        `;
                        (document.head || document.documentElement).appendChild(s);
                        s.remove();
                    });
                }
            }
            if (acc) {
                audioInfo.hash = await hashString(acc);
            } else {
                audioInfo.error = 'empty audio sample slice';
            }
        } else {
            audioInfo.error = 'OfflineAudioContext unavailable';
        }
    } catch (err) {
        audioInfo.error = String(err);
    }

    // 5. ClientRects fingerprint
    const rectsInfo = { hash: '', raw: null };
    try {
        const el = document.createElement('div');
        el.style.cssText =
            'position:fixed;left:13.33px;top:17.77px;font:14.5px Arial,sans-serif;padding:3.25px 7.5px;border:1px solid #000;';
        el.textContent = 'ClientRectsProbe#158-MWgQ';
        document.body.appendChild(el);
        const r = el.getBoundingClientRect();
        rectsInfo.raw = {
            x: r.x,
            y: r.y,
            width: r.width,
            height: r.height,
            top: r.top,
            left: r.left,
            right: r.right,
            bottom: r.bottom,
        };
        el.remove();
        rectsInfo.hash = await hashString(JSON.stringify(rectsInfo.raw));
    } catch (_err) {}

    // 6. WebWorker parity probe
    let workerInfo = null;
    try {
        const workerSrc = `
            self.onmessage = () => {
                self.postMessage({
                    userAgent: navigator.userAgent,
                    hardwareConcurrency: navigator.hardwareConcurrency ?? null,
                    deviceMemory: typeof navigator.deviceMemory === 'number' ? navigator.deviceMemory : null,
                    languages: Array.from(navigator.languages || [navigator.language]),
                    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
                });
            };
        `;
        const blobUrl = URL.createObjectURL(
            new Blob([workerSrc], { type: 'application/javascript' })
        );
        workerInfo = await new Promise((resolve) => {
            const w = new Worker(blobUrl);
            const timer = setTimeout(() => {
                try { w.terminate(); } catch (_e) {}
                URL.revokeObjectURL(blobUrl);
                resolve({ error: 'worker timeout' });
            }, 3000);
            w.onmessage = (evt) => {
                clearTimeout(timer);
                try { w.terminate(); } catch (_e) {}
                URL.revokeObjectURL(blobUrl);
                resolve(evt.data);
            };
            w.onerror = (evt) => {
                clearTimeout(timer);
                try { w.terminate(); } catch (_e) {}
                URL.revokeObjectURL(blobUrl);
                resolve({ error: String(evt.message || 'worker error') });
            };
            w.postMessage('ping');
        });
    } catch (err) {
        workerInfo = { error: String(err) };
    }

    // 7. Native prototype & toString() checks
    const wdDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'webdriver');
    const nativeToString = {
        webdriverDescriptorGet: wdDesc && wdDesc.get ? Function.prototype.toString.call(wdDesc.get) : '',
        canvasToDataURL: Function.prototype.toString.call(HTMLCanvasElement.prototype.toDataURL),
        canvasGetImageData: Function.prototype.toString.call(CanvasRenderingContext2D.prototype.getImageData),
        webglGetParameter:
            typeof WebGLRenderingContext !== 'undefined'
                ? Function.prototype.toString.call(WebGLRenderingContext.prototype.getParameter)
                : '',
    };

    // 8. CDP / webdriver stealth checks
    const cdcPattern = /^(cdc_|\$cdc_|__webdriver|__selenium|__driver_evaluate|__fxdriver)/;
    const cdcVars = [];
    for (const key of Object.getOwnPropertyNames(window)) {
        if (cdcPattern.test(key)) cdcVars.push('window.' + key);
    }
    for (const key of Object.getOwnPropertyNames(document)) {
        if (cdcPattern.test(key)) cdcVars.push('document.' + key);
    }
    let runtimeEnableTriggered = false;
    try {
        const probeErr = new Error('cdp-runtime-probe');
        Object.defineProperty(probeErr, 'stack', {
            configurable: true,
            get() {
                runtimeEnableTriggered = true;
                return '';
            },
        });
        console.debug(probeErr);
    } catch (_err) {}

    // 9. Media codec parity
    const videoEl = document.createElement('video');
    const audioEl = document.createElement('audio');
    const mediaCodecs = {
        h264: videoEl.canPlayType('video/mp4; codecs="avc1.42E01E"'),
        aac: audioEl.canPlayType('audio/mp4; codecs="mp4a.40.2"'),
        vp9: videoEl.canPlayType('video/webm; codecs="vp9"'),
    };

    // 10. WebRTC ICE candidate local IP probe
    const rtcIps = new Set();
    try {
        const pc = new RTCPeerConnection({ iceServers: [] });
        pc.createDataChannel('verify-probe');
        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);
        await new Promise((resolve) => {
            const timer = setTimeout(resolve, 1200);
            pc.onicecandidate = (evt) => {
                if (!evt || !evt.candidate) {
                    clearTimeout(timer);
                    resolve();
                    return;
                }
                const m = evt.candidate.candidate.match(/(\d{1,3}(?:\.\d{1,3}){3})/);
                if (m) rtcIps.add(m[1]);
            };
        });
        pc.close();
    } catch (_err) {}

    return {
        userAgent: navigator.userAgent,
        platform: navigator.platform,
        languages: Array.from(navigator.languages || [navigator.language]),
        hardwareConcurrency: navigator.hardwareConcurrency ?? null,
        deviceMemory: typeof navigator.deviceMemory === 'number' ? navigator.deviceMemory : null,
        userAgentData,
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
        timezoneOffset: new Date().getTimezoneOffset(),
        screen: {
            width: screen.width,
            height: screen.height,
            availWidth: screen.availWidth,
            availHeight: screen.availHeight,
            colorDepth: screen.colorDepth,
            pixelDepth: screen.pixelDepth,
        },
        window: {
            innerWidth: window.innerWidth,
            innerHeight: window.innerHeight,
            outerWidth: window.outerWidth,
            outerHeight: window.outerHeight,
            dpr: window.devicePixelRatio || 1,
        },
        webgl,
        canvas: canvasInfo,
        audio: audioInfo,
        clientRects: rectsInfo,
        worker: workerInfo,
        nativeToString,
        cdpStealth: {
            webdriver: navigator.webdriver,
            cdcVars,
            runtimeEnableTriggered,
        },
        mediaCodecs,
        webrtcIps: Array.from(rtcIps),
    };
}"""


def collect_browser_probe(page: Any) -> dict[str, Any]:
    """Execute the standardized browser fingerprint probe against a live Playwright/Patchright page."""
    return dict(page.evaluate(_BROWSER_PROBE_JS))


@contextmanager
def _local_probe_server() -> Iterator[str]:
    """Run an ephemeral localhost HTTP server so Worker/Audio/crypto.subtle run in a secure context."""
    html_bytes = (
        b"<!doctype html><html><head><meta charset='utf-8'><title>Probe</title></head>"
        b"<body><main id='probe-root'>Antidetect Verification Probe</main></body></html>"
    )

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.end_headers()
            self.wfile.write(html_bytes)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}/probe"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _ensure_repo_on_sys_path() -> None:
    root_str = str(REPO_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)


@contextmanager
def _open_isolated_probe_page(
    *,
    engine: str,
    profile_id: str,
    user_data_dir: Path,
    profiles_root: Path,
    headless: bool,
    target_os: str,
    executable_path: str | None = None,
) -> Iterator[Any]:
    """Launch an isolated temp profile session without touching `~/.antidetect_profiles/`."""
    _ensure_repo_on_sys_path()
    try:
        from browser_infra.contracts import BrowserSessionConfig
        from browser_infra.plugins import default_registry
        from browser_infra.runtime import AntidetectRuntime

        registry = default_registry()
        if hasattr(registry, "resolve_engine"):
            runtime = AntidetectRuntime(registry=registry)
            engine_options: dict[str, Any] = {}
            if executable_path:
                engine_options["executable_path"] = executable_path
            cfg_kwargs: dict[str, Any] = {
                "profile_id": profile_id,
                "user_data_dir": user_data_dir,
                "engine": engine,
                "network_spec": "direct",
                "headless": headless,
                "persist_fingerprint": True,
                "target_os": target_os,
                "profiles_root": profiles_root,
            }
            if hasattr(BrowserSessionConfig, "__dataclass_fields__") and "engine_options" in BrowserSessionConfig.__dataclass_fields__:
                cfg_kwargs["engine_options"] = engine_options
            cfg = BrowserSessionConfig(**cfg_kwargs)
            with runtime.open_session(cfg) as session:
                yield session.page
            return
    except ImportError:
        pass

    # Fallback directly to signup_kit.browser_runner when engine plugin layer is unavailable
    from signup_kit.browser_runner import launch_isolated_context

    with launch_isolated_context(
        engine=engine,
        user_data_dir=user_data_dir,
        headless=headless,
        persist_fingerprint=True,
        target_os=target_os,
    ) as ctx:
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        yield page


def _run_local_cpp_tests() -> dict[str, Any]:
    native_dir = REPO_ROOT / "chromium_core" / "native"
    if not (native_dir / "Makefile").is_file():
        return {"passed": False, "returncode": 1, "error": "chromium_core/native/Makefile not found"}
    proc = subprocess.run(
        ["make", "-C", str(native_dir), "test"],
        capture_output=True,
        text=True,
        check=False,
    )
    return {
        "passed": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip()[-1000:],
        "stderr": proc.stderr.strip()[-1000:],
    }


def _run_local_python_tests() -> dict[str, Any]:
    proc = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            "unittest",
            "discover",
            "-s",
            str(REPO_ROOT / "tests"),
            "-p",
            "test_browser_infra.py",
            "-q",
        ],
        capture_output=True,
        text=True,
        check=False,
        env={"PYTHONPATH": str(REPO_ROOT), "PATH": "/usr/bin:/bin:/usr/local/bin"},
    )
    return {
        "passed": proc.returncode == 0,
        "returncode": proc.returncode,
        "runtime_warnings": 0 if proc.returncode == 0 else 1,
        "stderr": proc.stderr.strip()[-1000:],
    }


def run_live_verification(
    *,
    engine: str,
    runs: int = 3,
    headless: bool = True,
    expected_os: str = "macos",
    expected_timezone: str = "",
    include_suite_checks: bool = False,
    executable_path: str | None = None,
) -> dict[str, Any]:
    """Execute live browser verification using isolated temporary profile directories."""
    run_count = max(1, int(runs))
    longitudinal_runs: list[dict[str, Any]] = []
    sibling_probe: dict[str, Any] | None = None

    with tempfile.TemporaryDirectory(prefix="chromium_verify_") as tmp:
        tmp_root = Path(tmp)
        profile_a_dir = tmp_root / "verify_profile_a" / "browser_data"
        profile_b_dir = tmp_root / "verify_profile_b" / "browser_data"
        profile_a_dir.mkdir(parents=True, exist_ok=True)
        profile_b_dir.mkdir(parents=True, exist_ok=True)

        with _local_probe_server() as probe_url:
            for _ in range(run_count):
                with _open_isolated_probe_page(
                    engine=engine,
                    profile_id="verify_profile_a",
                    user_data_dir=profile_a_dir,
                    profiles_root=tmp_root,
                    headless=headless,
                    target_os=expected_os,
                    executable_path=executable_path,
                ) as page:
                    page.goto(probe_url, wait_until="domcontentloaded", timeout=30000)
                    longitudinal_runs.append(collect_browser_probe(page))

            with _open_isolated_probe_page(
                engine=engine,
                profile_id="verify_profile_b",
                user_data_dir=profile_b_dir,
                profiles_root=tmp_root,
                headless=headless,
                target_os=expected_os,
                executable_path=executable_path,
            ) as page:
                page.goto(probe_url, wait_until="domcontentloaded", timeout=30000)
                sibling_probe = collect_browser_probe(page)

    cpp_res = _run_local_cpp_tests() if include_suite_checks else None
    py_res = _run_local_python_tests() if include_suite_checks else None

    report = evaluate_verification_report(
        engine=engine,
        longitudinal_runs=longitudinal_runs,
        sibling_probe=sibling_probe,
        expected_timezone=expected_timezone,
        expected_os=expected_os,
        cpp_test_result=cpp_res,
        python_test_result=py_res,
    )
    report["live_meta"] = {
        "isolated_temp_profiles": True,
        "runs_collected": len(longitudinal_runs),
        "sibling_collected": sibling_probe is not None,
        "headless": headless,
    }
    return report


def build_synthetic_pass_fixtures() -> dict[str, Any]:
    """Build deterministic clean synthetic fixtures that satisfy all 14 criteria."""
    profile_a: dict[str, Any] = {
        "userAgent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "platform": "MacIntel",
        "languages": ["en-US", "en"],
        "hardwareConcurrency": 8,
        "deviceMemory": 8,
        "userAgentData": {
            "brands": [
                {"brand": "Google Chrome", "version": "158"},
                {"brand": "Not.A/Brand", "version": "99"},
            ],
            "mobile": False,
            "platform": "macOS",
            "highEntropy": {
                "architecture": "x86",
                "bitness": "64",
                "platformVersion": "15.8.0",
            },
        },
        "timezone": "America/New_York",
        "timezoneOffset": 300,
        "screen": {
            "width": 1728,
            "height": 1117,
            "availWidth": 1728,
            "availHeight": 1057,
            "colorDepth": 24,
            "pixelDepth": 24,
        },
        "window": {
            "innerWidth": 1440,
            "innerHeight": 820,
            "outerWidth": 1440,
            "outerHeight": 900,
            "dpr": 2,
        },
        "webgl": {
            "vendor": "WebKit",
            "renderer": "WebKit WebGL",
            "unmaskedVendor": "Google Inc. (Apple)",
            "unmaskedRenderer": "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)",
            "maxTextureSize": 16384,
            "maxViewportDims": [16384, 16384],
        },
        "canvas": {
            "hash1": "a1b2c3d4e5f60718293a4b5c",
            "hash2": "a1b2c3d4e5f60718293a4b5c",
            "idempotent": True,
            "solidBgExpected": [32, 64, 96, 255],
            "solidBgPixels": [[32, 64, 96, 255], [32, 64, 96, 255], [32, 64, 96, 255]],
            "solidBgPreserved": True,
        },
        "audio": {"hash": "11223344556677889900aabb", "error": ""},
        "clientRects": {
            "hash": "aa11bb22cc33dd44ee55ff66",
            "raw": {"x": 13.3301, "y": 17.7701, "width": 182.4501, "height": 24.5001},
        },
        "worker": {
            "userAgent": (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
            ),
            "hardwareConcurrency": 8,
            "deviceMemory": 8,
            "languages": ["en-US", "en"],
            "timezone": "America/New_York",
        },
        "nativeToString": {
            "webdriverDescriptorGet": "function get webdriver() { [native code] }",
            "canvasToDataURL": "function toDataURL() { [native code] }",
            "canvasGetImageData": "function getImageData() { [native code] }",
            "webglGetParameter": "function getParameter() { [native code] }",
        },
        "cdpStealth": {
            "webdriver": False,
            "cdcVars": [],
            "runtimeEnableTriggered": False,
        },
        "mediaCodecs": {
            "h264": "probably",
            "aac": "probably",
            "vp9": "probably",
        },
        "webrtcIps": [],
    }

    profile_b = copy.deepcopy(profile_a)
    profile_b["hardwareConcurrency"] = 12
    profile_b["deviceMemory"] = 16
    profile_b["screen"] = {
        "width": 1920,
        "height": 1080,
        "availWidth": 1920,
        "availHeight": 1020,
        "colorDepth": 24,
        "pixelDepth": 24,
    }
    profile_b["window"] = {
        "innerWidth": 1366,
        "innerHeight": 780,
        "outerWidth": 1366,
        "outerHeight": 854,
        "dpr": 2,
    }
    profile_b["webgl"]["unmaskedVendor"] = "Google Inc. (Intel)"
    profile_b["webgl"]["unmaskedRenderer"] = (
        "ANGLE (Intel, ANGLE Metal Renderer: Intel(R) UHD Graphics 630, Unspecified Version)"
    )
    profile_b["canvas"]["hash1"] = "ffeeddccbbaa998877665544"
    profile_b["canvas"]["hash2"] = "ffeeddccbbaa998877665544"
    profile_b["audio"]["hash"] = "99887766554433221100ffee"
    profile_b["clientRects"]["hash"] = "11aa22bb33cc44dd55ee66ff"
    profile_b["worker"]["hardwareConcurrency"] = 12
    profile_b["worker"]["deviceMemory"] = 16

    return {
        "engine": "chromium-antidetect",
        "longitudinal_runs": [
            copy.deepcopy(profile_a),
            copy.deepcopy(profile_a),
            copy.deepcopy(profile_a),
        ],
        "sibling_probe": profile_b,
        "expected_timezone": "America/New_York",
        "expected_os": "macos",
        "cpp_test_result": {"passed": True, "returncode": 0},
        "python_test_result": {"passed": True, "returncode": 0, "runtime_warnings": 0},
        "e2e_results": {
            "outlook": {"passed": True, "detail": "synthetic fixture pass"},
            "muse": {"passed": True, "detail": "synthetic fixture pass"},
        },
    }


def run_self_test() -> dict[str, Any]:
    """Run offline self-test asserting both full 14/14 PASS and per-criterion FAIL detection."""
    checks: list[dict[str, Any]] = []

    def _record(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})

    # Baseline 14/14 pass
    base = build_synthetic_pass_fixtures()
    pass_report = evaluate_verification_report(**base)
    _record(
        "synthetic_full_14_pass",
        pass_report["summary"]["full_14_passed"] is True
        and pass_report["summary"]["passed"] == 14
        and pass_report["summary"]["failed"] == 0,
        f"passed={pass_report['summary']['passed']}/14",
    )

    # Targeted negative mutations for all 14 criteria
    mutations: list[tuple[int, str, Any]] = [
        (1, "cpp_failure", lambda f: f["cpp_test_result"].update({"passed": False, "returncode": 1})),
        (2, "longitudinal_canvas_drift", lambda f: f["longitudinal_runs"][2]["canvas"].update({"hash1": "drifted"})),
        (3, "sibling_canvas_collision", lambda f: f["sibling_probe"]["canvas"].update({"hash1": f["longitudinal_runs"][0]["canvas"]["hash1"]})),
        (4, "worker_hc_mismatch", lambda f: f["longitudinal_runs"][0]["worker"].update({"hardwareConcurrency": 4})),
        (5, "non_native_tostring", lambda f: f["longitudinal_runs"][0]["nativeToString"].update({"canvasToDataURL": "function () { return 'hooked'; }"})),
        (6, "cdp_webdriver_leak", lambda f: f["longitudinal_runs"][0]["cdpStealth"].update({"webdriver": True, "runtimeEnableTriggered": True})),
        (7, "canvas_non_idempotent", lambda f: f["longitudinal_runs"][0]["canvas"].update({"idempotent": False, "solidBgPreserved": False})),
        (8, "missing_h264_codec", lambda f: f["longitudinal_runs"][0]["mediaCodecs"].update({"h264": ""})),
        (9, "macos_direct3d11_leak", lambda f: f["longitudinal_runs"][0]["webgl"].update({"unmaskedRenderer": "ANGLE (NVIDIA Direct3D11 vs_5_0)"})),
        (10, "window_exceeds_avail", lambda f: f["longitudinal_runs"][0]["window"].update({"outerWidth": 2000})),
        (11, "webrtc_rfc1918_leak", lambda f: f["longitudinal_runs"][0]["webrtcIps"].append("192.168.1.42")),
        (12, "python_runtime_warning", lambda f: f["python_test_result"].update({"runtime_warnings": 1})),
        (13, "outlook_e2e_fail", lambda f: f["e2e_results"]["outlook"].update({"passed": False})),
        (14, "muse_e2e_fail", lambda f: f["e2e_results"]["muse"].update({"passed": False})),
    ]

    for target_cid, mut_name, mutator in mutations:
        fx = build_synthetic_pass_fixtures()
        mutator(fx)
        rep = evaluate_verification_report(**fx)
        crit = next(c for c in rep["criteria"] if c["id"] == target_cid)
        ok = crit["status"] == "fail" and rep["summary"]["overall_passed"] is False
        _record(f"fail_detect_{target_cid:02d}_{mut_name}", ok, f"status={crit['status']}")

    all_ok = all(c["ok"] for c in checks)
    return {
        "ok": all_ok,
        "mode": "self-test",
        "assertions_total": len(checks),
        "assertions_passed": sum(1 for c in checks if c["ok"]),
        "checks": checks,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="14-point Chromium/Camoufox antidetect verification harness."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline 14-point evaluator assertions with synthetic pass/fail fixtures.",
    )
    parser.add_argument(
        "--engine",
        choices=["camoufox", "patchright-chrome", "chromium-antidetect"],
        default="chromium-antidetect",
        help="Browser engine to test in live verification mode.",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=3,
        help="Number of cold-boot runs for longitudinal stability check (default: 3).",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Launch browser in headless mode.",
    )
    parser.add_argument(
        "--expected-os",
        default="macos",
        help="Expected OS persona for GPU coherence check (default: macos).",
    )
    parser.add_argument(
        "--expected-timezone",
        default="",
        help="Optional expected IANA timezone (e.g. America/New_York).",
    )
    parser.add_argument(
        "--executable-path",
        default=None,
        help="Optional explicit Chromium binary path for chromium-antidetect.",
    )
    parser.add_argument(
        "--include-suite-checks",
        action="store_true",
        help="Also run local C++ (criterion 1) and browser_infra Python tests (criterion 12).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output structured JSON report to stdout.",
    )
    return parser


def _format_human_report(report: dict[str, Any]) -> str:
    if report.get("mode") == "self-test":
        status = "PASS" if report["ok"] else "FAIL"
        lines = [
            f"[verify_chromium_binary:self-test] {status} "
            f"({report['assertions_passed']}/{report['assertions_total']})"
        ]
        for chk in report["checks"]:
            mark = "OK" if chk["ok"] else "FAIL"
            lines.append(f"  [{mark}] {chk['name']}: {chk['detail']}")
        return "\n".join(lines)

    s = report["summary"]
    lines = [
        f"[verify_chromium_binary:{report['engine']}] "
        f"passed={s['passed']} failed={s['failed']} skipped={s['skipped']} "
        f"(core browser {s['core_browser_passed']}/{s['core_browser_evaluated']})"
    ]
    for c in report["criteria"]:
        tag = c["status"].upper()
        lines.append(f"  [{tag:4s}] #{c['id']:02d} {c['name']}")
        for issue in c.get("issues", []):
            lines.append(f"         - {issue}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        result = run_self_test()
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(_format_human_report(result))
        return 0 if result["ok"] else 1

    report = run_live_verification(
        engine=args.engine,
        runs=args.runs,
        headless=args.headless,
        expected_os=args.expected_os,
        expected_timezone=args.expected_timezone,
        include_suite_checks=args.include_suite_checks,
        executable_path=args.executable_path,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(_format_human_report(report))
    return 0 if report["summary"]["overall_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
