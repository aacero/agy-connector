#!/usr/bin/env python3
"""Generate crisp Agy Connector PNG icons (16x16, 48x48, 128x128) using Python stdlib."""

from __future__ import annotations

import math
from pathlib import Path
import struct
import zlib


def _chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def _encode_png(width: int, height: int, rgba: bytearray) -> bytes:
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        start = y * stride
        raw.extend(rgba[start : start + stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + _chunk(b"IEND", b"")
    )


def _clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if v < lo else (hi if v > hi else v)


def _blend(dst: tuple[float, float, float, float], src: tuple[float, float, float, float]) -> tuple[float, float, float, float]:
    sr, sg, sb, sa = src
    dr, dg, db, da = dst
    out_a = sa + da * (1.0 - sa)
    if out_a <= 1e-6:
        return (0.0, 0.0, 0.0, 0.0)
    out_r = (sr * sa + dr * da * (1.0 - sa)) / out_a
    out_g = (sg * sa + dg * da * (1.0 - sa)) / out_a
    out_b = (sb * sa + db * da * (1.0 - sa)) / out_a
    return (out_r, out_g, out_b, out_a)


def _dist_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    dx, dy = bx - ax, by - ay
    denom = dx * dx + dy * dy
    if denom <= 1e-9:
        return math.hypot(px - ax, py - ay)
    t = _clamp(((px - ax) * dx + (py - ay) * dy) / denom)
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def _rounded_rect_sdf(x: float, y: float, half_w: float, half_h: float, r: float) -> float:
    qx = abs(x) - (half_w - r)
    qy = abs(y) - (half_h - r)
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r


def render_icon(size: int) -> bytes:
    """Render an anti-aliased rounded badge with a stylized 'A' + link-node glyph."""
    rgba = bytearray(size * size * 4)
    samples = 4 if size <= 48 else 2
    inv_s = 1.0 / samples

    for y in range(size):
        for x in range(size):
            acc_r = acc_g = acc_b = acc_a = 0.0
            for sy in range(samples):
                for sx in range(samples):
                    u = (x + (sx + 0.5) * inv_s) / size
                    v = (y + (sy + 0.5) * inv_s) / size
                    cx, cy = u - 0.5, v - 0.5

                    # Background rounded square: deep slate-indigo gradient
                    sdf = _rounded_rect_sdf(cx, cy, 0.45, 0.45, 0.12)
                    bg_alpha = _clamp(0.5 - sdf * size)
                    if bg_alpha > 0.0:
                        t = _clamp((u * 0.55 + v * 0.65))
                        r = 22 + (38 - 22) * t
                        g = 32 + (58 - 32) * t
                        b = 58 + (116 - 58) * t
                        px = (r / 255.0, g / 255.0, b / 255.0, bg_alpha)
                    else:
                        px = (0.0, 0.0, 0.0, 0.0)

                    # Subtle top-left accent ring
                    border_band = 1.0 - _clamp(abs(sdf + 0.015) * size * 1.1)
                    if border_band > 0.0 and bg_alpha > 0.0:
                        px = _blend(px, (0.42, 0.68, 1.0, 0.35 * border_band))

                    # Stylized "A" legs (terminal + browser bridge)
                    stroke = 0.068 if size <= 16 else 0.056
                    d_left = _dist_segment(u, v, 0.50, 0.21, 0.25, 0.77)
                    d_right = _dist_segment(u, v, 0.50, 0.21, 0.75, 0.77)
                    d_bar = _dist_segment(u, v, 0.36, 0.58, 0.64, 0.58)
                    d_glyph = min(d_left, d_right, d_bar)
                    glyph_alpha = _clamp(0.5 - (d_glyph - stroke) * size)
                    if glyph_alpha > 0.0:
                        # Bright cyan-white gradient along the A
                        gt = _clamp((v - 0.20) / 0.60)
                        gr = (145 + (238 - 145) * (1.0 - gt)) / 255.0
                        gg = (218 + (246 - 218) * (1.0 - gt)) / 255.0
                        gb = 1.0
                        px = _blend(px, (gr, gg, gb, glyph_alpha))

                    # Emerald live-link dot at the apex
                    d_dot = math.hypot(u - 0.50, v - 0.22)
                    dot_r = 0.075 if size <= 16 else 0.064
                    dot_alpha = _clamp(0.5 - (d_dot - dot_r) * size)
                    if dot_alpha > 0.0:
                        px = _blend(px, (0.20, 0.85, 0.58, dot_alpha))

                    acc_r += px[0]
                    acc_g += px[1]
                    acc_b += px[2]
                    acc_a += px[3]

            n = samples * samples
            idx = (y * size + x) * 4
            rgba[idx] = int(round(_clamp(acc_r / n) * 255))
            rgba[idx + 1] = int(round(_clamp(acc_g / n) * 255))
            rgba[idx + 2] = int(round(_clamp(acc_b / n) * 255))
            rgba[idx + 3] = int(round(_clamp(acc_a / n) * 255))

    return _encode_png(size, size, rgba)


def main() -> None:
    out_dir = Path(__file__).resolve().parent.parent / "extension" / "assets"
    out_dir.mkdir(parents=True, exist_ok=True)
    for size in (16, 48, 128):
        target = out_dir / f"icon-{size}.png"
        target.write_bytes(render_icon(size))
        print(f"wrote {target} ({size}x{size}, {target.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
