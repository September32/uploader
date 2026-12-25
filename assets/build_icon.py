"""构建 SSH 上传工具的应用图标。

从矢量源生成：
    assets/icon.svg   矢量母版（1024 × 1024）
    assets/icon.png   1024 × 1024 透明底位图
    assets/icon.ico   Windows 多尺寸图标（16 – 256）

依赖（仅重新生成图标时需要，运行程序本身不需要）：
    pip install PySide6 Pillow

用法：
    python assets/build_icon.py
"""

from __future__ import annotations

import math
import os
import sys
from io import BytesIO
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PIL import Image
from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QGuiApplication, QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

ASSETS = Path(__file__).resolve().parent
SIZE = 1024
ICO_SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]


def superellipse(a: float, steps: int = 160, power: float = 4.7, cx: float = 512, cy: float = 512) -> str:
    """返回以 (cx, cy) 为中心、半轴为 a 的 squircle 闭合路径。"""
    pts = []
    for i in range(steps):
        t = 2 * math.pi * i / steps
        c, s = math.cos(t), math.sin(t)
        x = cx + a * math.copysign(abs(c) ** (2 / power), c)
        y = cy + a * math.copysign(abs(s) ** (2 / power), s)
        pts.append(f"{x:.1f} {y:.1f}")
    return "M " + " L ".join(pts) + " Z"


TILE = superellipse(476)
RIM = superellipse(466)


def tile_mask(size: int, supersample: int = 4) -> Image.Image:
    """按 squircle 形状生成抗锯齿 alpha 蒙版（Qt 的 SVG 渲染器不支持 clipPath）。"""
    from PIL import ImageDraw

    k = size * supersample / 1024
    pts = []
    steps = 480
    for i in range(steps):
        t = 2 * math.pi * i / steps
        c, s = math.cos(t), math.sin(t)
        x = 512 + 476 * math.copysign(abs(c) ** (2 / 4.7), c)
        y = 512 + 476 * math.copysign(abs(s) ** (2 / 4.7), s)
        pts.append((x * k, y * k))
    mask = Image.new("L", (size * supersample, size * supersample), 0)
    ImageDraw.Draw(mask).polygon(pts, fill=255)
    return mask.resize((size, size), Image.Resampling.LANCZOS)


def build_svg() -> str:
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{SIZE}" height="{SIZE}" viewBox="0 0 1024 1024">
  <defs>
    <clipPath id="tileClip"><path d="{TILE}"/></clipPath>

    <!-- 底色：深靛蓝 → 宝蓝 → 青蓝 -->
    <linearGradient id="bg" gradientUnits="userSpaceOnUse" x1="150" y1="60" x2="880" y2="960">
      <stop offset="0" stop-color="#081040"/>
      <stop offset="0.32" stop-color="#10258F"/>
      <stop offset="0.62" stop-color="#1544C4"/>
      <stop offset="0.86" stop-color="#1275DA"/>
      <stop offset="1" stop-color="#0D9CDD"/>
    </linearGradient>

    <!-- 光效 -->
    <radialGradient id="gTop" gradientUnits="userSpaceOnUse" cx="270" cy="130" r="620">
      <stop offset="0" stop-color="#8FC2FF" stop-opacity="0.46"/>
      <stop offset="0.55" stop-color="#5B9BFF" stop-opacity="0.14"/>
      <stop offset="1" stop-color="#5B9BFF" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="gBottom" gradientUnits="userSpaceOnUse" cx="900" cy="910" r="560">
      <stop offset="0" stop-color="#7DEBFF" stop-opacity="0.55"/>
      <stop offset="0.5" stop-color="#3CC9FF" stop-opacity="0.16"/>
      <stop offset="1" stop-color="#3CC9FF" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="gDeep" gradientUnits="userSpaceOnUse" cx="40" cy="1000" r="640">
      <stop offset="0" stop-color="#030A2C" stop-opacity="0.62"/>
      <stop offset="0.6" stop-color="#030A2C" stop-opacity="0.18"/>
      <stop offset="1" stop-color="#030A2C" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="gCenter" gradientUnits="userSpaceOnUse" cx="512" cy="470" r="440">
      <stop offset="0" stop-color="#6FB1FF" stop-opacity="0.22"/>
      <stop offset="1" stop-color="#6FB1FF" stop-opacity="0"/>
    </radialGradient>

    <!-- 玻璃质感内描边 -->
    <linearGradient id="edge" gradientUnits="userSpaceOnUse" x1="200" y1="60" x2="850" y2="980">
      <stop offset="0" stop-color="#FFFFFF" stop-opacity="0.55"/>
      <stop offset="0.4" stop-color="#FFFFFF" stop-opacity="0.16"/>
      <stop offset="1" stop-color="#FFFFFF" stop-opacity="0.06"/>
    </linearGradient>

    <!-- 上传箭头：白 → 冰蓝 -->
    <linearGradient id="motif" gradientUnits="userSpaceOnUse" x1="512" y1="180" x2="512" y2="850">
      <stop offset="0" stop-color="#FFFFFF"/>
      <stop offset="0.55" stop-color="#F5FAFF"/>
      <stop offset="1" stop-color="#D6E9FF"/>
    </linearGradient>

    <!-- 已校验徽标 -->
    <linearGradient id="badgeFill" gradientUnits="userSpaceOnUse" x1="762" y1="156" x2="872" y2="278">
      <stop offset="0" stop-color="#86F7B8"/>
      <stop offset="0.45" stop-color="#2BD47A"/>
      <stop offset="1" stop-color="#06A45F"/>
    </linearGradient>
    <radialGradient id="badgeShine" gradientUnits="userSpaceOnUse" cx="786" cy="180" r="88">
      <stop offset="0" stop-color="#FFFFFF" stop-opacity="0.65"/>
      <stop offset="1" stop-color="#FFFFFF" stop-opacity="0"/>
    </radialGradient>

    <!-- 柔化阴影 -->
    <filter id="blurMotif" filterUnits="userSpaceOnUse" x="80" y="90" width="864" height="880">
      <feGaussianBlur stdDeviation="24"/>
    </filter>
    <filter id="blurBadge" filterUnits="userSpaceOnUse" x="640" y="90" width="344" height="330">
      <feGaussianBlur stdDeviation="15"/>
    </filter>
  </defs>

  <g clip-path="url(#tileClip)">
    <!-- 底板 -->
    <rect x="0" y="0" width="1024" height="1024" fill="url(#bg)"/>
    <circle cx="512" cy="470" r="440" fill="url(#gCenter)"/>
    <circle cx="270" cy="130" r="620" fill="url(#gTop)"/>
    <circle cx="900" cy="910" r="560" fill="url(#gBottom)"/>
    <circle cx="40" cy="1000" r="640" fill="url(#gDeep)"/>

    <!-- 背景信号环 -->
    <g fill="none" stroke="#FFFFFF" stroke-width="10">
      <circle cx="512" cy="512" r="352" stroke-opacity="0.05"/>
      <circle cx="512" cy="512" r="448" stroke-opacity="0.04"/>
    </g>

    <!-- 徽标投影 -->
    <g filter="url(#blurBadge)" opacity="0.36" transform="translate(0 16)">
      <circle cx="812" cy="212" r="72" fill="#02123F"/>
    </g>

    <!-- 上传箭头 + 托盘投影 -->
    <g transform="translate(0 26)" filter="url(#blurMotif)" opacity="0.42"
       fill="#041149" stroke="#041149" stroke-linecap="round" stroke-linejoin="round">
      <path d="M 332 424 L 512 236 L 692 424" fill="none" stroke-width="108"/>
      <path d="M 512 268 L 512 612" fill="none" stroke-width="108"/>
      <path d="M 262 600 L 262 724 A 74 74 0 0 0 336 798 L 688 798 A 74 74 0 0 0 762 724 L 762 600"
            fill="none" stroke-width="88"/>
    </g>

    <!-- 上传箭头 + 托盘 -->
    <g fill="none" stroke="url(#motif)" stroke-linecap="round" stroke-linejoin="round">
      <path d="M 512 268 L 512 612" stroke-width="108"/>
      <path d="M 332 424 L 512 236 L 692 424" stroke-width="108"/>
      <path d="M 262 600 L 262 724 A 74 74 0 0 0 336 798 L 688 798 A 74 74 0 0 0 762 724 L 762 600"
            stroke-width="88"/>
    </g>

    <!-- 绿色对勾徽标 -->
    <g>
      <circle cx="812" cy="212" r="72" fill="url(#badgeFill)"/>
      <circle cx="812" cy="212" r="72" fill="url(#badgeShine)"/>
      <path d="M 777 213 L 801 238 L 847 187" fill="none" stroke="#FFFFFF"
            stroke-width="18" stroke-linecap="round" stroke-linejoin="round"/>
    </g>

    <!-- 内边缘高光 -->
    <path d="{RIM}" fill="none" stroke="url(#edge)" stroke-width="9"/>
  </g>
</svg>
'''


def render(svg: str, size: int) -> Image.Image:
    app = QGuiApplication.instance() or QGuiApplication(sys.argv[:1])
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    if not renderer.isValid():
        raise RuntimeError("SVG 解析失败")
    image = QImage(size, size, QImage.Format_ARGB32_Premultiplied)
    image.fill(Qt.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.Antialiasing, True)
    painter.setRenderHint(QPainter.TextAntialiasing, True)
    renderer.render(painter)
    painter.end()
    from PySide6.QtCore import QBuffer, QIODevice

    buffer = QBuffer()
    buffer.open(QIODevice.WriteOnly)
    image.save(buffer, "PNG")
    return Image.open(BytesIO(bytes(buffer.data()))).convert("RGBA")


def main() -> None:
    svg = build_svg()
    (ASSETS / "icon.svg").write_text(svg, encoding="utf-8")

    # 2 倍渲染 + 蒙版裁切 + 下采样，边缘更干净
    hi = SIZE * 2
    big = render(svg, hi)
    big.putalpha(tile_mask(hi))
    master = big.resize((SIZE, SIZE), Image.Resampling.LANCZOS)
    master.save(ASSETS / "icon.png", optimize=True)

    frames = [master] + [master.resize((s, s), Image.Resampling.LANCZOS) for s in ICO_SIZES]
    master.save(
        ASSETS / "icon.ico",
        format="ICO",
        sizes=[(s, s) for s in ICO_SIZES],
        append_images=frames[1:],
    )

    print("icon.svg  ", (ASSETS / "icon.svg").stat().st_size, "bytes")
    print("icon.png  ", (ASSETS / "icon.png").stat().st_size, "bytes")
    print("icon.ico  ", (ASSETS / "icon.ico").stat().st_size, "bytes")


if __name__ == "__main__":
    main()
