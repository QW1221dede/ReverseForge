#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
============================================================================
 打包脚本 · 生成 Windows 桌面程序
============================================================================

    python build.py            生成 dist/ReverseForge/ReverseForge.exe（目录版）
    python build.py --onefile  单文件版（启动慢 5-10 秒，但只有一个 exe）

为什么默认用「目录版」：
    单文件版每次启动都要把几百 MB 解压到临时目录，tkinter 应用启动会慢
    到让人以为卡死；目录版双击即开，且脚本目录是可见的（用户能自己加脚本）。
============================================================================
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
BUILD = ROOT / "build"
ICON = BUILD / "app.ico"

PY = r"E:\Tools\Python312\python.exe"
if not Path(PY).exists():
    PY = sys.executable


def make_icon() -> bool:
    """图标：深蓝渐变圆角底 + 白色箭头穿透断线（突破 / 逆锻）。"""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        print("! 没装 Pillow，跳过图标")
        return False

    ICON.parent.mkdir(parents=True, exist_ok=True)
    S = 256
    SS = 4                       # 超采样，圆角和斜边更干净
    W = S * SS

    # 垂直渐变
    top, bot = (37, 99, 235), (23, 58, 168)
    grad = Image.new("RGB", (1, W))
    for y in range(W):
        t = y / (W - 1)
        grad.putpixel((0, y), tuple(int(a + (b - a) * t)
                                    for a, b in zip(top, bot)))
    grad = grad.resize((W, W))

    # 圆角遮罩
    mask = Image.new("L", (W, W), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [0, 0, W - 1, W - 1], radius=int(W * 0.225), fill=255)

    img = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    img.paste(grad, (0, 0), mask)
    d = ImageDraw.Draw(img)

    cx = W // 2
    tip = int(W * 0.175)         # 箭头顶
    shoulder = int(W * 0.395)    # 箭头两翼
    half = int(W * 0.205)        # 翼半宽
    stem = int(W * 0.072)        # 杆半宽
    foot = int(W * 0.855)        # 杆底（穿过断线）
    d.polygon([
        (cx, tip),
        (cx + half, shoulder), (cx + stem, shoulder),
        (cx + stem, foot), (cx - stem, foot),
        (cx - stem, shoulder), (cx - half, shoulder),
    ], fill=(255, 255, 255, 255))

    # 断线：被箭头压住中间，视觉上"穿破"
    ly = int(W * 0.735)
    lh = int(W * 0.055)
    gap = int(W * 0.135)
    d.rounded_rectangle([int(W * 0.135), ly, cx - gap, ly + lh],
                        radius=lh // 2, fill=(255, 255, 255, 240))
    d.rounded_rectangle([cx + gap, ly, int(W * 0.865), ly + lh],
                        radius=lh // 2, fill=(255, 255, 255, 240))

    img = img.resize((S, S), Image.LANCZOS)
    img.save(ICON, sizes=[(16, 16), (24, 24), (32, 32), (48, 48),
                          (64, 64), (128, 128), (256, 256)])
    print(f"✓ 图标 {ICON}")
    return True


def run_build(onefile: bool = False) -> int:
    if BUILD.exists():
        shutil.rmtree(BUILD, ignore_errors=True)
    BUILD.mkdir(parents=True, exist_ok=True)
    has_icon = make_icon()

    cmd = [
        PY, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--windowed" if onefile else "--windowed",
        "--onefile" if onefile else "--onedir",
        "--name", "ReverseForge",
        "--distpath", str(DIST),
        "--workpath", str(BUILD / "pyi"),
        "--specpath", str(BUILD),
        "--add-data", f"{ROOT / 'scripts'};scripts",
        "--add-data", f"{ROOT / 'rf' / 'ui' / 'web.html'};rf/ui",
        # 拖拽靠 tkdnd 的原生二进制，必须一起收进去，否则 exe 里拖不了
        "--collect-data", "tkinterdnd2",
        "--hidden-import", "tkinterdnd2",
        "--collect-submodules", "rf",
        "--hidden-import", "Crypto.Cipher.AES",
        "--hidden-import", "Crypto.Cipher.ChaCha20_Poly1305",
        "--hidden-import", "Crypto.Protocol.KDF",
        # 资源里 jpg 改后缀冒充 .png 时用它转码（可选能力，缺了只是少一条修复路径）
        "--hidden-import", "PIL.Image",
        "--exclude-module", "numpy",
        "--exclude-module", "matplotlib",
        "--exclude-module", "pandas",
        "--exclude-module", "scipy",
    ]
    if has_icon:
        cmd += ["--icon", str(ICON)]
    cmd.append(str(ROOT / "run.py"))

    print("$", " ".join(cmd))
    r = subprocess.run(cmd, cwd=str(ROOT))
    if r.returncode != 0:
        print("✗ 打包失败")
        return r.returncode

    exe = (DIST / "ReverseForge.exe") if onefile else (DIST / "ReverseForge" / "ReverseForge.exe")
    if exe.exists():
        size = exe.stat().st_size / 1048576
        total = sum(f.stat().st_size for f in exe.parent.rglob("*") if f.is_file()) / 1048576
        print(f"\n✓ 产物：{exe}")
        print(f"  exe {size:.1f} MB，" + ("" if onefile else f"整目录 {total:.1f} MB"))
    else:
        print("✗ 没找到 exe，检查 PyInstaller 输出")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run_build("--onefile" in sys.argv))
