# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for Myrtana. Folder build (not onefile): dist\Myrtana\.
# Build from the project root:
#   crypto\v2\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean ^
#       --distpath build\installer\dist --workpath build\installer\work build\installer\myrtana.spec
#
# Only build\installer\myrtana_launcher.py is frozen. The project modules are analysed (to collect
# their third-party and stdlib dependencies) but removed from the PYZ and shipped as source files
# under <_internal>\tools and <_internal>\crypto\v2, so their __file__ layout is the same as in a
# source run. See myrtana_launcher.py.

import glob
import os

ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))
V2 = os.path.join(ROOT, "crypto", "v2")
TOOLS = os.path.join(ROOT, "tools")
ASSETS = os.path.join(ROOT, "assets")

EXCLUDE_V2 = {"gen_negative_vectors.py", "run_net_tests.py"}
v2_files = sorted(
    p for p in glob.glob(os.path.join(V2, "*.py"))
    if not os.path.basename(p).startswith(("test_", "nettest_"))
    and os.path.basename(p) not in EXCLUDE_V2)
tools_files = [os.path.join(TOOLS, "myrtana_app.py"), os.path.join(TOOLS, "run_node_ui.py")]

project_modules = {os.path.splitext(os.path.basename(p))[0] for p in v2_files + tools_files}

datas = [(p, "crypto/v2") for p in v2_files]
datas.append((os.path.join(V2, "bip39_english.txt"), "crypto/v2"))
datas += [(p, "tools") for p in tools_files]
for name in ("myrtana_icon_tg_16.png", "myrtana_icon_tg_32.png", "myrtana_icon_tg_256.png"):
    datas.append((os.path.join(ASSETS, name), "assets"))

icon = os.path.join(ASSETS, "myrtana_tg.ico")

a = Analysis(
    [os.path.join(SPECPATH, "myrtana_launcher.py")],
    pathex=[V2, TOOLS],
    binaries=[],
    datas=datas,
    hiddenimports=sorted(project_modules) + [
        "tkinter", "tkinter.ttk", "tkinter.messagebox", "tkinter.filedialog",
        "configparser", "webbrowser", "runpy"],
    hookspath=[],
    runtime_hooks=[],
    excludes=["pytest", "PyInstaller"],
    noarchive=False,
)

# Project modules run from the shipped sources, not from the PYZ.
a.pure = [e for e in a.pure if e[0].split(".")[0] not in project_modules]

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Myrtana",
    debug=False,
    strip=False,
    upx=False,
    console=False,
    icon=icon if os.path.isfile(icon) else None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="Myrtana",
)
