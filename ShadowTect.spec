# -*- mode: python ; coding: utf-8 -*-
import os


project_root = SPECPATH
onefile = os.environ.get("SHADOWTECT_ONEFILE") == "1"
datas = [
    (os.path.join(project_root, "shadowtect_gui", "resources", "icons"), "shadowtect_gui/resources/icons"),
    (os.path.join(project_root, "shadowtect_gui", "styles", "theme.qss"), "shadowtect_gui/styles"),
    (os.path.join(project_root, "app", "database", "schema.sql"), "app/database"),
    (os.path.join(project_root, "shadowtect.ico"), "."),
]

a = Analysis(
    [os.path.join(project_root, "shadowtect_gui", "main.py")],
    pathex=[project_root],
    binaries=[],
    datas=datas,
    hiddenimports=[
        "shadowtect_gui.dialogs.report_preview",
        "matplotlib.backends.backend_qtagg",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

if onefile:
    app = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name="ShadowTect",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=True,
        upx_exclude=[],
        runtime_tmpdir=None,
        console=False,
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=os.path.join(project_root, "shadowtect.ico"),
    )
else:
    app = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="ShadowTect",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=True,
        upx_exclude=[],
        console=False,
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=os.path.join(project_root, "shadowtect.ico"),
    )
    collection = COLLECT(
        app,
        a.binaries,
        a.datas,
        strip=False,
        upx=True,
        upx_exclude=[],
        name="ShadowTect",
    )
