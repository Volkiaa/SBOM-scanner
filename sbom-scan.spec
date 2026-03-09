# -*- mode: python ; coding: utf-8 -*-

"""
PyInstaller spec file for SBOM Scanner.

Build command:
    pyinstaller sbom-scan.spec

Output:
    dist/sbom-scan (Linux)
    dist/sbom-scan.exe (Windows)
    dist/sbom-scan (macOS)
"""

from PyInstaller.utils.hooks import collect_all, collect_submodules

# Collect all dependencies
requests_datas, requests_binaries, requests_hidden = collect_all('requests')
toml_datas, toml_binaries, toml_hidden = collect_all('toml')
packaging_datas, packaging_binaries, packaging_hidden = collect_all('packaging')

# Combine all collected data
datas = requests_datas + toml_datas + packaging_datas
binaries = requests_binaries + toml_binaries + packaging_binaries
hiddenimports = requests_hidden + toml_hidden + packaging_hidden

# Additional hidden imports for OSV client and generators
hiddenimports += collect_submodules('sbom_scanner.osv')
hiddenimports += collect_submodules('sbom_scanner.generator')
hiddenimports += collect_submodules('sbom_scanner.parsers')
hiddenimports += collect_submodules('sbom_scanner.scorer')
hiddenimports += collect_submodules('sbom_scanner.models')

# Add packaging.version explicitly (common issue)
hiddenimports += ['packaging.version', 'packaging.specifiers']

block_cipher = None

a = Analysis(
    ['src/sbom_scanner/cli.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='sbom-scan',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
