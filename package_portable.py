"""Build the Windows portable archive from the PyInstaller onedir output."""
from hashlib import file_digest
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


def include(path):
    parts = path.parts
    if parts[:2] != ("_internal", "PySide6"):
        return True
    # This Qt Widgets application uses the Windows and offscreen backends.
    allowed_plugins = {
        "plugins/platforms/qwindows.dll", "plugins/platforms/qoffscreen.dll",
        "plugins/styles/qmodernwindowsstyle.dll",
    }
    name = "/".join(parts[2:])
    return (name in allowed_plugins or name == "translations/qtbase_ko.qm"
            or (len(parts) == 3 and (name in {
                "Qt6Core.dll", "Qt6Gui.dll", "Qt6Widgets.dll", "Qt6Network.dll",
                "QtCore.pyd", "QtGui.pyd", "QtWidgets.pyd", "QtNetwork.pyd", "pyside6.abi3.dll"
            } or name.startswith(("MSVCP", "VCRUNTIME")))))


def main():
    root = Path(__file__).resolve().parent
    binary = root / "dist" / "RouterDiagnostics"
    if not (binary / "RouterDiagnostics.exe").is_file():
        raise FileNotFoundError("Build the onedir executable first.")
    target = binary.parent / "DK-Router-Diagnostics-0.1.0-windows-x64.zip"
    with ZipFile(target, "w", ZIP_DEFLATED) as archive:
        for file in sorted(binary.rglob("*")):
            relative = file.relative_to(binary)
            if file.is_file() and include(relative):
                archive.write(file, relative)
        for name in ("시작하기.txt", "README.md", "FIELD-TEST.md", "THIRD-PARTY.md"):
            archive.write(root / name, name)
        for file in sorted((root / "licenses").glob("*.txt")):
            archive.write(file, file.relative_to(root))
    with target.open("rb") as stream:
        digest = file_digest(stream, "sha256").hexdigest()
    target.with_suffix(".sha256").write_text(f"{digest}  {target.name}\n", encoding="ascii")
    print(target)


if __name__ == "__main__":
    main()
