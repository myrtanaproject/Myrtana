"""Entry point of the frozen Myrtana build. PyInstaller freezes THIS file only.

The project code (tools\\myrtana_app.py, tools\\run_node_ui.py, crypto\\v2\\*.py) is shipped as
plain source files in the bundle folder (<_internal>\\tools, <_internal>\\crypto\\v2) and run from
there, so every module keeps the same __file__ layout as in a source run (ui_about finds
assets\\, bip39 finds bip39_english.txt, run_node_ui.V2_DIR is a real folder). No project file
is changed for the build.

Two modes of the same executable:
  * core mode — run_node_ui.spawn_core starts [sys.executable, <V2_DIR>\\core_entry.py, --pipe, X].
    In a frozen build sys.executable is Myrtana.exe, so this launcher acts as the interpreter for
    exactly that one script: argv[1] equal to the bundled core_entry.py -> run it as __main__.
  * app mode — anything else: run tools\\myrtana_app.py as __main__ with the given arguments.

Frozen build only:
  * MYRTANA_TOR_PATH and MYRTANA_OBFS4_PATH point to the bundled <exe dir>\\tor\\tor.exe and
    <exe dir>\\tor\\pluggable_transports\\lyrebird.exe (inherited by the core process);
  * the data folder chosen in the installer (myrtana.ini next to the exe, [Data] Folder) is
    applied by setting LOCALAPPDATA to its parent folder, because node_list, ui_node and the core
    use <LOCALAPPDATA>\\Myrtana. The folder name must be "Myrtana" (the installer enforces it).
    Links opened from the About tab get the original LOCALAPPDATA back.
"""

import os
import runpy
import sys

FROZEN = bool(getattr(sys, "frozen", False))
CORE_SCRIPT_NAME = "core_entry.py"
DATA_DIR_NAME = "Myrtana"
INI_NAME = "myrtana.ini"
ORIG_LOCALAPPDATA_ENV = "MYRTANA_ORIG_LOCALAPPDATA"


def _base_dir():
    """Folder that holds tools\\, crypto\\v2\\ and assets\\."""
    if FROZEN:
        return sys._MEIPASS  # noqa: SLF001 — PyInstaller bundle folder
    return os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def _exe_dir():
    return os.path.dirname(os.path.abspath(sys.executable))


def _fix_stdio():
    # Windowed build: no console, sys.stdout / sys.stderr are None.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115


def _set_tor_env():
    tor_dir = os.path.join(_exe_dir(), "tor")
    os.environ["MYRTANA_TOR_PATH"] = os.path.join(tor_dir, "tor.exe")
    os.environ["MYRTANA_OBFS4_PATH"] = os.path.join(tor_dir, "pluggable_transports",
                                                    "lyrebird.exe")


def _read_data_folder():
    """[Data] Folder from myrtana.ini next to the exe, environment variables expanded; or None."""
    import configparser
    path = os.path.join(_exe_dir(), INI_NAME)
    cp = configparser.ConfigParser(interpolation=None)
    try:
        with open(path, encoding="utf-8-sig") as f:
            cp.read_file(f)
        value = cp.get("Data", "Folder", fallback="").strip().strip('"')
    except (OSError, configparser.Error, UnicodeError):
        return None
    return os.path.expandvars(value) if value else None


def _apply_data_folder():
    if os.environ.get(ORIG_LOCALAPPDATA_ENV) is not None:
        return  # already applied by the parent process (core mode inherits the environment)
    folder = _read_data_folder()
    if not folder:
        return
    folder = os.path.abspath(folder)
    if os.path.basename(folder.rstrip("\\/")).lower() != DATA_DIR_NAME.lower():
        return
    orig = os.environ.get("LOCALAPPDATA", "")
    default = os.path.join(orig, DATA_DIR_NAME) if orig else ""
    if default and os.path.normcase(os.path.abspath(default)) == os.path.normcase(folder):
        return
    os.environ[ORIG_LOCALAPPDATA_ENV] = orig
    os.environ["LOCALAPPDATA"] = os.path.dirname(folder.rstrip("\\/"))
    _wrap_webbrowser(orig)


def _wrap_webbrowser(orig):
    """A browser started from the About tab must see the user's real LOCALAPPDATA."""
    import webbrowser
    inner = webbrowser.open

    def open_with_real_env(url, *args, **kwargs):
        moved = os.environ.get("LOCALAPPDATA")
        os.environ["LOCALAPPDATA"] = orig
        try:
            return inner(url, *args, **kwargs)
        finally:
            os.environ["LOCALAPPDATA"] = moved

    webbrowser.open = open_with_real_env


def main(argv=None):
    argv = list(sys.argv if argv is None else argv)
    base = _base_dir()
    v2_dir = os.path.join(base, "crypto", "v2")
    tools_dir = os.path.join(base, "tools")
    core_script = os.path.join(v2_dir, CORE_SCRIPT_NAME)
    if FROZEN:
        sys.dont_write_bytecode = True      # the install folder is read-only for the user
        _fix_stdio()
        _set_tor_env()
        _apply_data_folder()
    if len(argv) > 1 and os.path.normcase(os.path.abspath(argv[1])) == os.path.normcase(core_script):
        sys.path.insert(0, v2_dir)
        sys.argv = [core_script] + argv[2:]
        runpy.run_path(core_script, run_name="__main__")
        return 0
    app_script = os.path.join(tools_dir, "myrtana_app.py")
    sys.path.insert(0, tools_dir)
    sys.argv = [app_script] + argv[1:]
    runpy.run_path(app_script, run_name="__main__")
    return 0


if __name__ == "__main__":
    sys.exit(main())
