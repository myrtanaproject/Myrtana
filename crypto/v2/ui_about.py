"""About tab of the Myrtana app.

Shows the project logo (left) and, to its right, the name, version, a short help text, the
license and the contacts. The site, the mail address and the license text are clickable and open
with webbrowser.open; the addresses are constants and no user input goes into them. The tab does
not need an open node and shows no node data (no path, password or recovery phrase).

Pure functions (about_lines, open_link, load_logo_path, logo_loadable, window_icon_path,
window_icon_paths, set_window_icon) work without a display.
"""

import os
import webbrowser

APP_NAME = "Myrtana"
APP_VERSION = "1.0"            # one constant; release version shown in the About tab
SITE_URL = "https://myrtanaproject.blogspot.com/"
CONTACT_EMAIL = "myrtanaproject@gmail.com"
MAILTO_URL = "mailto:" + CONTACT_EMAIL
LICENSE_URL = "https://www.gnu.org/licenses/agpl-3.0.html"

# The only addresses open_link may open.
ALLOWED_URLS = (SITE_URL, MAILTO_URL, LICENSE_URL)

# crypto\v2\ui_about.py -> project root is two folders up (independent of the working dir)
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LOGO_PATH = os.path.join(PROJECT_ROOT, "assets", "myrtana_icon_tg_256.png")
# Window icon sizes, in the order passed
# to root.iconphoto.
WINDOW_ICON_FILES = ("myrtana_icon_tg_16.png", "myrtana_icon_tg_32.png", "myrtana_icon_tg_256.png")
LOGO_SUBSAMPLE = 3            # show the 256 px logo at about 85 px (target: about 96 px)

# ------------------------------------------------------------------ texts (English)

TAB_ABOUT = "About"
VERSION_FMT = "Version %s"
HELP_LINES = (
    "Keys are stored only on your node.",
    "The project runs no servers.",
    "Messages travel over Tor.",
)
LICENSE_LINE = "License: GNU Affero General Public License v3.0 (AGPL-3.0)"
LICENSE_LINK_LABEL = "License text:"
CONTACTS_HEADER = "Contacts"
SITE_LABEL = "Site:"
EMAIL_LABEL = "Email:"
ERR_OPEN_LINK = "Could not open the link."

LINK_COLOR = "#0645ad"

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def about_lines():
    """The About text as a list of lines (no node data)."""
    return [APP_NAME, VERSION_FMT % APP_VERSION, ""] + list(HELP_LINES) + [
        "", LICENSE_LINE, "%s %s" % (LICENSE_LINK_LABEL, LICENSE_URL),
        "", CONTACTS_HEADER, "%s %s" % (SITE_LABEL, SITE_URL),
        "%s %s" % (EMAIL_LABEL, CONTACT_EMAIL)]


def open_link(url, opener=webbrowser.open):
    """Open url with opener -> (ok, text). text is "" on success, else ERR_OPEN_LINK
    (no path, no exception text)."""
    # Only the fixed addresses in ALLOWED_URLS may be opened.
    if url not in ALLOWED_URLS:
        return False, ERR_OPEN_LINK
    try:
        ok = opener(url)
    except Exception:  # noqa: BLE001 — no exception text in the UI
        ok = False
    if ok is False:
        return False, ERR_OPEN_LINK
    return True, ""


def load_logo_path():
    """Resolved path of the logo file."""
    return LOGO_PATH


def logo_loadable(path):
    """True when path is a readable PNG file (checked without Tk)."""
    try:
        with open(path, "rb") as f:
            head = f.read(len(_PNG_SIGNATURE))
    except (OSError, TypeError, ValueError):
        return False
    return head == _PNG_SIGNATURE


def window_icon_path():
    """Path of the window icon: the same logo file as on the About tab."""
    return load_logo_path()


def window_icon_paths():
    """Paths of the window icon in three sizes, in the order passed to
    root.iconphoto: 16 px, 32 px, 256 px."""
    return tuple(os.path.join(PROJECT_ROOT, "assets", name) for name in WINDOW_ICON_FILES)


def _set_window_icon_multi(root, paths, image_factory):
    """Several sizes: load each readable PNG (missing or unreadable ones are skipped) and pass
    all loaded images to root.iconphoto(True, *imgs). False when none loads."""
    imgs = []
    for p in paths:
        try:
            if not logo_loadable(p):
                continue
            if image_factory is None:
                import tkinter as tk
                img = tk.PhotoImage(file=p, master=root)
            else:
                img = image_factory(p, root)
            imgs.append(img)
        except Exception:  # noqa: BLE001 — skip this size, no error text
            continue
    if not imgs:
        return False
    root.iconphoto(True, *imgs)
    root._myrtana_icons = tuple(imgs)          # keep references (kept from GC)
    root._myrtana_icon = imgs[0]
    return True


def set_window_icon(root, path=None, image_factory=None, paths=None):
    """Set the window icon of root to the PNG at path (default: window_icon_path()) with
    root.iconphoto(True, img). The image is kept on root (root._myrtana_icon). Returns True on
    success, False otherwise; never raises and shows nothing. image_factory(path, root) -> image
    replaces tkinter.PhotoImage in tests.
    paths — a sequence of PNG paths (e.g. window_icon_paths()); when given, path is
    ignored, every readable file is loaded and all images go to one root.iconphoto(True, ...)
    call (kept on root._myrtana_icons); missing or unreadable files are skipped."""
    try:
        if paths is not None:
            return _set_window_icon_multi(root, paths, image_factory)
        path = window_icon_path() if path is None else path
        if not logo_loadable(path):
            return False
        if image_factory is None:
            import tkinter as tk
            img = tk.PhotoImage(file=path, master=root)
        else:
            img = image_factory(path, root)
        root.iconphoto(True, img)
        root._myrtana_icon = img               # keep a reference (kept from GC)
        return True
    except Exception:  # noqa: BLE001 — default icon stays, no error text
        return False


class AboutTab:
    """Content of the About tab inside parent (a tk.Frame of the notebook): logo on the left,
    text on the right."""

    def __init__(self, parent, logo_path=None, opener=webbrowser.open):
        import tkinter as tk
        self._opener = opener
        self.logo = None                       # PhotoImage reference (kept from GC)
        path = load_logo_path() if logo_path is None else logo_path
        if logo_loadable(path):
            try:
                img = tk.PhotoImage(file=path)
                if LOGO_SUBSAMPLE > 1:
                    img = img.subsample(LOGO_SUBSAMPLE)
                self.logo = img
            except Exception:  # noqa: BLE001 — unreadable image: text instead
                self.logo = None

        body = tk.Frame(parent)
        body.pack(padx=16, pady=16, anchor="nw")
        left = tk.Frame(body)
        left.pack(side="left", anchor="n", padx=(0, 16))
        right = tk.Frame(body)
        right.pack(side="left", anchor="n", fill="x")

        if self.logo is not None:
            self.logo_label = tk.Label(left, image=self.logo)
            self.logo_label.image = self.logo  # keep a reference on the widget
        else:
            self.logo_label = tk.Label(left, text=APP_NAME, font=("TkDefaultFont", 20, "bold"))
        self.logo_label.pack(anchor="n")

        tk.Label(right, text=APP_NAME, font=("TkDefaultFont", 14, "bold")).pack(anchor="w")
        tk.Label(right, text=VERSION_FMT % APP_VERSION).pack(anchor="w", pady=(0, 8))
        for line in HELP_LINES:
            tk.Label(right, text=line, justify="left").pack(anchor="w")

        tk.Label(right, text=LICENSE_LINE, justify="left").pack(anchor="w", pady=(12, 0))
        self.license_link = self._link_row(tk, right, LICENSE_LINK_LABEL, LICENSE_URL,
                                           LICENSE_URL)

        tk.Label(right, text=CONTACTS_HEADER, font=("TkDefaultFont", 10, "bold")).pack(
            pady=(12, 2), anchor="w")
        self.site_link = self._link_row(tk, right, SITE_LABEL, SITE_URL, SITE_URL)
        self.email_link = self._link_row(tk, right, EMAIL_LABEL, CONTACT_EMAIL, MAILTO_URL)

        self.status = tk.Label(right, text="", fg="red")
        self.status.pack(pady=(8, 0), anchor="w")

    def _link_row(self, tk, parent, label, text, url):
        row = tk.Frame(parent)
        row.pack(anchor="w")
        tk.Label(row, text=label).pack(side="left")
        link = tk.Label(row, text=text, fg=LINK_COLOR, cursor="hand2",
                        font=("TkDefaultFont", 9, "underline"))
        link.pack(side="left", padx=(4, 0))
        link.bind("<Button-1>", lambda _e, u=url: self.open(u))
        return link

    def open(self, url):
        """Open one of the constant addresses; show ERR_OPEN_LINK on failure."""
        if url not in ALLOWED_URLS:
            return False
        ok, text = open_link(url, self._opener)
        self.status.config(text=text)
        return ok
