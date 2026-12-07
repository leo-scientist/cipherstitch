"""CipherStitch main window: Hide/Reveal switch, the Keys menu, Research mode switch and its
banner, the pages, the sheets over them and the drag-and-drop overlay."""

import sys
from collections.abc import Sequence
from pathlib import Path

from PySide6.QtCore import QEvent, QSize, Qt
from PySide6.QtGui import (
    QAction,
    QCloseEvent,
    QDragEnterEvent,
    QDragMoveEvent,
    QDropEvent,
    QKeySequence,
    QMoveEvent,
    QResizeEvent,
    QShowEvent,
)
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QMainWindow,
    QMenu,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from cipherstitch import service
from cipherstitch.extension_loader import Failure
from cipherstitch.gui import theme
from cipherstitch.gui.pages.hide_page import HidePage
from cipherstitch.gui.pages.keys_control import KeysControl
from cipherstitch.gui.pages.options_control import OptionsControl
from cipherstitch.gui.pages.reveal_page import RevealPage
from cipherstitch.gui.widgets.drop_overlay import DropOverlay, DropZone, format_names
from cipherstitch.gui.widgets.parameter_editor import ParameterEditor
from cipherstitch.gui.widgets.research_banner import ResearchBanner
from cipherstitch.gui.widgets.research_switch import ResearchSwitch
from cipherstitch.gui.widgets.segmented import SegmentedControl
from cipherstitch.gui.widgets.warning_list import WarningList
from cipherstitch.params.settings import Settings

APP_NAME = "CipherStitch"
RESEARCH_TITLE = f"{APP_NAME} — Research"
WINDOW_WIDTH = 800
WINDOW_MIN_HEIGHT = 640
_FRAME_MARGIN = 48  # the title bar, and a little room, above the screen's available area
KEYS = "Keys"
NEW_KEY_PAIR = "New key pair…"
GET_PUBLIC_KEY_BACK = "Get a public key back…"
_KEYS_ICON_SIZE = 17
_SWITCHES_SPACING = 4  # between the Keys menu and the Research switch, as the design has it
_HIDE = "hide"
_REVEAL = "reveal"
_printed_failures: tuple[Failure, ...] = ()  # already on stderr: the loader keeps one tuple


def failure_lines() -> tuple[str, ...]:
    """One line per extension that couldn't load, with its first problem, for Research mode.
    Every problem and the traceback go to stderr once per process, for the author."""
    global _printed_failures

    failures = service.extension_failures()

    if failures is not _printed_failures:
        _printed_failures = failures

        for failure in failures:
            _print_failure(failure)

    return tuple(f"Extension {f.extension} couldn't load: {f.brief}" for f in failures)


def _print_failure(failure: Failure) -> None:
    problems = (f"  {problem}" for problem in failure.problems)
    print(f"Extension {failure.extension} couldn't load:", *problems, sep="\n", file=sys.stderr)

    if failure.traceback is not None:
        print(failure.traceback, end="", file=sys.stderr)


def _dropped_file(event: QDropEvent | QDragEnterEvent | QDragMoveEvent) -> Path | None:
    urls = event.mimeData().urls()

    if len(urls) != 1 or not urls[0].isLocalFile():
        return None

    path = Path(urls[0].toLocalFile())

    return path if path.is_file() else None


class MainWindow(QMainWindow):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(APP_NAME)
        self.setFixedWidth(WINDOW_WIDTH)
        self._fit_screen()
        self._wanted_height = 0  # the last height the form asked for
        self._quits_when_idle = False  # closed during work: the app quits once the jobs end
        self.setAcceptDrops(True)

        root = QWidget()
        self._root = root
        root.setObjectName("root")
        self.mode = SegmentedControl([(_HIDE, "Hide", "eye-slash"), (_REVEAL, "Reveal", "eye")])
        self.keys_button = self._keys_button()
        self.research_switch = ResearchSwitch()
        self.research_banner = ResearchBanner()
        self.extension_failures = WarningList(top_margin=0)  # Research mode's, under its banner
        switches = QHBoxLayout()
        switches.setSpacing(_SWITCHES_SPACING)
        switches.addWidget(self.keys_button)
        switches.addWidget(self.research_switch)
        header = QHBoxLayout()
        header.setSpacing(16)
        header.addWidget(self.mode)
        header.addStretch(1)
        header.addLayout(switches)
        mode_bar = QWidget()
        mode_layout = QVBoxLayout(mode_bar)
        mode_layout.setContentsMargins(28, 20, 28, 4)
        mode_layout.setSpacing(10)
        mode_layout.addLayout(header)
        mode_layout.addWidget(self.research_banner)
        mode_layout.addWidget(self.extension_failures)

        self.hide_page = HidePage()
        self.reveal_page = RevealPage()
        self.hide_page.idle.connect(self._quit_once_idle)
        self.reveal_page.idle.connect(self._quit_once_idle)

        for page in (self.hide_page, self.reveal_page):
            page.footer.working_changed.connect(lambda _is_working: self._enable_keys())
        self.pages = QStackedWidget()
        self.pages.addWidget(self.hide_page)
        self.pages.addWidget(self.reveal_page)
        self.mode.changed.connect(self._switch_mode)

        layout = QVBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(mode_bar)
        layout.addWidget(self.pages, 1)
        self.setCentralWidget(root)
        self.drop_overlay = DropOverlay(root)

        for control in self._option_controls():
            control.sheet.setParent(root)  # over the header too, as the parameter editor
            control.sheet_shown.connect(lambda is_shown: self._set_covered(is_covered=is_shown))

        self.parameter_editor = ParameterEditor(root)
        self.keys = KeysControl(root)
        self.key_sheet = self.keys.sheet
        self.keys.sheet_shown.connect(self._on_keys_shown)
        self.keys.idle.connect(self._quit_once_idle)
        self.new_key_pair.triggered.connect(lambda: self._open_new_key_pair(self.keys_button))
        self.get_public_key_back.triggered.connect(
            lambda: self.keys.open_get_back(self.keys_button)
        )
        make = self.reveal_page.make_key_pair
        make.clicked.connect(lambda: self._open_new_key_pair(make))
        self._pending_profile: Path | None = None  # opened while a sheet covered the window
        # The Options whose sheet the editor covers, if any, and what takes the focus back.
        self._editor_return: tuple[OptionsControl | None, QWidget] | None = None
        self.parameter_editor.closed.connect(self._on_parameters_edited)
        self.hide_page.parameters.edit.clicked.connect(self._edit_parameters)
        self.reveal_page.parameters.edit.clicked.connect(self._edit_parameters)
        # Every launch starts in Standard mode: the app stores no settings.
        self.research_switch.toggled.connect(self._show_research)
        self._show_research(False)

        quit_action = QAction(self, shortcut=QKeySequence(QKeySequence.StandardKey.Quit))
        quit_action.triggered.connect(self.close)
        self.addAction(quit_action)

    def _keys_button(self) -> QPushButton:
        """The Keys menu, in both modes: a new key pair, or a public key got back."""
        button = QPushButton(KEYS)
        button.setObjectName("keysButton")
        button.setIcon(theme.icon("identification-card", theme.NEUTRAL_400))
        button.setIconSize(QSize(_KEYS_ICON_SIZE, _KEYS_ICON_SIZE))
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.keys_menu = QMenu(button)
        self.keys_menu.setObjectName("keysMenu")
        # Rounded like the popovers: the menu's square window must not show behind its corners.
        self.keys_menu.setWindowFlags(
            self.keys_menu.windowFlags()
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.NoDropShadowWindowHint
        )
        self.keys_menu.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        icon = theme.icon("plus-circle", theme.ACCENT)
        self.new_key_pair = self.keys_menu.addAction(icon, NEW_KEY_PAIR)
        icon = theme.icon("identification-card", theme.ACCENT)
        self.get_public_key_back = self.keys_menu.addAction(icon, GET_PUBLIC_KEY_BACK)
        button.setMenu(self.keys_menu)

        return button

    def open_profile(self, path: Path) -> None:
        """A profile opened with the app: Reveal in Research mode, with the profile loaded.
        While the parameter editor or the Keys sheet covers the window, it waits for it to
        close."""
        if self.parameter_editor.isVisible() or self.key_sheet.isVisible():
            self._pending_profile = path

            return

        self.mode.set_value(_REVEAL)
        self.research_switch.setChecked(True)
        self.reveal_page.load_profile(path)

    def _switch_mode(self, mode: str) -> None:
        for page in self._form_pages():
            page.close_options()

        self.pages.setCurrentWidget(self.hide_page if mode == _HIDE else self.reveal_page)
        self._show_banner()

    def _show_research(self, is_research: bool) -> None:
        """Research mode loads the extensions the first time it is on (in the pages' lists),
        on this thread: a slow import holds the window that long (docs/extensions.md)."""
        self.setWindowTitle(RESEARCH_TITLE if is_research else APP_NAME)
        self.hide_page.set_research(is_research)
        self.reveal_page.set_research(is_research)

        if is_research:
            self.extension_failures.set_messages(failure_lines())

        self._show_banner()

    def _form_page(self) -> HidePage | RevealPage:
        return self.hide_page if self.mode.value() == _HIDE else self.reveal_page

    def _form_pages(self) -> tuple[HidePage, RevealPage]:
        return self.hide_page, self.reveal_page

    def _option_controls(self) -> tuple[OptionsControl, ...]:
        return tuple(page.option_control for page in self._form_pages())

    def _form_control(self) -> OptionsControl:
        """The shown page's Options."""
        return self._form_page().option_control

    def _edit_parameters(self) -> None:
        """The editor over the whole window, for what the shown page's choices read. Each
        page keeps its own values: revealing needs the ones some file was hidden with. Opened
        from the Options sheet it goes over it, and closing it goes back there; opened from
        the Parameters popover, the focus goes back to its token."""
        page = self._form_page()
        control = self._form_control()
        opener: QWidget = page.parameters.edit
        over: OptionsControl | None = None

        if control.sheet.isVisible():
            over = control
            control.sheet.setEnabled(False)  # out of the Tab chain under the editor
        elif (token := control.close_popover()) is not None:
            opener = control.line.button(token)

        self._editor_return = (over, opener)
        self._set_covered(is_covered=True)
        self.parameter_editor.setGeometry(self._root.rect())
        self.parameter_editor.show_for(page.parameter_scope())

    def _open_new_key_pair(self, opener: QWidget) -> None:
        """The private key's passphrase needs the strength a password needs to hide: the Hide
        page's Research parameters set it (``crypto.minpw``)."""
        options = self.hide_page.options()
        self.keys.open_new(opener, is_research=options.is_research, settings=options.settings)

    def _on_keys_shown(self, is_shown: bool) -> None:
        self._set_covered(is_covered=is_shown)

        if not is_shown:
            self._open_pending_profile()

    def _show_banner(self) -> None:
        """Research mode's banner on both pages, and under it its extensions' failures."""
        is_research = self.research_switch.isChecked()
        self.research_banner.setVisible(is_research)
        self.extension_failures.setVisible(is_research and bool(self.extension_failures.messages()))

    def _on_parameters_edited(self, settings: Settings) -> None:
        page = self._form_page()  # the sheet covered the mode control: still the same page
        over, opener = self._editor_return or (None, page.parameters.edit)
        self._editor_return = None

        if over is None:
            self._set_covered(is_covered=False)
        else:
            over.sheet.setEnabled(True)

        # Hiding the sheet found nothing enabled to take the focus: it stayed in a hidden row.
        opener.setFocus()

        if settings != page.parameter_scope().settings:
            page.set_settings(settings)

        self._open_pending_profile()

    def _open_pending_profile(self) -> None:
        pending, self._pending_profile = self._pending_profile, None

        if pending is not None:
            self.open_profile(pending)

    def _set_covered(self, *, is_covered: bool) -> None:
        """What the sheet covers leaves the Tab chain and the keyboard while it is open."""
        for widget in (self.mode, self.research_switch, self.pages):
            widget.setEnabled(not is_covered)

        self._enable_keys()

    def _enable_keys(self) -> None:
        """The Keys sheet would cover a working page's Cancel: Keys waits for the work, and
        for a sheet over the window."""
        is_working = any(page.footer.is_working for page in self._form_pages())
        self.keys_button.setEnabled(self.mode.isEnabled() and not is_working)

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 (Qt override)
        """Every job is cancelled: one left running would write its output after the window
        has gone. A job stops only at its next step, seconds away on a large picture, so
        while one runs the window hides and the app quits once the last one has ended. An
        unlocked private key, and what the Keys sheet holds, are forgotten first."""
        self.reveal_page.forget_private_key()
        self.keys.forget()
        self.keys.cancel_tasks()

        for page in self._form_pages():
            page.cancel_tasks()

        if not self._has_tasks():
            super().closeEvent(event)

            return

        event.ignore()
        self.hide()
        self._quits_when_idle = True

    def _has_tasks(self) -> bool:
        return self.keys.has_tasks() or any(page.has_tasks() for page in self._form_pages())

    def _quit_once_idle(self) -> None:
        if self._quits_when_idle and not self._has_tasks():
            QApplication.quit()

    # — size —

    def sizeHint(self) -> QSize:  # noqa: N802 (Qt override)
        """Tall enough for the whole form while the screen has room; past that the body
        scrolls."""
        return QSize(WINDOW_WIDTH, min(super().sizeHint().height(), self._room()))

    def event(self, event: QEvent) -> bool:
        handled = super().event(event)

        if event.type() == QEvent.Type.LayoutRequest:
            self._grow_with_the_form()

        return handled

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802 (Qt override)
        super().showEvent(event)
        self._fit_screen()

    def moveEvent(self, event: QMoveEvent) -> None:  # noqa: N802 (Qt override)
        super().moveEvent(event)
        self._fit_screen()  # another screen may be shorter

    def _room(self) -> int:
        """The tallest the window can be on its screen."""
        return self.screen().availableGeometry().height() - _FRAME_MARGIN

    def _fit_screen(self) -> None:
        self.setMinimumHeight(min(WINDOW_MIN_HEIGHT, self._room()))

    def _grow_with_the_form(self) -> None:
        """A form that got taller (the text payload, a wrapped status) shows whole while the
        screen has room, instead of behind a scroll bar. The window can still be made shorter
        by hand: only a form that grows again grows it."""
        wanted = self.sizeHint().height()

        if wanted > self._wanted_height and self.height() < wanted:
            self.resize(WINDOW_WIDTH, wanted)

        self._wanted_height = wanted

    # — drag and drop —

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802 (Qt override)
        super().resizeEvent(event)
        self.drop_overlay.setGeometry(self._root.rect())
        self.parameter_editor.setGeometry(self._root.rect())
        self.key_sheet.setGeometry(self._root.rect())

        for control in self._option_controls():
            control.sheet.setGeometry(self._root.rect())

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802 (Qt override)
        path = _dropped_file(event)

        if path is None or self._is_busy():
            return

        event.acceptProposedAction()
        self.drop_overlay.set_carrier_icon(self.hide_page.carrier_icon())
        self.drop_overlay.set_carrier_formats(format_names(self._carrier_suffixes()))
        self.drop_overlay.set_payload_encrypted(self.hide_page.options().is_encrypted)
        # Each key's zone only on the page whose form it fills: theirs on Hide, mine on Reveal.
        is_hide = self.mode.value() == _HIDE
        self.drop_overlay.set_public_key_shown(is_hide and self.hide_page.takes_public_key(path))
        takes_mine = not is_hide and self.reveal_page.takes_private_key(path)
        self.drop_overlay.set_private_key_shown(takes_mine)
        self.drop_overlay.setGeometry(self._root.rect())
        self.drop_overlay.raise_()
        self.drop_overlay.show()

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:  # noqa: N802 (Qt override)
        position = self.drop_overlay.mapFrom(self, event.position().toPoint())
        zone = self.drop_overlay.zone_at(position)
        self.drop_overlay.set_active(zone)

        if zone is None:
            event.ignore()
        else:
            event.acceptProposedAction()

    def dragLeaveEvent(self, event: object) -> None:  # noqa: N802 (Qt override)
        self._hide_overlay()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802 (Qt override)
        position = self.drop_overlay.mapFrom(self, event.position().toPoint())
        zone = self.drop_overlay.zone_at(position)
        path = _dropped_file(event)
        self._hide_overlay()

        if path is None or zone is None:
            return

        event.acceptProposedAction()

        if zone == DropZone.PAYLOAD:
            self.mode.set_value(_HIDE)
            self.hide_page.set_payload_file(path)
        elif zone == DropZone.PUBLIC_KEY:
            self.hide_page.set_public_key_file(path)
        elif zone == DropZone.PRIVATE_KEY:
            self.reveal_page.set_private_key_file(path)
        elif self.mode.value() == _REVEAL:
            self.reveal_page.set_carrier_file(path)
        else:
            self.hide_page.set_carrier_file(path)

    def _carrier_suffixes(self) -> Sequence[str]:
        """What the shown page takes in the mode: a carrier on Hide, a file Hide wrote on
        Reveal, as its file dialog does."""
        is_research = self.research_switch.isChecked()

        if self.mode.value() == _REVEAL:
            return service.reveal_suffixes(is_research=is_research)

        return self.hide_page.carrier_suffixes()

    def _hide_overlay(self) -> None:
        self.drop_overlay.set_active(None)
        self.drop_overlay.hide()

    def _is_busy(self) -> bool:
        """Working, or a sheet over the window: dropped files wait."""
        return (
            self.hide_page.footer.is_working
            or self.reveal_page.footer.is_working
            or self.parameter_editor.isVisible()
            or self.key_sheet.isVisible()
            or any(control.sheet.isVisible() for control in self._option_controls())
        )
