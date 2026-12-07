"""What the GUI test modules share. Import it only after ``pytest.importorskip("PySide6")``."""

import wave
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from PySide6.QtCore import QMimeData, QPoint, QRect, QSettings, Qt, QUrl
from PySide6.QtGui import QClipboard, QDragEnterEvent, QGuiApplication, QScreen
from PySide6.QtWidgets import QApplication
from pytestqt.qtbot import QtBot

from cipherstitch.gui import file_dialogs, profiles, theme
from cipherstitch.gui.main_window import MainWindow
from cipherstitch.gui.widgets.drop_overlay import DropZone

STRONG = "Correct-Horse-42!"  # very strong, as Standard mode needs
CLIPBOARD_SENTINEL = "left on the clipboard by the test"


def isolated_session(monkeypatch: pytest.MonkeyPatch, directory: Path) -> None:
    """A new session: no profiles used yet, and Qt's dialog settings in ``directory``,
    never the user's."""
    monkeypatch.setattr(profiles, "_recent", ())
    monkeypatch.setattr(file_dialogs, "_store", lambda: dialog_store(directory))


def dialog_store(directory: Path) -> QSettings:
    """Stands in for the user's QtProject settings."""
    return QSettings(str(directory / "QtProject.ini"), QSettings.Format.IniFormat)


def new_window(qtbot: QtBot, directory: Path) -> MainWindow:
    """The app's window, styled, hiding to ``directory/embedded.png`` and revealing into
    ``directory/out``."""
    app = QApplication.instance()
    assert isinstance(app, QApplication)
    theme.apply(app)
    window = MainWindow()
    qtbot.addWidget(window)
    window.hide_page._destination.custom = directory / "embedded.png"
    window.hide_page._destination.set_path(directory / "embedded.png")
    (directory / "out").mkdir(exist_ok=True)
    window.reveal_page.set_output_dir(directory / "out")

    return window


def drag_enter(window: MainWindow, path: Path) -> str:
    """Drag ``path`` over the window and away: the formats the carrier zone listed."""
    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(path))])
    event = QDragEnterEvent(
        QPoint(10, 10),
        Qt.DropAction.CopyAction,
        mime,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    window.dragEnterEvent(event)
    caption: str = window.drop_overlay._zones[DropZone.CARRIER].caption.text()
    window._hide_overlay()

    return caption


def wav(path: Path) -> Path:
    """A short mono WAV recording at ``path``."""
    with wave.open(str(path), "wb") as recording:
        recording.setnchannels(1)
        recording.setsampwidth(2)
        recording.setframerate(8000)
        recording.writeframes(bytes(range(256)) * 250)

    return path


@contextmanager
def clipboard_kept(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The steps inside never write the clipboard. A sentinel put there first must survive,
    which catches the copies Qt makes itself (``QLineEdit.copy``, ``cut``), and the Python
    setters must never be called. The offscreen platform's clipboard is the process's own,
    never the user's."""
    clipboard = QGuiApplication.clipboard()
    clipboard.setText(CLIPBOARD_SENTINEL)
    written: list[str] = []

    for setter in ("setText", "setMimeData", "setImage", "setPixmap"):
        monkeypatch.setattr(QClipboard, setter, lambda *_args, name=setter: written.append(name))

    yield

    assert written == []
    assert clipboard.text() == CLIPBOARD_SENTINEL


def screen_height(monkeypatch: pytest.MonkeyPatch, height: int) -> None:
    """Every screen is ``height`` pixels tall, with nothing taken by a dock or a task bar."""
    monkeypatch.setattr(QScreen, "availableGeometry", lambda _self: QRect(0, 0, 1366, height))
