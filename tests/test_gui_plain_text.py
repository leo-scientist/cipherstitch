"""Text from outside the app shows as written: file names, folders, errors and profile names
that look like markup are never rendered as rich text, in labels or in tooltips."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")

from PySide6 import QtGui
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QLineEdit, QVBoxLayout, QWidget
from pytestqt.qtbot import QtBot

from cipherstitch import keyfiles, payload, service
from cipherstitch.catalog import MethodId
from cipherstitch.errors import NoHiddenDataError
from cipherstitch.gui import file_dialogs
from cipherstitch.gui.main_window import MainWindow
from cipherstitch.gui.pages.reveal_status import unlock_failure
from cipherstitch.gui.widgets import keyfile as keyfile_widget
from cipherstitch.gui.widgets.choice_cards import Choice, ChoiceCards
from cipherstitch.gui.widgets.common import plain_tooltip
from cipherstitch.gui.widgets.drop_card import DropCard
from cipherstitch.gui.widgets.options import OptionPopover, OptionsLine, OptionsSheet, Token
from cipherstitch.gui.widgets.result_card import ResultCard
from cipherstitch.gui.widgets.steps import StepHeader
from cipherstitch.recipients import keys

from .conftest import ImageFactory
from .gui_support import STRONG, isolated_session, new_window

MARKUP = "<b>"


@pytest.fixture(autouse=True)
def session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    isolated_session(monkeypatch, tmp_path)


@pytest.fixture
def window(qtbot: QtBot, tmp_path: Path) -> MainWindow:
    window = new_window(qtbot, tmp_path)
    window.research_switch.click()

    return window


def _rich_labels(widget: QWidget) -> list[str]:
    """The texts that labels in ``widget`` render as rich text, since Qt reads them as markup."""
    return [
        label.text()
        for label in widget.findChildren(QLabel)
        if label.textFormat() != Qt.TextFormat.PlainText and QtGui.Qt.mightBeRichText(label.text())
    ]


def test_file_names_show_as_written_on_both_pages(
    window: MainWindow, make_image: ImageFactory, tmp_path: Path
) -> None:
    cover = make_image(f"{MARKUP}cover.png")
    secret = tmp_path / f"{MARKUP}notes.txt"
    secret.write_text("meet at noon")
    unreadable = tmp_path / f"{MARKUP}broken.png"
    unreadable.write_bytes(b"not a picture")
    hide, reveal = window.hide_page, window.reveal_page
    hide.set_payload_file(secret)
    hide.set_carrier_file(cover)

    assert hide.carrier_chip.title.text() == cover.name
    assert hide.payload_chip.title.text() == secret.name
    assert _rich_labels(window) == []

    hide.set_carrier_file(unreadable)
    reveal.set_carrier_file(unreadable)

    assert reveal.carrier_chip.title.text() == unreadable.name
    assert hide.footer.status_text.text().startswith(f"Can't read {unreadable.name}")
    assert _rich_labels(window) == []


def test_the_hide_options_show_file_names_as_written(
    window: MainWindow, make_image: ImageFactory, tmp_path: Path
) -> None:
    """The Save as token and the sheet's subtitle name the output, the popover's note its
    folder: all from file names."""
    hide = window.hide_page
    control = hide.option_control
    folder = tmp_path / f"{MARKUP}out"
    folder.mkdir()
    output = folder / f"{MARKUP}harbour & co.png"
    hide._destination.custom = output
    hide._destination.set_path(output)
    hide.set_carrier_file(make_image(f"{MARKUP}cover.png"))
    token = control.line.button("save")

    assert token.text() == output.name.replace("&", "&&")  # shown with its "&", no shortcut
    assert token.accessibleName() == f"Save as: {output.name}"

    window.show()
    token.click()

    assert control.popover.title.text() == "Save as"
    assert f"{MARKUP}out" in control.popover.note.text()
    assert _rich_labels(control.popover) == []

    control.popover.close()
    control.line.all_options.click()

    assert control.sheet.subtitle.text() == f"{MARKUP}cover.png → {output.name}"
    assert _rich_labels(window) == []


def test_the_reveal_page_shows_names_and_errors_as_written(
    window: MainWindow, tmp_path: Path
) -> None:
    """The file's chip, the Save to token and its popover (a folder's name), and the error
    block with an install hint."""
    reveal = window.reveal_page
    control = reveal.option_control
    folder = tmp_path / f"{MARKUP}out & co"
    folder.mkdir()
    reveal.set_output_dir(folder)
    received = tmp_path / f"{MARKUP}harbour.png"
    received.write_bytes(b"not a picture")
    reveal.set_carrier_file(received)
    hint = f"{MARKUP}X needs the jpeg extra"
    reveal._on_failed(NoHiddenDataError(payload.NOT_FOUND_MESSAGE, hint))
    token = control.line.button("save")

    assert reveal.carrier_chip.title.text() == received.name
    assert token.accessibleName() == f"Save to: {folder}"
    assert f"{hint}." in reveal.error.hints()
    assert _rich_labels(window) == []

    window.show()
    token.click()

    assert _rich_labels(control.popover) == []

    control.popover.close()
    control.line.all_options.click()

    assert reveal.output_dir.text() == str(folder)
    assert _rich_labels(window) == []


def test_keyfile_names_and_problems_show_as_written(
    window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = tmp_path / f"{MARKUP}key.bin"
    keyfiles.create(key)
    short = tmp_path / f"{MARKUP}short.bin"
    short.write_bytes(b"k")

    for field, chosen in ((window.hide_page.keyfile, key), (window.reveal_page.keyfile, short)):
        monkeypatch.setattr(keyfile_widget, "open_file_name", lambda *_args, path=chosen: str(path))
        field.chip.change_requested.emit()

    assert window.hide_page.keyfile.chip.title.text() == key.name
    assert window.reveal_page.keyfile.problem.text().startswith(f"Keyfile {short.name} is")
    assert _rich_labels(window) == []


def test_the_result_card_shows_the_name_and_folder_as_written(qtbot: QtBot, tmp_path: Path) -> None:
    """A hidden file's name can't hold ``<``, but Qt reads an entity as markup too."""
    revealed = tmp_path / f"{MARKUP}out" / "&lt;b&gt;notes.txt"
    payload.validate_file_name(revealed.name)
    card = ResultCard()
    qtbot.addWidget(card)
    card.show_result(revealed, 12, is_verified=True)

    assert card.title.text() == revealed.name
    assert f"{MARKUP}out" in card.details.text()
    assert _rich_labels(card) == []


def test_tooltips_show_reasons_and_profile_names_as_written(
    window: MainWindow, tmp_path: Path
) -> None:
    reason = f"LSB can't use {MARKUP}cover files"
    popover = window.hide_page.method.popover
    window.hide_page.method.set_unavailable({MethodId.LSB: reason})
    tips = [popover.list.item(index).toolTip() for index in range(popover.list.count())]
    tips += [row.toolTip() for row in popover._rows]

    assert plain_tooltip(reason) in tips
    assert not any(MARKUP in tip for tip in tips)

    profile = tmp_path / f"{MARKUP}fast.csprofile"
    document = {"format": "cipherstitch-profile", "version": 1, "defaults": 1}
    profile.write_text(json.dumps({**document, "params": {"stc.h": 4}}), encoding="utf-8")
    row = window.hide_page.parameters
    row.load_file(profile)

    assert row.meta.text() == f"{profile.name} · CONSTRAINT_HEIGHT 4"
    assert row.meta.toolTip() == plain_tooltip(row.meta.text())
    assert _rich_labels(window) == []


def test_public_key_file_names_and_problems_show_as_written(
    window: MainWindow, tmp_path: Path
) -> None:
    """The recipient chip's source and a refused .cspub's reason name the file."""
    hide = window.hide_page
    hide.lock.button("key").click()
    key = keys.new_private_key().public_key()
    path = tmp_path / f"{MARKUP}anna.cspub"
    service.save_public_key(path, key)
    hide.set_public_key_file(path)

    assert hide.recipient.chip.source.text() == f"· {path.name}"
    assert _rich_labels(window) == []

    note = tmp_path / f"{MARKUP}note.cspub"
    note.write_text("Hi Kit", encoding="utf-8")
    hide.set_public_key_file(note)

    assert hide.recipient.problem.messages() == (f"{note.name} isn't a CipherStitch public key.",)
    assert _rich_labels(window) == []


def test_a_hybrid_hide_shows_file_names_as_written(
    window: MainWindow, make_image: ImageFactory, tmp_path: Path
) -> None:
    """A PQ-ready key in Research mode: the chip, the Key exchange row, the meter's caption
    with the post-quantum part, the size advice and the Options sheet's subtitle."""
    hide = window.hide_page
    payload = tmp_path / f"{MARKUP}note.txt"
    payload.write_bytes(b"meet at noon")
    hide.set_payload_file(payload)
    hide.set_carrier_file(make_image(f"{MARKUP}cover.png"))
    hide.lock.button("key").click()
    path = tmp_path / f"{MARKUP}anna.cspub"
    key = keys.PrivateKey(keys.Kind.POST_QUANTUM, bytes(range(32))).public_key()
    service.save_public_key(path, key)
    hide.set_public_key_file(path)
    hide.option_control.line.all_options.click()

    assert hide.options().key_exchange is service.KeyExchange.POST_QUANTUM
    assert "post-quantum" in hide.capacity.used.text()
    assert any(line.startswith("The post-quantum part") for line in hide.advice.messages())
    assert hide.option_control.sheet.subtitle.text().startswith(f"{MARKUP}cover.png → ")
    assert _rich_labels(window) == []


def test_private_key_file_names_and_problems_show_as_written(
    window: MainWindow, tmp_path: Path
) -> None:
    """The locked and unlocked chips name the key file, and so do a refused file's reason and
    the error block of a key that didn't unlock."""
    reveal = window.reveal_page
    field = reveal.private_key
    reveal.unlock.button("key").click()
    path = tmp_path / f"{MARKUP}kit.cskey"
    key = service.new_private_key(path, "Correct-Horse-42!")
    field.set_file(path)

    assert field.locked_chip.meta.text().startswith(f"{path.name} · ")
    assert _rich_labels(window) == []

    field.set_unlocked(key)

    assert field.unlocked_chip.source.text() == f"· {path.name} · unlocked"
    assert _rich_labels(window) == []

    photo = tmp_path / f"{MARKUP}photo.cskey"
    photo.write_bytes(b"not a key")
    field.set_file(photo)

    assert field.problem.messages() == (f"{photo.name} isn't a CipherStitch private key.",)
    assert _rich_labels(window) == []

    reveal._show_failure(unlock_failure(path.name))

    assert reveal.error.title.text().startswith(f"Couldn't unlock {path.name}.")
    assert _rich_labels(window) == []


def test_the_keys_sheet_shows_file_names_and_folders_as_written(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The saved line, the loss warning, a taken path's refusal (file and folder), a save's
    refusal and a key that didn't unlock name the files as written."""
    folder = tmp_path / f"{MARKUP}keys"
    folder.mkdir()
    path = folder / f"{MARKUP}kit.cskey"
    public = folder / f"{MARKUP}kit.cspub"
    chosen = iter([path, public, public, path, path])

    def dialog(*_args: object) -> tuple[str, str]:
        return str(next(chosen)), ""

    dialogs = SimpleNamespace(getSaveFileName=dialog, getOpenFileName=dialog)
    monkeypatch.setattr(file_dialogs, "QFileDialog", dialogs)
    sheet = window.key_sheet
    window.show()
    window.new_key_pair.trigger()
    sheet.passphrase.line_edit.setText(STRONG)
    sheet.passphrase.repeat_edit.setText(STRONG)
    sheet.primary.click()
    qtbot.waitUntil(sheet.done.isVisible, timeout=20000)

    assert sheet.saved.text().endswith(f"{folder.name}/{path.name}")
    assert sheet.warning.messages()[0].startswith(f"Lose {path.name} or")
    assert _rich_labels(sheet) == []

    sheet.card.save_button.click()
    sheet.card.save_button.click()  # taken now

    assert sheet.card.problem.messages()[0].startswith(f"{public.name} already exists in ")
    assert folder.name in sheet.card.problem.messages()[0]
    assert _rich_labels(sheet) == []

    sheet.done.click()
    window.new_key_pair.trigger()
    sheet.passphrase.line_edit.setText(STRONG)
    sheet.passphrase.repeat_edit.setText(STRONG)
    sheet.primary.click()

    assert sheet.problem.messages()[0].startswith(f"{path.name} already exists in ")
    assert _rich_labels(sheet) == []

    sheet.cancel.click()
    window.get_public_key_back.trigger()
    sheet.private_key.open_button.click()
    sheet.private_key.passphrase.setText("not the passphrase")
    sheet.primary.click()
    qtbot.waitUntil(sheet.problem.isVisible, timeout=20000)

    assert sheet.private_key.locked_chip.meta.text().startswith(f"{path.name} · ")
    assert sheet.problem.messages()[0].startswith(f"Couldn't unlock {path.name}.")
    assert _rich_labels(sheet) == []


def test_the_redesigns_widgets_show_file_names_as_written(qtbot: QtBot) -> None:
    name = f"{MARKUP}harbour & co.png"
    host = QWidget()
    qtbot.addWidget(host)
    layout = QVBoxLayout(host)
    step = StepHeader(1, name)
    step.set_note(name)
    choices = [Choice("a", "key", name, name), Choice("b", "key", "Other", name)]
    line = OptionsLine()
    line.set_tokens([Token("save", "floppy-disk", name, f"{MARKUP}Save as")])

    for widget in (step, DropCard("file-plus", name, name), ChoiceCards(choices), line):
        layout.addWidget(widget)

    sheet = OptionsSheet(host)
    sheet.add_row("save", "Save as", QLineEdit(name))
    sheet.show_for(f"{name} → {name}", None)
    token = line.button("save")

    assert token.text() == name.replace("&", "&&")  # shown with its "&", no shortcut
    assert token.accessibleName() == f"{MARKUP}Save as: {name}"
    assert token.toolTip() == plain_tooltip(f"{MARKUP}Save as")
    assert sheet.subtitle.text() == f"{name} → {name}"

    popover = OptionPopover(host)
    popover.open_for(token, "floppy-disk", name, name, None)

    assert popover.title.text() == name
    assert _rich_labels(host) == []
    assert _rich_labels(popover) == []


@pytest.mark.parametrize(
    ("text", "tooltip"),
    [
        ("", ""),
        ("Standard values", "Standard values"),
        ("a < b & c", "a < b & c"),  # no tag: Qt shows it as written already
        (f"{MARKUP}cover", "<p>&lt;b&gt;cover</p>"),
    ],
)
def test_a_plain_tooltip_escapes_only_what_qt_would_read_as_markup(text: str, tooltip: str) -> None:
    assert plain_tooltip(text) == tooltip
