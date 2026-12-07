"""The app's post-quantum parts: the Key exchange row on the Hide page as each mode and key
allows it (Hybrid by default for a PQ-ready key in Research mode, never in Standard), the
capacity meter's striped post-quantum share and the size advice, a whole hybrid hide revealed
with a PQ-ready private key, and the Keys sheet's Kind in Research mode."""

from pathlib import Path

import pytest

pytest.importorskip("PySide6")

from cryptography.hazmat.backends.openssl.backend import backend
from PySide6.QtGui import QColor, QGuiApplication
from pytestqt.qtbot import QtBot

from cipherstitch import key_exchanges, service
from cipherstitch.gui.main_window import MainWindow
from cipherstitch.gui.messages import sentence
from cipherstitch.gui.pages import hide_secret
from cipherstitch.gui.pages.hide_options import CLASSICAL_KEY, NO_KEY_YET
from cipherstitch.gui.pages.hide_secret import (
    CLASSICAL,
    HYBRID,
    HYBRID_TIP,
    NEEDS_PQ_READY,
    RESEARCH_ONLY,
)
from cipherstitch.gui.pages.reveal_secret import MINE
from cipherstitch.gui.widgets.capacity import CapacityMeter
from cipherstitch.gui.widgets.key_sheet import KIND_NOTES, PQ_READY
from cipherstitch.gui.widgets.options import Token
from cipherstitch.gui.widgets.recipient import (
    NO_FINGERPRINT,
    OWN_PQ_READY_TIP,
    PQ_READY_TIP,
    elided_key,
)
from cipherstitch.recipients import keys

from .conftest import ImageFactory
from .gui_support import STRONG, clipboard_kept, dialogs_choose, isolated_session, new_window

PQ_READY_KEY = keys.PrivateKey(keys.Kind.POST_QUANTUM, bytes(range(32)))
CLASSICAL_PRIVATE = keys.PrivateKey(keys.Kind.CLASSICAL, bytes(range(32)))
POST_QUANTUM_PART = "(1.2 KiB post-quantum)"
D4 = (
    "The post-quantum part takes 1.2 KiB, over a quarter of what this file holds. Classical "
    "key exchange takes 16 B."
)


@pytest.fixture(autouse=True)
def session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    isolated_session(monkeypatch, tmp_path)


@pytest.fixture
def window(qtbot: QtBot, tmp_path: Path) -> MainWindow:
    return new_window(qtbot, tmp_path)


@pytest.fixture(scope="module")
def pq_ready() -> keys.PublicKey:
    return PQ_READY_KEY.public_key()


@pytest.fixture
def no_mlkem(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(backend, "mlkem_supported", lambda: False)


def _for(window: MainWindow, key: keys.PublicKey | None) -> None:
    """The key card, and ``key`` pasted in."""
    hide = window.hide_page
    hide.lock.button(hide_secret.ONE_PERSON).click()

    if key is not None:
        hide.recipient.edit.setText(key.text)


def _token(window: MainWindow) -> Token:
    tokens = window.hide_page.option_control.line.tokens()

    return next(token for token in tokens if token.id == "kex")


def _row(window: MainWindow) -> tuple[str, bool, str, str]:
    """The Key exchange row: the segment checked, whether Hybrid can be chosen, its tooltip
    and the note."""
    secret = window.hide_page._secret
    hybrid = secret.exchange.button(HYBRID)

    return (
        secret.exchange.value(),
        hybrid.isEnabled(),
        hybrid.toolTip(),
        secret.key_exchange_note.text(),
    )


def _choose(window: MainWindow, value: str) -> None:
    window.hide_page._secret.exchange.button(value).click()


@pytest.mark.parametrize("has_key", [False, True])
def test_standard_never_offers_hybrid(
    qtbot: QtBot, window: MainWindow, pq_ready: keys.PublicKey, has_key: bool
) -> None:
    hide = window.hide_page
    control = hide.option_control
    _for(window, pq_ready if has_key else None)
    note = key_exchanges.STANDARD_NOTE if has_key else NO_KEY_YET

    assert _row(window) == (CLASSICAL, False, RESEARCH_ONLY, note)
    assert hide._secret.exchange.button(HYBRID).accessibleDescription() == RESEARCH_ONLY
    assert (_token(window).label, _token(window).is_warning) == ("Classical key exchange", False)

    options = hide.options()

    assert options.post_quantum is (False if has_key else None)
    assert options.key_exchange is (service.KeyExchange.CLASSICAL if has_key else None)

    window.show()
    control.line.button("kex").click()

    assert control.popover.row() is hide._secret.key_exchange
    assert hide._secret.exchange.isVisible()

    _choose(window, HYBRID)  # a disabled segment can't be chosen

    assert _row(window)[0] == CLASSICAL
    assert hide.options().key_exchange is options.key_exchange


def test_research_defaults_to_hybrid_for_a_pq_ready_key(
    window: MainWindow, pq_ready: keys.PublicKey
) -> None:
    hide = window.hide_page
    window.research_switch.click()
    _for(window, None)

    assert _row(window) == (CLASSICAL, False, NEEDS_PQ_READY, NO_KEY_YET)
    assert hide.options().post_quantum is None  # no choice without a key

    hide.recipient.edit.setText(pq_ready.text)
    options = hide.options()

    assert _row(window) == (HYBRID, True, HYBRID_TIP, key_exchanges.HYBRID_NOTE)
    assert (_token(window).label, _token(window).is_warning) == ("Hybrid post-quantum", True)
    assert hide.recipient.chip.pq_tag.toolTip() == PQ_READY_TIP  # Key exchange decides
    assert options.post_quantum is True
    assert options.key_exchange is service.KeyExchange.POST_QUANTUM
    assert service.unavailable_reason(options, None) is None


def test_classical_can_be_chosen_until_a_key_is_chosen_again(
    window: MainWindow, pq_ready: keys.PublicKey
) -> None:
    hide = window.hide_page
    window.research_switch.click()
    _for(window, pq_ready)
    _choose(window, CLASSICAL)

    assert _row(window) == (CLASSICAL, True, HYBRID_TIP, key_exchanges.CLASSICAL_PART_NOTE)
    assert (_token(window).label, _token(window).is_warning) == ("Classical key exchange", False)
    assert hide.options().post_quantum is False
    assert hide.options().key_exchange is service.KeyExchange.CLASSICAL

    hide.text.setPlainText("refreshes the form")  # the choice lasts while the key does

    assert _row(window)[0] == CLASSICAL

    _choose(window, HYBRID)

    assert _row(window)[0] == HYBRID
    assert hide.options().post_quantum is True

    _choose(window, CLASSICAL)
    hide.recipient.chip.clear_button.click()
    hide.recipient.edit.setText(pq_ready.text)  # each time a key is chosen: Hybrid (D6)

    assert _row(window)[0] == HYBRID
    assert hide.options().post_quantum is True


@pytest.mark.parametrize("chooses_classical", [False, True])
def test_a_research_switch_goes_back_to_the_modes_default(
    window: MainWindow, pq_ready: keys.PublicKey, chooses_classical: bool
) -> None:
    """Research off shows classical, which Standard uses; on again, a PQ-ready key gets
    Hybrid again, whatever was chosen before: turning Research on counts as choosing."""
    hide = window.hide_page
    window.research_switch.click()
    _for(window, pq_ready)

    if chooses_classical:
        _choose(window, CLASSICAL)

    window.research_switch.click()

    assert _row(window) == (CLASSICAL, False, RESEARCH_ONLY, key_exchanges.STANDARD_NOTE)
    assert _token(window).label == "Classical key exchange"
    assert hide.options().key_exchange is service.KeyExchange.CLASSICAL

    window.research_switch.click()

    assert hide.recipient.key() == pq_ready
    assert _row(window) == (HYBRID, True, HYBRID_TIP, key_exchanges.HYBRID_NOTE)
    assert hide.options().key_exchange is service.KeyExchange.POST_QUANTUM


@pytest.mark.parametrize("is_research", [False, True])
def test_a_classical_key_disables_hybrid(window: MainWindow, is_research: bool) -> None:
    hide = window.hide_page

    if is_research:
        window.research_switch.click()

    _for(window, CLASSICAL_PRIVATE.public_key())
    reason = NEEDS_PQ_READY if is_research else RESEARCH_ONLY

    assert _row(window) == (CLASSICAL, False, reason, CLASSICAL_KEY)
    assert CLASSICAL_KEY == "Their key is classical, so classical it is."
    assert hide.options().key_exchange is service.KeyExchange.CLASSICAL
    assert service.unavailable_reason(hide.options(), None) is None


@pytest.mark.usefixtures("no_mlkem")
def test_without_mlkem_hybrid_is_off_with_the_services_reason(
    window: MainWindow, pq_ready: keys.PublicKey
) -> None:
    hide = window.hide_page
    window.research_switch.click()
    _for(window, pq_ready)
    reason = key_exchanges.POST_QUANTUM_UNAVAILABLE
    options = hide.options()

    assert _row(window) == (CLASSICAL, False, reason, sentence(reason))
    assert hide._secret.exchange.button(HYBRID).accessibleDescription() == reason
    assert options.post_quantum is False  # Research's default would be refused
    assert options.key_exchange is service.KeyExchange.CLASSICAL
    assert service.unavailable_reason(options, None) is None


def test_the_meter_stripes_the_post_quantum_part(
    window: MainWindow, pq_ready: keys.PublicKey, make_image: ImageFactory, secret_file: Path
) -> None:
    hide = window.hide_page
    meter = hide.capacity
    window.research_switch.click()
    hide.set_payload_file(secret_file)
    carrier = make_image(size=(320, 240))
    hide.set_carrier_file(carrier)
    _for(window, pq_ready)
    size = secret_file.stat().st_size
    available = service.estimate(carrier, secret_file.name, size, hide.options()).available
    assert available is not None

    assert POST_QUANTUM_PART in meter.used.text()
    assert meter.post_quantum_share.isVisibleTo(hide)
    assert meter.post_quantum_share.share() == pytest.approx(1252 / available)

    _choose(window, CLASSICAL)

    assert POST_QUANTUM_PART not in meter.used.text()
    assert not meter.post_quantum_share.isVisibleTo(hide)
    assert meter.post_quantum_share.share() == 0

    _choose(window, HYBRID)
    hide.payload_chip.remove_requested.emit()  # no payload: what the carrier holds, no share

    assert meter.used.text().startswith("Holds up to ")
    assert not meter.post_quantum_share.isVisibleTo(hide)


def test_the_striped_share_is_drawn_from_the_left(qtbot: QtBot) -> None:
    meter = CapacityMeter()
    qtbot.addWidget(meter)
    meter.resize(400, 40)
    meter.show()
    meter.show_estimate(1500, 2000, post_quantum=1252)

    assert meter.used.text() == f"1.5 KiB {POST_QUANTUM_PART} of 2.0 KiB"
    assert meter.post_quantum_share.share() == pytest.approx(0.626)

    image = meter.post_quantum_share.grab().toImage()
    middle = image.height() // 2
    colours = {image.pixelColor(x, middle).name() for x in range(int(image.width() * 0.6))}
    stripes = {QColor("#d2cefd").name(), QColor("#5d5294").name()}

    assert stripes <= colours

    meter.show_estimate(20_000, 1_000_000, post_quantum=1252)  # a large carrier: still seen

    assert meter.post_quantum_share.share() == pytest.approx(0.008)

    meter.show_estimate(100, 1_000_000, post_quantum=1252)  # never past the fill

    assert meter.post_quantum_share.share() == pytest.approx(0.0001)

    meter.show_estimate(1500, None, post_quantum=1252)  # capacity unknown

    assert meter.used.text() == "1.5 KiB · capacity unknown"
    assert meter.post_quantum_share.isHidden()


def test_the_size_advice_shows_on_a_small_carrier_and_never_blocks(
    window: MainWindow, pq_ready: keys.PublicKey, make_image: ImageFactory, tmp_path: Path
) -> None:
    hide = window.hide_page
    note = tmp_path / "meeting.txt"
    note.write_bytes(b"x" * 52)
    window.research_switch.click()
    hide.set_payload_file(note)
    hide.set_carrier_file(make_image())  # 96 x 72: 1781 bytes, under 4 x 1252
    _for(window, pq_ready)

    assert D4 in hide.advice.messages()
    assert hide.footer.primary.isEnabled()
    assert hide.footer.status_text.text() == "Ready"

    _choose(window, CLASSICAL)

    assert D4 not in hide.advice.messages()

    _choose(window, HYBRID)
    hide.set_carrier_file(make_image("large.png", size=(320, 240)))

    assert hide.options().key_exchange is service.KeyExchange.POST_QUANTUM
    assert D4 not in hide.advice.messages()


def test_a_hybrid_hide_reveals_with_the_pq_ready_private_key(
    qtbot: QtBot,
    window: MainWindow,
    make_image: ImageFactory,
    secret_file: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hidden through the page with hybrid post-quantum key exchange, then revealed through
    the page in Standard mode, which tries post-quantum frames with a PQ-ready key."""
    hide, reveal = window.hide_page, window.reveal_page
    key_path = tmp_path / "kit.cskey"
    private = service.new_private_key(
        key_path, STRONG, is_research=True, kind=service.KeyKind.POST_QUANTUM
    )
    public = private.public_key()
    steps: list[str] = []
    monkeypatch.setattr(hide.footer, "show_step", lambda _i, _n, text: steps.append(text))

    with clipboard_kept(monkeypatch):
        window.research_switch.click()
        hide.set_payload_file(secret_file)
        hide.set_carrier_file(make_image(size=(320, 240)))
        _for(window, public)
        hide.footer.primary.click()
        qtbot.waitUntil(lambda: not hide.footer.is_working, timeout=20000)
        short = service.short_fingerprint(public)

        assert steps[0] == f"Encrypting for {short} · hybrid post-quantum · AES-256-GCM"
        assert hide.footer.status_text.text() == f"Hidden for {short} · embedded.png"

        window.research_switch.click()
        window.mode.set_value("reveal")
        reveal.set_carrier_file(tmp_path / "embedded.png")
        reveal.unlock.button(MINE).click()
        reveal.private_key.set_file(key_path)
        reveal.private_key.passphrase.setText(STRONG)
        reveal.footer.primary.click()
        qtbot.waitUntil(lambda: not reveal.footer.is_working, timeout=20000)

    chip = reveal.private_key.unlocked_chip

    assert " · hybrid post-quantum · " in reveal.result_card.details.text()
    assert (tmp_path / "out" / secret_file.name).read_bytes() == secret_file.read_bytes()
    assert chip.isVisibleTo(reveal)
    assert chip.pq_tag.isVisibleTo(chip)
    assert chip.pq_tag.toolTip() == OWN_PQ_READY_TIP  # no Key exchange option on Reveal
    assert chip.fingerprint.text() == public.fingerprint


def test_without_mlkem_a_pq_ready_key_still_reveals_and_shows_no_fingerprint(
    qtbot: QtBot,
    window: MainWindow,
    make_image: ImageFactory,
    secret_file: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A file hidden for the key's classical part, revealed on a build without ML-KEM: the
    key unlocks and stays unlocked, but its fingerprint covers the part this build can't
    derive."""
    reveal = window.reveal_page
    key_path, hidden = tmp_path / "kit.cskey", tmp_path / "hidden.png"
    private = service.new_private_key(
        key_path, STRONG, is_research=True, kind=service.KeyKind.POST_QUANTUM
    )
    recipient = private.public_key().text
    service.hide_file(make_image(size=(320, 240)), secret_file, hidden, recipient=recipient)
    monkeypatch.setattr(backend, "mlkem_supported", lambda: False)
    window.mode.set_value("reveal")
    reveal.set_carrier_file(hidden)
    reveal.unlock.button(MINE).click()
    reveal.private_key.set_file(key_path)
    reveal.private_key.passphrase.setText(STRONG)
    reveal.footer.primary.click()
    qtbot.waitUntil(lambda: not reveal.footer.is_working, timeout=20000)
    chip = reveal.private_key.unlocked_chip

    assert " · classical key exchange · " in reveal.result_card.details.text()
    assert reveal.private_key.key() == private
    assert chip.fingerprint.text() == NO_FINGERPRINT
    assert chip.fingerprint.accessibleName() == NO_FINGERPRINT
    assert chip.pq_tag.isVisibleTo(chip)
    assert chip.source.text() == "· kit.cskey · unlocked"
    assert reveal.private_key.fingerprint() is None


def test_the_kind_is_asked_in_research_only(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sheet = window.key_sheet
    window.show()
    window.new_key_pair.trigger()

    assert not sheet.kind_row.isVisibleTo(sheet)
    assert sheet.key_kind() is service.KeyKind.CLASSICAL

    sheet.cancel.click()
    window.research_switch.click()
    window.new_key_pair.trigger()

    assert sheet.kind_row.isVisibleTo(sheet)
    assert sheet.kind.value() == "classical"
    assert sheet.kind_note.text() == KIND_NOTES["classical"]
    assert sheet.kind_note.text() == "Short, about 75 characters. Works for every sender."
    assert sheet.kind.button(PQ_READY).isEnabled()

    sheet.kind.button(PQ_READY).click()

    assert sheet.kind_note.text() == KIND_NOTES[PQ_READY]
    assert sheet.key_kind() is service.KeyKind.POST_QUANTUM

    sheet.cancel.click()
    window.new_key_pair.trigger()  # classical again each time it opens

    assert sheet.kind.value() == "classical"
    assert sheet.kind_note.text() == KIND_NOTES["classical"]


def test_a_pq_ready_key_pair_is_made_in_research_mode(
    qtbot: QtBot, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sheet = window.key_sheet
    path = tmp_path / "kit.cskey"
    dialogs_choose(monkeypatch, path)
    window.show()
    window.research_switch.click()
    window.new_key_pair.trigger()
    sheet.kind.button(PQ_READY).click()
    sheet.passphrase.line_edit.setText(STRONG)
    sheet.passphrase.repeat_edit.setText(STRONG)
    sheet.primary.click()
    qtbot.waitUntil(lambda: sheet.done.isVisible(), timeout=20000)
    key = service.unlock_private_key(path, STRONG)
    public = key.public_key()
    card = sheet.card

    assert key.kind is service.KeyKind.POST_QUANTUM
    assert card.key() == public
    assert card.pq_tag.isVisibleTo(card)
    assert card.pq_tag.toolTip() == OWN_PQ_READY_TIP
    assert OWN_PQ_READY_TIP == (
        "This key also has a post-quantum part. Senders in Research mode can use it."
    )
    assert card.key_text.text() == elided_key(public)
    assert card.key_text.text() == f"{public.text[:14]}…{public.text[-6:]}"
    assert len(public.text) == 2022

    card.copy_button.click()  # the whole text, the app's one clipboard write

    assert QGuiApplication.clipboard().text() == public.text


def test_without_mlkem_the_pq_ready_kind_is_off(
    window: MainWindow, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Off with the reason in the note too, which the keyboard reaches."""
    sheet = window.key_sheet
    pq_ready = sheet.kind.button(PQ_READY)
    window.research_switch.click()

    with monkeypatch.context() as patched:
        patched.setattr(backend, "mlkem_supported", lambda: False)
        window.new_key_pair.trigger()

    assert not pq_ready.isEnabled()
    assert pq_ready.toolTip() == key_exchanges.POST_QUANTUM_UNAVAILABLE
    assert pq_ready.accessibleDescription() == key_exchanges.POST_QUANTUM_UNAVAILABLE
    assert sheet.kind_note.text() == sentence(key_exchanges.POST_QUANTUM_UNAVAILABLE)
    assert sheet.key_kind() is service.KeyKind.CLASSICAL

    sheet.cancel.click()
    window.new_key_pair.trigger()  # with ML-KEM: the kind's note again

    assert pq_ready.isEnabled()
    assert sheet.kind_note.text() == KIND_NOTES["classical"]


@pytest.mark.parametrize("change", ["research", "page"])
def test_the_key_exchange_popover_closes_when_the_form_changes(
    window: MainWindow, pq_ready: keys.PublicKey, change: str
) -> None:
    hide = window.hide_page
    control = hide.option_control
    window.research_switch.click()
    _for(window, pq_ready)
    window.show()
    control.line.button("kex").click()

    assert control.popover.isVisible()

    if change == "research":
        window.research_switch.click()
    else:
        window.mode.set_value("reveal")

    assert not control.popover.isVisible()
    assert control.sheet.isAncestorOf(hide._secret.key_exchange)
