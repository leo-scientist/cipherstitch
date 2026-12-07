"""Capacity meter: a 4 px bar, the space the payload needs and the space available, with
the post-quantum part of a hybrid post-quantum frame striped from the bar's left end."""

import math

from PySide6.QtCore import QEvent, QObject, QRectF, Qt
from PySide6.QtGui import (
    QBrush,
    QColor,
    QGradient,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPaintEvent,
)
from PySide6.QtWidgets import QHBoxLayout, QProgressBar, QVBoxLayout, QWidget

from cipherstitch.gui import theme
from cipherstitch.gui.widgets.common import label
from cipherstitch.sizes import format_size

_SCALE = 1000
_MIN_VISIBLE_PERCENT = 0.6
_MARKER_RISE = 4  # the marker reaches this far above and below the bar
_MARKER_WIDTH = 2
_MIN_STRIPED_SHARE = 0.008  # the post-quantum part stays visible on a large carrier
_STRIPE = 2  # each colour's width across the stripes
_HARD_EDGE = 0.001  # the gradient's two colours meet without a blend


class _LimitMarks(QWidget):
    """Over the bar: a marker at the advised size and, where that is Standard mode's limit,
    hatching from it to the end."""

    def __init__(self, bar: QProgressBar, parent: QWidget) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._bar = bar
        self._limit = 0.0
        self._fill = 0.0
        self._is_hatched = False
        bar.installEventFilter(self)

    def show_limit(self, limit: float, fill: float, *, is_hatched: bool) -> None:
        """``limit`` and ``fill`` are shares of the bar's width."""
        self._limit, self._fill, self._is_hatched = limit, fill, is_hatched
        self.update()

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:  # noqa: N802 (Qt override)
        if event.type() in (QEvent.Type.Move, QEvent.Type.Resize):
            self.setGeometry(self._bar.geometry().adjusted(0, -_MARKER_RISE, 0, _MARKER_RISE))

        return False

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802 (Qt override)
        bar = QRectF(0, _MARKER_RISE, self.width(), self._bar.height())
        limit = bar.width() * self._limit
        # The fill covers the hatching, as it does in the design.
        hatch_start = max(limit, bar.width() * self._fill)
        radius = bar.height() / 2
        track = QPainterPath()
        track.addRoundedRect(bar, radius, radius)

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        if self._is_hatched:
            painter.setClipPath(track)
            hatch = bar.adjusted(hatch_start, 0, 0, 0)
            painter.fillRect(hatch, QColor(theme.NEUTRAL_900))
            painter.fillRect(hatch, QBrush(QColor(theme.BORDER_STRONG), Qt.BrushStyle.BDiagPattern))
            painter.setClipping(False)

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(theme.ACCENT_300))
        marker = QRectF(limit - _MARKER_WIDTH / 2, 0, _MARKER_WIDTH, self.height())
        painter.drawRoundedRect(marker, 1, 1)


class _StripedShare(QWidget):
    """Over the bar, from its left end: the post-quantum part of the room the payload takes,
    in 135° stripes of accent-300 and accent-700, 2 px each."""

    def __init__(self, bar: QProgressBar, parent: QWidget) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._bar = bar
        self._share = 0.0
        bar.installEventFilter(self)

    def share(self) -> float:
        """The part of the bar's width striped."""
        return self._share

    def show_share(self, share: float) -> None:
        self._share = share
        self.setVisible(share > 0)
        self.update()

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:  # noqa: N802 (Qt override)
        if event.type() in (QEvent.Type.Move, QEvent.Type.Resize):
            self.setGeometry(self._bar.geometry())

        return False

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802 (Qt override)
        bar = QRectF(self.rect())
        radius = bar.height() / 2
        track = QPainterPath()
        track.addRoundedRect(bar, radius, radius)  # the left end rounded like the bar's
        # A period of two stripes along the gradient, which runs down and to the right
        step = 2 * _STRIPE / math.sqrt(2)
        stripes = QLinearGradient(0, 0, step, step)
        stripes.setSpread(QGradient.Spread.RepeatSpread)
        stripes.setColorAt(0, QColor(theme.ACCENT_300))
        stripes.setColorAt(0.5 - _HARD_EDGE, QColor(theme.ACCENT_300))
        stripes.setColorAt(0.5, QColor(theme.ACCENT_700))
        stripes.setColorAt(1, QColor(theme.ACCENT_700))

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setClipPath(track)
        painter.fillRect(bar.adjusted(0, 0, bar.width() * (self._share - 1), 0), stripes)


class CapacityMeter(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.bar = QProgressBar(textVisible=False, maximum=_SCALE)
        self.used = label(role="muted")
        self.percent = label(role="muted")
        caption = QHBoxLayout()
        caption.addWidget(self.used, 1)
        caption.addWidget(self.percent)
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(8)
        self._layout.addWidget(self.bar)
        self._layout.addLayout(caption)
        self.limit_marks = _LimitMarks(self.bar, self)
        self.limit_marks.hide()
        self.post_quantum_share = _StripedShare(self.bar, self)
        self.post_quantum_share.hide()

    def show_estimate(
        self,
        used: int,
        total: int | None,
        *,
        is_conspicuous: bool = False,
        limit: int | None = None,
        advised: int | None = None,
        post_quantum: int = 0,
    ) -> None:
        """``is_conspicuous``: the payload is larger than ``advised``, the most it should take,
        which the bar marks. ``limit``: the most Standard mode allows (the advised size). The
        caption and the percent follow it, and the bar is hatched beyond it. The bar always
        shows the share of the whole capacity. ``post_quantum``: the bytes of ``used`` that
        are a hybrid post-quantum frame's post-quantum part, striped and named."""
        self.used.setText(_caption(used, total, limit, post_quantum if used else 0))
        theme.set_property(self.bar, "conspicuous", is_conspicuous)
        self._show_limit(
            total, advised if limit is None else limit, used, is_limit=limit is not None
        )

        if total is None:
            self.bar.setValue(0)
            self.percent.clear()
            theme.set_property(self.bar, "over", False)
            self.post_quantum_share.show_share(0)

            return

        allowed = total if limit is None else limit
        fill = min(100.0, used / total * 100) if total else 100.0
        self.bar.setValue(round(max(fill, _MIN_VISIBLE_PERCENT if used else 0.0) / 100 * _SCALE))
        self.percent.setText(_percent(used, allowed))
        theme.set_property(self.bar, "over", used > allowed)
        self._show_post_quantum(post_quantum if used else 0, total, fill / 100)

    def _show_post_quantum(self, size: int, total: int, fill: float) -> None:
        """``size`` bytes striped from the left, never past the fill."""
        share = min(max(size / total, _MIN_STRIPED_SHARE), fill) if size and total else 0.0
        self.post_quantum_share.show_share(share)
        self.post_quantum_share.raise_()  # over the advised size's marker, as the design has it

    def _show_limit(
        self, total: int | None, limit: int | None, used: int, *, is_limit: bool
    ) -> None:
        """The marks, with room above the bar for the marker, only when the capacity is known
        and the limit is below it."""
        share = limit / total if total and limit is not None and limit < total else None
        self._layout.setContentsMargins(0, _MARKER_RISE if share is not None else 0, 0, 0)
        self.limit_marks.setVisible(share is not None)

        if total and share is not None:
            self.limit_marks.show_limit(share, min(used / total, 1.0), is_hatched=is_limit)
            self.limit_marks.raise_()


def _caption(used: int, total: int | None, limit: int | None, post_quantum: int = 0) -> str:
    """E.g. ``24.6 KiB of 31.5 KiB safe size`` in Standard mode (``limit`` is the advised
    size), ``24.6 KiB of 1.1 MiB`` in Research, ``24.6 KiB (1.2 KiB post-quantum) of 1.1 MiB``
    with ``post_quantum`` bytes of it, and ``Holds up to 31.5 KiB safely`` or ``Holds up to
    1.1 MiB`` without a payload."""
    if total is None:
        return f"{format_size(used)} · capacity unknown" if used else "Capacity unknown"

    allowed = format_size(total if limit is None else limit)

    if not used:
        return f"Holds up to {allowed}" + (" safely" if limit is not None else "")

    part = f" ({format_size(post_quantum)} post-quantum)" if post_quantum else ""

    return f"{format_size(used)}{part} of {allowed}" + (" safe size" if limit is not None else "")


def _percent(used: int, allowed: int) -> str:
    """The share of ``allowed`` the payload takes, none without a payload."""
    if not used:
        return ""

    share = used / allowed * 100 if allowed else 100.0

    return "<1%" if share < 1 else f"{round(share)}%"
