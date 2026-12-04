"""The tinted line under the header while Research mode is on, on both pages."""

from PySide6.QtWidgets import QFrame, QHBoxLayout, QWidget

from cipherstitch.gui import theme
from cipherstitch.gui.widgets.common import icon_label, label

RESEARCH_BANNER = (
    "Research mode. Every algorithm is unlocked, and the output may be easier to detect. "
    "Not for real secrets."
)
_ICON_SIZE = 14


class ResearchBanner(QFrame):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("researchBanner")
        self.text = label(RESEARCH_BANNER, wrap=True)
        row = QHBoxLayout(self)
        row.setContentsMargins(10, 6, 10, 6)
        row.setSpacing(8)
        row.addWidget(icon_label("flask", theme.ACCENT_300, _ICON_SIZE))
        row.addWidget(self.text, 1)
