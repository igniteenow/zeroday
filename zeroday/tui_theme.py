"""Shared Hermes-pattern dark palette for zeroday's terminal surfaces.

Single source of truth so the deck (tui.py) and the chat surface (chat.py)
never drift apart. Values are the Hermes Agent ui-tui DARK_SEEDS verbatim.
"""

BG = "#101014"
SURFACE = "#1a1a2e"
PRIMARY = "#FFD700"
ACCENT = "#FFBF00"
BORDER = "#CD7F32"
TEXT = "#FFF8DC"
MUTED = "#8a8a9a"
STATUS_GOOD = "#8FBC8F"
STATUS_WARN = "#FFD700"
STATUS_BAD = "#FF8C00"
STATUS_CRIT = "#FF6B6B"
SEV = {"critical": STATUS_CRIT, "high": STATUS_BAD, "medium": STATUS_WARN,
       "low": "#4dabf7", "info": MUTED}
