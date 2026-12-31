"""
Modular ASCII art banner for StegPwn.
"""

from __future__ import annotations

from animations import loading_sequence, reveal_lines

ASCII_ART = r"""
   _____ _______ ______ _____  _______          ___   _
  / ____|__   __|  ____/ ____||  __ \ \        / / \ | |
 | (___    | |  | |__ | |  __ | |__) \ \  /\  / /|  \| |
  \___ \   | |  |  __|| | |_ ||  ___/ \ \/  \/ / | . ` |
  ____) |  | |  | |___| |__| || |      \  /\  /  | |\  |
 |_____/   |_|  |______\_____||_|       \/  \/   |_| \_|
""".strip("\n")

TAGLINE = "  [ CTF Image Steganography Solver :: Fast Flag Hunter ]"

# ANSI color codes
_CYAN_BOLD = "\033[1;96m"
_RED_BOLD = "\033[1;91m"
_DIM = "\033[2m"
_RESET = "\033[0m"


def get_banner_text(use_color: bool = False) -> str:
    """Return the formatted ASCII banner string, optionally colored."""
    if use_color:
        return f"{_CYAN_BOLD}{ASCII_ART}{_RESET}"
    return ASCII_ART


def show_banner(use_color: bool = False, animate: bool = True) -> None:
    """Render the StegPwn ASCII art banner with an appearing text animation."""
    banner_art = get_banner_text(use_color=use_color)
    reveal_lines(banner_art, line_delay=0.05, animate=animate)

    if use_color:
        tagline_str = f"{_RED_BOLD}{TAGLINE}{_RESET}"
    else:
        tagline_str = TAGLINE

    loading_sequence(tagline_str, char_delay=0.015, pause=0.12, animate=animate)
    print()
