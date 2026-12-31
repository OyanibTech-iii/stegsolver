"""
Modular terminal text animations for StegPwn.
Provides smooth typewriter / appearing-text and line-reveal animations
with automatic non-TTY fallback and optional skip support.
"""

from __future__ import annotations

import re
import sys
import time

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _iter_visible_tokens(text: str):
    """Yield ANSI escape sequences as single non-sleeping tokens, or single characters."""
    pos = 0
    n = len(text)
    while pos < n:
        if text[pos] == "\x1b":
            m = _ANSI_ESCAPE_RE.match(text, pos)
            if m:
                yield m.group(0), False
                pos = m.end()
                continue
        yield text[pos], True
        pos += 1


def typewriter(
    text: str,
    delay: float = 0.02,
    newline: bool = True,
    animate: bool = True,
) -> None:
    """
    Print text character-by-character with a sleep delay to create an
    appearing-text animation.

    If `animate` is False or stdout is not an interactive TTY, prints
    immediately without sleeping.
    """
    if not animate or delay <= 0 or not sys.stdout.isatty():
        print(text, end="\n" if newline else "", flush=True)
        return

    try:
        for token, should_sleep in _iter_visible_tokens(text):
            sys.stdout.write(token)
            sys.stdout.flush()
            if should_sleep:
                time.sleep(delay)
        if newline:
            sys.stdout.write("\n")
            sys.stdout.flush()
    except KeyboardInterrupt:
        sys.stdout.write("\n")
        sys.stdout.flush()
        raise


def reveal_lines(
    text: str,
    line_delay: float = 0.04,
    char_delay: float = 0.0,
    animate: bool = True,
) -> None:
    """
    Reveal multi-line text (such as an ASCII art banner) progressively.

    - When `char_delay > 0`, reveals characters with a fast sleep animation.
    - Otherwise reveals line-by-line using `line_delay`.
    - Falls back to instant print when `animate` is False or stdout is piped.
    """
    if not animate or (line_delay <= 0 and char_delay <= 0) or not sys.stdout.isatty():
        print(text, flush=True)
        return

    lines = text.splitlines()
    try:
        for line in lines:
            if char_delay > 0:
                for ch in line:
                    sys.stdout.write(ch)
                    sys.stdout.flush()
                    if ch != " ":
                        time.sleep(char_delay)
                sys.stdout.write("\n")
                sys.stdout.flush()
            else:
                sys.stdout.write(line + "\n")
                sys.stdout.flush()
            if line_delay > 0:
                time.sleep(line_delay)
    except KeyboardInterrupt:
        sys.stdout.write("\n")
        sys.stdout.flush()
        raise


def loading_sequence(
    message: str = "Initializing StegPwn...",
    char_delay: float = 0.025,
    pause: float = 0.15,
    animate: bool = True,
) -> None:
    """Display a short appearing-text startup status message."""
    typewriter(message, delay=char_delay, newline=True, animate=animate)
    if animate and pause > 0 and sys.stdout.isatty():
        time.sleep(pause)
