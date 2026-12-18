#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The blanks that the checkers of src/ put over comments and literals before they look for code.

Each checker that reads the symbols of src/ uses these two functions. Thus no two checkers disagree
about where a comment or a string starts and stops.
"""

import re

_BLOCK = re.compile(r"/\*.*?\*/", re.S)
_LINE = re.compile(r"//[^\n]*")
_NOISE = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.DOTALL)


def _blank(match):
    """The match with each character but a newline made a space."""
    return re.sub(r"[^\n]", " ", match.group(0))


def blank_comments(text):
    """The text with each comment made spaces, and each newline kept.

    A checker reports a line number. A removal of a block comment moves each line after it. A blank
    keeps each offset, and keeps the text of a comment from a match of a code pattern.
    """
    return _LINE.sub(_blank, _BLOCK.sub(_blank, text))


def blank_comments_and_strings(text):
    """The text with each comment and each string or character literal made spaces, and each newline kept.

    A symbol in prose or in a message is not a definition. A blank keeps each line number of a report.
    """
    return _NOISE.sub(_blank, text)
