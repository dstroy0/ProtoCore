#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The ASD-STE100 rules over a source file's comments. The rules are the ones ste_check.py applies to
# the technical documents. This module reads them through that file. The tree holds one rule set.
# This module writes the comments of a file to build/gate/ste_comments.txt, one line a line with the
# code lines empty, and the checker reads that file. A finding then names the line a reader opens.
#

import importlib.util
import os
import re

from .repository import REPOSITORY
from .scan import MARKER

PROSE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STE_CHECK = os.path.join(PROSE, "ste_check.py")
STE_NAMES = os.path.join(PROSE, "ste_names.txt")
COMMENTS = os.path.join(REPOSITORY, "build", "gate", "ste_comments.txt")

_CHECKER = []
# A Doxygen tag at the start of a comment line, with @ before its name. Only the names Doxygen gives its commands
# count, because a style sheet in a comment also opens a line with @, as @media does. The backslash form is not
# read, because TeX in a comment opens a line with \ref or \par too.
# The mark of a Doxygen comment on the member before it, in either of its forms
MEMBER_MARK = re.compile(r"/\*\*<|//[/!]<")
DOXYGEN_TAG = re.compile(
    r"^@(?:param|tparam|return|returns|retval|brief|details|note|warning|attention|remark|remarks|see|sa|pre|post|"
    r"throws|throw|exception|invariant|todo|deprecated|since|file|defgroup|ingroup|addtogroup|struct|enum|def|"
    r"typedef|fn|var|class|union|namespace|example|code|endcode|bug|par|li|ref|copydoc|internal|private|public)\b"
)
# The tags that open and close an example of code, or a verbatim table, in a Doxygen comment.
CODE_OPEN = re.compile(r"^[@\\](?:code|verbatim)\b")
CODE_CLOSE = re.compile(r"^[@\\]end(?:code|verbatim)\b")
# A Doxygen name command and its name. The name is code, as a backtick span is. This view puts the name in a
# backtick span. Thus the checker reads it as code, and not as a word of the sentence.
NAME_COMMAND = re.compile(r"[@\\](?:[pcae]|ref|param(?:\[[a-z,]+\])?|tparam|var|retval|file)[ \t]+")
COMMAND_NAME = re.compile(r"[A-Za-z_]\w*(?:(?:::|->|[./])\w+)*")
# A backtick span, or a double quotation mark. A walk over these tokens steps over each span whole. Thus a mark inside
# a span is not a quotation mark.
SPAN_OR_MARK = re.compile(r'`[^`]*`|"')


def open_mark(text, at):
    """The index of the first double quotation mark at or after @p at that no backtick span holds, or -1."""
    for token in SPAN_OR_MARK.finditer(text, at):
        if token.group(0) == '"':
            return token.start()
    return -1


def named(text):
    """text with the name after each Doxygen name command put in a backtick span."""
    out, at = [], 0
    for command in NAME_COMMAND.finditer(text):
        name = COMMAND_NAME.match(text, command.end()) if command.start() >= at else None
        if name:
            out.append(text[at : command.end()] + "`" + name.group(0) + "`")
            at = name.end()
    out.append(text[at:])
    return "".join(out)


def quoted(text, inside):
    """text with the code token of the checker in place of each part inside double quotation marks, and whether a
    quotation stays open.

    A quotation is the text of its source, as an RFC states it, and this view does not grade it. The checker reads the
    token as code, and does not count it as a word. The view adds no backtick. Thus a backtick of the comment pairs as
    it did before. A quotation can continue on the next comment line. Thus @p inside tells whether the line starts
    inside one. A full stop, a question mark or an exclamation mark at the end of a quotation stays outside the token.
    Thus the sentence of the comment still ends there. A quotation mark inside a backtick span is code, and opens no
    quotation."""
    out, at = [], 0
    while at < len(text):
        mark = text.find('"', at) if inside else open_mark(text, at)
        if not inside:
            if mark < 0:
                out.append(text[at:])
                break
            out.append(text[at : mark + 1])
            at, inside = mark + 1, True
            continue
        end = len(text) if mark < 0 else mark
        part = text[at:end]
        tail = part[len(part.rstrip(".?!")) :] if mark >= 0 else ""
        body = part[: len(part) - len(tail)]
        out.append((checker().CODE_SPAN if body.strip() else body) + tail)
        if mark < 0:
            break
        out.append('"')
        at, inside = mark + 1, False
    return "".join(out), inside


def checker():
    """The ste_check module, loaded once from the prose folder."""
    if not _CHECKER:
        spec = importlib.util.spec_from_file_location("ste_check", STE_CHECK)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _CHECKER.append(module)
    return _CHECKER[0]


def comment_text(said):
    """The prose view with each comment marker taken off. A code line stays empty. A comment block
    ends where the code starts, and the line numbers stay the file's.

    A Doxygen tag, such as @param, @return or @note, opens an entry of its own. The checker starts a
    sentence only before a capital letter, a digit, a back quote or a bracket. This view gives each
    tag line the mark of a list item, and the checker then reads the tag and its lines as one item. A
    comment on a member after its code, /**< or ///<, is an item of its own too, without the code.

    The lines from @code to @endcode are an example of code, and the lines from @verbatim to @endverbatim are a
    table. Neither is prose. This view keeps them empty."""
    text = []
    example = False
    inside = False
    for line in said:
        member = MEMBER_MARK.search(line)
        if member:
            # a member's own comment, after the code it documents, is an item of its own
            text.append("- " + quoted(named(line[member.end() :].replace("*/", "").strip()), False)[0])
            inside = False
            continue
        stripped = MARKER.sub("", line).strip()
        # A quotation ends with its comment. A line with no comment text closes an open one.
        stripped, inside = quoted(named(stripped), inside) if stripped else ("", False)
        if CODE_OPEN.match(stripped):
            example = True
        if example:
            example = not CODE_CLOSE.match(stripped)
            text.append("")
            continue
        text.append("- " + stripped if DOXYGEN_TAG.match(stripped) else stripped)
    return text


def ste_findings(said):
    """(line number, what) for each ASD-STE100 rule a comment breaks."""
    ste = checker()
    os.makedirs(os.path.dirname(COMMENTS), exist_ok=True)
    with open(COMMENTS, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(comment_text(said)) + "\n")
    names = ste.word_list(STE_NAMES) if os.path.isfile(STE_NAMES) else set()
    return [(number, "ste %s: %s" % (rule, what)) for number, rule, what in ste.findings(COMMENTS, set(), names)]
