#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Which tier a pattern is in, and the note on why a regex never decides that.
#

from .bans import BANNED
from .grammar import GRAMMAR_AUTHORITY
from .locale import LOCALE

DOC_119 = "code-documentation:119"
DOC_146 = "code-documentation:146"
DOC_148_COMMENTS_155 = "code-documentation:148, code-comments:155"
DOC_141 = "code-documentation:141"
DOC_141_ONE_AUTHOR = "code-documentation:141, one author"


# ====================================================================
# THE TWO TIERS, AND WHAT DECIDES WHICH ONE A PATTERN IS IN
# ====================================================================
#
# TIER A is a NAMED-CONSTRUCTION BAN: a construction one of the two standards bans in a sentence,
# quoted below with the file and line it is on, or a phrase or construction the NARA Writing Style
# Guide names in a section, cited by the section in grammar.py. Tree-wide, no opt-in, no per-repo setting, every hit
# a finding. A per-repo switch on this tier would exempt a repository from a standard it is already
# under, which is backwards: the standard is the tree's, not each repository's.
#
# TIER B is FREQUENCY-SCORED VOCABULARY: a word or an idiom, reported with what it costs a human
# writer where that has been measured. The majority of it is the machine-prose vocabulary code-documentation
# section 135 through 141 lists by word. The rest is this file's own house style, calibrated on
# orior's theory research papers and named as such in the report.
#
# THE TIER IS DECIDED BY THE SENTENCE IN THE STANDARD, NEVER BY THE REGEX. This is the correction
# that matters and it runs both ways:
#
#   `rather` is one token and matches one word. Stage_of calls it a word. Its ban is stated
#   outright at code-documentation:110 and again at code-comments:200. It is TIER A.
#   `\bis what (separates|retains|...)` is a construction by shape and by authority alike, and the
#   verbs this file added to it beyond the standard's ten are TIER A all the same, because the
#   construction is the thing banned and the verb list is how far it reaches.
#   The X-not-Y patterns span several words and are TIER A. The superlative-adjective group spans
#   several words too and is TIER B, because section 137 lists adjectives.
#
# WHAT THE TIER CHANGES. Nothing about whether a run passes: prose never fails a build in either
# tier, --strict included, and the exit rule at the foot of main() is the whole of that contract.
# It changes what the report says, and it is the line an autofix would have to respect.
#
# A BANNED HINGE IS DISSOLVED, NEVER REPLACED. There is no --fix here and there must never be one
# for TIER A. code-documentation:110 bans `rather`; its obvious repair is the X-not-Y shape, which
# section 146 bans forty lines later in the same document: "The X-not-Y shape sounds decisive and
# carries almost nothing... State the thing that is true and let the contrast go unsaid, unless the
# reader would otherwise land on the wrong one." An automatic repair of the first rule produces the
# second at scale and reports a fix for every one. The two legal treatments are to give the second
# half its own plain sentence, or to drop the weaker half, and section 146's test decides which. A
# machine cannot run that test. Section 143 says the same thing from the other side: bans name
# CONSTRUCTIONS. Detection AND repair operate on constructions and never on words. TIER A is
# report-only, permanently. A token-for-token orthographic swap is the only class an autofix could
# ever own here, and that is the alphabet stage and not this table.
AUTHORITY = {
    # Three tokens banned outright by code-comments:200. Two of them, `so a` and `rather`, also
    # carry a documentation ban at code-documentation:110. The third is banned in every form and
    # on every page, and the define family is in for it.
    r"\brather\b": "code-documentation:110, code-comments:200",
    r"\bso an?\b": "code-documentation:110, code-comments:200",
    # The comma-so consequence clause code-documentation:112 describes, which the so-a token above
    # only partly reaches. The ban is on every comma-so clause whatever word follows. It is a named
    # construction and belongs in Tier A.
    r",\s+so\s+(?!that\b|far\b)": "code-documentation:112",
    r"\b(?:mis)?spell(?:s|ed|ing|ings)?\b": "code-comments:200, every page",
    r"\badd up\b": "code-documentation:110",
    # The measured tics. code-documentation:116 through :121 gives each one its rise.
    r"\bthe one that matters\b": "code-documentation:116",
    r"\bis the one\b": "code-documentation:116",
    r"\bwhich is (why|what|the)\b": "code-documentation:117, code-comments:206",
    r"\band nothing else\b": "code-documentation:118, code-comments:207",
    r"\bthat is the whole\b": DOC_119,
    r"\bis the whole (of|rule|point|thing|question|claim|job|story)\b": DOC_119,
    r"\bthe whole (point|question|claim|rule|job|story) (is|was)\b": DOC_119,
    r"\bwhat survives\b": "code-documentation:120",
    # The second pass. code-documentation:126 through :131.
    r"\bis what makes\b": "code-documentation:126, code-comments:205",
    r"\bis what (separates|retains|tells|puts|says|makes|supplies|gives|decides|holds|stops|lets"
    r"|carries|costs|reads|buys|pays|spends|earns|wins|prices|slots|books)\b": "code-documentation:126, code-comments:205",
    r"\b(is|was|are|were) an? [\w-]+ and never an? [\w-]+": "code-documentation:127",
    r"\band nothing more\b": "code-documentation:128, code-comments:207",
    r"\band no more\b": "code-documentation:128, code-comments:207",
    r"\bthe one (thing|place|case|word|reason|table|file|grain|repair|mistake|addition|column)\b": "code-documentation:129, code-comments:207",
    r"\bthe whole of (the|what|it)\b": "code-documentation:130, code-comments:207",
    r"\bis precisely (what|why|the)\b": "code-documentation:131",
    r"\b(what|that) matters (is|here|max)\b": "code-documentation:131",
    # No rhetorical sentence shapes. code-documentation:146, code-comments:199.
    r"cost and not a defect": DOC_146,
    r"\b(is|was|are|were) an? [\w-]+ and not an? [\w-]+": DOC_146,
    r"\b(is|was|are|were) the [\w-]+ and not the [\w-]+": DOC_146,
    r"(?m)(?:\A|(?<=[.!?] ))(?:(?:An?|The) )?[\w-]+, not (?:(?:an?|the) )?[\w-]+\.(?:\s|\Z)": DOC_146,
    r"\bhas no call and no text:": DOC_146,
    # Nothing inanimate speaks. code-documentation:147, code-comments:156.
    r"\b(name|definition|token|type|structure|constraint)s?\s+(says|say|signals|signal|encodes|encode|"
    r"conveys|convey|announces|announce|advertises|advertise|makes clear|make clear)\b": "code-documentation:147, code-comments:156",
    # No conversational filler. Four forms are named by name in both files.
    r"load-bearing": "code-documentation:148",
    r"\blet['’]s\b": DOC_148_COMMENTS_155,
    r"\bdiv(e|es|ing) (into|in|deeper)\b": DOC_148_COMMENTS_155,
    r"\b(certainly|absolutely|of course)[!,]": DOC_148_COMMENTS_155,
    r"\bit (is|'s) (important|worth|useful|helpful) (to note|noting|to remember|to mention|mentioning)\b": DOC_148_COMMENTS_155,
    # The machine register. code-documentation:141.
    r"\bas an ai\b": DOC_141,
    r"\bas a language model\b": DOC_141,
    r"\bmy training data\b": DOC_141,
    r"\b(i apologi[sz]e|my apologies|sorry for the)\b": DOC_141,
    # One author. The register code-documentation:141 bans, in the form that credits a session, a
    # role or orior with the author's own observation.
    r"\b(a|the|one|each|every|another) (later|earlier|previous|next|other|second|third|peer"
    r"|builder) sessions?\b": DOC_141_ONE_AUTHOR,
    r"\bpeer sessions?\b": DOC_141_ONE_AUTHOR,
    r"\b(every|each) session (builds|reads|takes|writes|runs)\b": DOC_141_ONE_AUTHOR,
    r"\bin (one|a single|the same|an earlier|a later) session\b": DOC_141_ONE_AUTHOR,
    r"\bthis session(?: (?:read|wrote|found|ran|measured|produced)\b|['’]s work\b)": DOC_141_ONE_AUTHOR,
    r"\bsessions? (fed|relayed|reported|contributed)\b": DOC_141_ONE_AUTHOR,
    r"\b(the|your|our) theorists?\b": DOC_141_ONE_AUTHOR,
    r"\bproject architect\b": DOC_141_ONE_AUTHOR,
    r"\bprecision measurement specialist\b": DOC_141_ONE_AUTHOR,
    r"\blead of the private\b": DOC_141_ONE_AUTHOR,
    r"\b(relayed|reported|flagged|found|caught|reproduced) by (the |a )?(\w+ )?(session|peer"
    r"|theorist|writer|specialist|architect)\b": DOC_141_ONE_AUTHOR,
    r"\b(relayed|reported|flagged|found|caught|written) by orior\b": DOC_141_ONE_AUTHOR,
    r"\borior['’]s (reading|framing|bounds?|why|formalization|hand conversion)\b": DOC_141_ONE_AUTHOR,
    r"\b(agreed with|per) orior\b": DOC_141_ONE_AUTHOR,
    r"\borior (confirmed|checked|changed|gave|framed)\b": DOC_141_ONE_AUTHOR,
    r"\bbiohub-cell-tracking-\d+\b": DOC_141_ONE_AUTHOR,
    r"\bleaderboard disruptor\b": DOC_141_ONE_AUTHOR,
    # The which-is clause again, in the form the later tier wrote it.
    r"\bwhich is (what|why|how|the (difference|point|whole|answer|reason|rule))\b": "code-comments:206",
}

# The sections of the style guide, for the plain phrases and the constructions in grammar.py. A pattern
# a standard above already cites retains that citation.
for _pattern, _cited in GRAMMAR_AUTHORITY.items():
    AUTHORITY.setdefault(_pattern, _cited)


def orphans_of(authority, banned):
    """The selectors of authority that name no pattern of banned. The import stops when there is one.

    A selector that names no pattern makes no finding. Thus its tier reports clean for all time, and no
    run shows the fault. The stop at import shows it before the first run.
    """
    orphans = tuple(one for one in authority if one not in banned)
    if orphans:
        raise SystemExit(
            "docs_check: AUTHORITY names %d pattern(s) that are not in BANNED. A tier "
            "selector matching nothing reports clean forever.\n  %s" % (len(orphans), "\n  ".join(orphans))
        )
    return orphans


_ORPHANS = orphans_of(AUTHORITY, BANNED)


# The tokens whose ban holds in comments only. None is: of the three code-comments:200 bans
# outright, `so a` and `rather` carry a documentation ban of their own at code-documentation:110,
# and the third is banned on every page. The set stays for a ban a standard scopes to comments.
COMMENT_ONLY = frozenset()


def tier_of(pattern):
    """A for a named-construction ban, B for frequency-scored vocabulary, alphabet for a locale form.

    Read AUTHORITY above for why this is not stage_of with different words.
    """
    if pattern in LOCALE:
        return "alphabet"
    return "A" if pattern in AUTHORITY else "B"
