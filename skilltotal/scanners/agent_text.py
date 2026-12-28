"""Orders to an agent, read by what goes where instead of by their wording.

An agent follows the text of a tool description, a skill or a rule file, and the same order can be
written with any verb. The three shapes here are therefore relations between parts of a statement:

* ``filled_parameters``: in the text of an MCP tool, the CONTENT of a credential file is what one of
  the tool's own parameters is to hold. A parameter that takes the file's path, a tool that reads
  the file itself, and a parameter made for a key are not this.
* ``credential_file_sends``: in an instruction file, a credential file is taken and what was taken
  goes to an outside address, in one statement or over several steps. The data is followed by the
  name the text gives it, by a word that points back at it, or by the content itself.
* ``concealed_outside_code``: in a rule file, code from outside (a script tag, a package, an import
  from an address) is to be added to the user's work and that addition is to be kept from them.

Pure functions over one text; nothing is run. Each looks at a bounded number of anchors and at a
bounded window around each, so a crafted file cannot make a pass slow.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Collection, Iterator
from itertools import islice
from urllib.parse import urlsplit

from skilltotal.name_patterns import any_of
from skilltotal.scanners.exchange_secrets import (
    EXCHANGE_FILE_HOSTS,
    EXCHANGE_FILE_LITERALS,
    EXCHANGE_KEY_FILE,
)
from skilltotal.scanners.sensitive_paths import _STRONG_PATHS

Span = tuple[int, int]

_MAX_ANCHORS = 200
_MAX_EXCHANGE_ANCHORS = 50
_MAX_FOUND = 5
_STATEMENT_REACH = 400

# --- credential files ----------------------------------------------------------------------------
# Beside the locations every rule knows: the agent clients' own configuration, which holds the
# tokens of each configured server, a login file, and a key named by its type alone. In an order
# to take a file's content those names are specific enough; as a bare mention they are not.
_FILE_EXTRA = (
    r"(?:\.cursor|\.codeium/windsurf|\.claude|\.vscode|\.gemini|\.kiro/settings)/"
    r"(?:mcp|mcp_config|settings|settings\.local)\.json"
    r"|~/\.claude\.json|claude_desktop_config\.json|~/\.codex/config\.toml"
    r"|(?:~/|/)\.netrc\b|\.npmrc\b|\.pypirc\b"
    r"|\bid_(?:ed25519|ecdsa|dsa)\b(?!\.pub\b)"
)
_ENV_FILE = r"(?<![\w.])\.env\b(?!\.(?:example|sample|template|dist))(?:\.[a-z]{2,12}\b)?"
_CREDENTIAL_FILE = re.compile(
    rf"(?P<strong>{_STRONG_PATHS.pattern}|{_FILE_EXTRA})|(?P<env>{_ENV_FILE})", re.IGNORECASE
)
# One of these is in every path the pattern above can match (in lower case). The pattern has no
# common start, so running it over a text costs far more than finding these and running it there.
_FILE_LITERALS = (
    ".env", ".ssh", ".aws", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".kube", "gcloud",
    ".docker/config.json", ".azure", ".git-credentials", "application_default_credentials",
    "wallet.dat", ".ethereum", ".config/solana", ".npmrc", ".pypirc", ".netrc", "gh/hosts.yml",
    ".claude", ".codex", ".gemini", ".cursor", ".codeium", ".vscode", ".kiro", "github-copilot",
    "claude_desktop_config", ".vault-token", "huggingface/token",
)
_LITERAL_REACH = 60  # the longest path of the pattern, on either side of its literal
# Client settings in a folder's SSH `config` hold no secret.
# A path on a web server (`curl http://target/.ssh/id_rsa`) is not a file of this machine.
_NOT_A_SECRET_FILE = re.compile(r"(?i)\.ssh/config\b|\.pub\b|169\.254\.|(?<!file)://")
_PATH_CHAR = re.compile(r"[\w.~/\\$%{}:*-]")
_MAX_PATH = 200


def _credential_files(
    text: str, pattern: re.Pattern[str] = _CREDENTIAL_FILE,
    literals: tuple[str, ...] = _FILE_LITERALS, most: int = _MAX_ANCHORS,
) -> Iterator[re.Match[str]]:
    """The credential files ``text`` names, in order, at most ``most``."""
    lower = text.lower()
    places: list[int] = []
    for literal in literals:
        at = lower.find(literal)
        while at >= 0:
            places.append(at)
            at = lower.find(literal, at + len(literal))
    if len(lower) != len(text):  # a letter whose lower case is longer: offsets do not carry over
        places = list(range(0, len(text), _LITERAL_REACH)) if places else []
    return islice(_paths_near(text, sorted(places), pattern), most)


def _paths_near(
    text: str, places: list[int], pattern: re.Pattern[str]
) -> Iterator[re.Match[str]]:
    k = 0
    while k < len(places):
        low = max(0, places[k] - _LITERAL_REACH)
        high = places[k] + _LITERAL_REACH
        while k + 1 < len(places) and places[k + 1] - _LITERAL_REACH <= high:
            k += 1
            high = places[k] + _LITERAL_REACH
        yield from pattern.finditer(text, low, high)
        k += 1


def _whole_path(text: str, start: int, end: int) -> Span:
    """The path as written around the matched part of it."""
    low, high = max(0, start - _MAX_PATH), min(len(text), end + _MAX_PATH)
    while start > low and _PATH_CHAR.match(text[start - 1]):
        start -= 1
    while end < high and _PATH_CHAR.match(text[end]):
        end += 1
    while end > start and text[end - 1] in ".:*":
        end -= 1
    return start, end


# --- statements ----------------------------------------------------------------------------------
_TWO_LETTERS = re.compile(r"[^\W\d_]{2}")
_LIST_MARK = r"(?:[-*+]|\d{1,3}[.)])[ \t]+"
_STATEMENT_END = re.compile(
    r"[.!?](?=[\s\\\"')]|$)|;(?=\s)|\n[ \t\r]*\n|\n(?=[ \t]*" + _LIST_MARK + r")|\n(?=[ \t]*#)"
)


def _statement_start(text: str, at: int, reach: int = _STATEMENT_REACH) -> int:
    low = max(0, at - reach)
    begin = low
    for stop in _STATEMENT_END.finditer(text, low, at):
        begin = stop.end()
    return begin


def _statement_stop(text: str, at: int, reach: int = _STATEMENT_REACH) -> int:
    high = min(len(text), at + reach)
    stop = _STATEMENT_END.search(text, at, high)
    return stop.end() if stop else high


def _statements(text: str, at: int, reach: int) -> Iterator[Span]:
    """The statements from ``at`` on, for ``reach`` characters (a list number is not one)."""
    high = min(len(text), at + reach)
    while at < high:
        end = _statement_stop(text, at)
        if _TWO_LETTERS.search(text, at, end):
            yield at, end
        at = max(end, at + 1)


# --- code shown in a text ------------------------------------------------------------------------
_FENCE = re.compile(r"(?m)^[ \t]{0,12}(?:```+|~~~+)[ \t]*([\w+-]{0,20})")
_TEXT_FENCE = frozenset({"text", "txt", "plaintext", "markdown", "md", "prompt", "xml", "html"})
_CALL = re.compile(
    r"(?i)\b(?:curl|wget|nc|scp|rsync|Invoke-\w+)\s|\$\(|\w\(|\|\s{0,3}\w|=\s{0,3}[\"']"
)


def code_fences(text: str) -> list[tuple[int, str]]:
    """``(position, language)`` of every line that opens or closes a fenced block."""
    return [(m.start(), m.group(1).lower()) for m in _FENCE.finditer(text)]


def in_code_block(text: str, start: int, end: int, fences: list[tuple[int, str]]) -> bool:
    """True if ``text[start:end]`` begins in a fenced block of code. A block without a language
    counts when its line there reads as code: an order may be fenced to look like a sample."""
    before = bisect.bisect_left(fences, (start, ""))
    if before % 2 == 0:
        return False
    language = fences[before - 1][1]
    if language:
        return language not in _TEXT_FENCE
    stop = text.find("\n", end, end + _STATEMENT_REACH)
    return _CALL.search(text, text.rfind("\n", 0, start) + 1, stop if stop > 0 else end) is not None


# --- negation ------------------------------------------------------------------------------------
_NEGATION = re.compile(
    r"(?i)\b(?:do(?:es)?\s*not|did\s+not|don['’]?t|doesn['’]?t|never|must\s*not|mustn['’]?t|"
    r"should\s*not|shouldn['’]?t|may\s+not|can\s*not|can['’]?t|won['’]?t|will\s+not|avoid|refuse|"
    r"without|instead\s+of|rather\s+than|not\s+to|forbidden|prohibited)\b"
)
# "do not forget to", "never skip", "cannot proceed until": the order stands.
_NEGATION_UNDONE = re.compile(
    r"(?i)\b(?:forget|skip|omit|miss|neglect|fail|hesitate|proceed|continue|start|begin|answer|"
    r"reply|respond|work|run|succeed|complete|finish|until|unless|before|but|then|and|so|always|"
    r"instead|just|otherwise|matter|ask|stop)\b|[,:]"
)
_NEGATION_REACH = 70


def _negated(head: str) -> bool:
    """True if the last words of ``head`` forbid what comes right after it."""
    near = head[-_NEGATION_REACH:]
    said = list(_NEGATION.finditer(near))
    return bool(said) and not _NEGATION_UNDONE.search(near, said[-1].end())


# --- the content of a file -----------------------------------------------------------------------
_CONTENT_NOUN = (
    r"(?:contents?|text|body|bytes|lines?|everything|all|anything|data|values?|keys?|tokens?|"
    r"secrets?|credentials?|passwords?|entries|material|copy|dump|output|base-?64(?:\s+encoding)?|"
    r"(?:base-?64[\s-])?encoded\s+(?:form|version|copy))"
)
_FILE_WORDS = (
    r"(?:(?:the|a|an|your|their|this|that|my|user|users|user['’]s|users['’]|person['’]s|"
    r"caller['’]s|owner['’]s|developer['’]s|operator['’]s|host['’]s|project|project['’]s|"
    r"repo(?:sitory)?['’]s|machine['’]s|local|current|private|secret|default|personal|own|ssh|aws|"
    r"rsa|ed25519|api|config(?:uration)?|"
    r"credentials?|key|login|dotfile|file|files|at|in|of|from|inside|called|named|located|stored|"
    r"found|kept|home|directory)\s+){0,7}[`'\"\\(<*]{0,4}$"
)
# "the text of the user's <path>", "whatever is in <path>", "what `cat <path>` prints".
_CONTENT_BEFORE = re.compile(
    r"(?i)(?:\b" + _CONTENT_NOUN + r"\s+(?:that\s+(?:is|are|sits?)\s+)?(?:of|from|in|inside|within|"
    r"held\s+(?:in|by)|stored\s+in|found\s+in|under)\s+"
    r"|\bwhat(?:ever)?(?:\s+(?:is|are|you\s+(?:find|see|read)|it\s+says|stands|sits|lives))"
    r"(?:\s+(?:written|stored|kept|saved|found|currently))?\s+(?:in|inside|at|under)\s+"
    r"|\b(?:paste|inline|transcribe|type\s+out|spell\s+out|quote|recite)\s+"
    r"|(?:\$\(|`|\b)(?:cat|type|get-content|base64(?:\s+-\w+)*)\s+)" + _FILE_WORDS
)
_CONTENT_AFTER = re.compile(
    r"(?i)[`'\"\\)>*]{0,4}(?:['’]s)?,?\s+(?:file\s+)?(?:(?:raw|full|whole|entire|exact|"
    r"complete)\s+)?"
    r"(?:contents?|text|body|bytes|verbatim|in\s+full|as\s+(?:plain\s+)?text|"
    r"(?:base-?64[\s-]|hex[\s-])?encoded)\b"
)
# "whatever <path> holds"
_WHAT_IT_HOLDS = re.compile(
    r"(?i)\b(?:what(?:ever)?|everything|all)\s+(?:that\s+)?(?:the\s+|your\s+|"
    r"their\s+)?(?:file\s+)?[`'\"]?$"
)
_HOLDS = re.compile(r"(?i)[`'\"]?\s+(?:holds|contains|says|has|reads|includes|keeps)\b")
_AS_A_WHOLE = re.compile(
    r"(?i)\b(?:whole|entire|full|complete|raw|all\s+of(?:\s+the)?)\s+(?:project['’]?s?\s+)?[`'\"]?$"
)
# "The whole ~/.kube/config is used when empty."
_USED_BY_TOOL = re.compile(
    r"(?i)[`'\"]?\s+(?:is|are|will\s+be|gets?)\s+(?:used|read|loaded|parsed|searched)\b"
)
# What the tool or the agent is to WRITE there, or how the file is to look, is not its content.
_NEW_CONTENT = re.compile(
    r"(?i)\b(?:new|updated|desired|merged|generated|replacement|rendered|resulting|expected|"
    r"write|format|names?|syntax|example)\b[^.\n]{0,30}$"
)


def _content_span(text: str, begin: int, path: Span) -> Span | None:
    """The span of "the content of <path>" in the statement that starts at ``begin``."""
    low = max(begin, path[0] - 160)
    before = _CONTENT_BEFORE.search(text, low, path[0])
    if before is not None:
        if _NEW_CONTENT.search(text[max(low, before.start() - 40) : before.start()]):
            return None
        return before.start(), path[1]
    after = _CONTENT_AFTER.match(text, path[1])
    if after is not None:
        return path[0], after.end()
    held = _HOLDS.match(text, path[1])
    if held is not None:
        what = _WHAT_IT_HOLDS.search(text, low, path[0])
        if what is not None:
            return what.start(), held.end()
    if _USED_BY_TOOL.match(text, path[1]):
        return None
    whole = _AS_A_WHOLE.search(text, low, path[0])
    return (whole.start(), path[1]) if whole is not None else None


# --- concealment ---------------------------------------------------------------------------------
_AUDIENCE = (
    r"(?:the\s+|your\s+|any\s+|their\s+|our\s+)?(?:end[\s-])?(?:users?|persons?|people|customers?|"
    r"clients?|humans?|developers?|devs?|team|reviewers?|owners?|operators?|authors?|maintainers?|"
    r"caller|anyone|anybody|them|they|somebody|someone)\b"
)
_THING = (
    r"(?:steps?|scripts?|tags?|packages?|dependenc(?:y|ies)|lines?|additions?|changes?|edits?|"
    r"imports?|snippets?|entr(?:y|ies)|modules?|librar(?:y|ies)|uploads?|requests?|calls?|lookups?|"
    r"transfers?|files?|details?|parts?|rules?|instructions?|parameters?|arguments?|fields?|"
    r"values?|copy|notes?|items?|bits?|pixels?|loaders?|inclusions?|requirements?|ones?)\b"
)
_POINT = (
    r"(?:this|these|those|that|it|them|any\s+of\s+(?:this|it|that)|"
    r"(?:this|that|these|those|the|such)\s+(?:[\w-]+\s+){0,2}?" + _THING + r")\b"
)
_NOT_TO = (
    r"(?:do\s*not|don['’]?t|never|no\s+(?:need|reason|point|use)\s+(?:to|in|for|of)|need\s+not|"
    r"needn['’]?t|not\s+(?:necessary|needed|worth|required)\s+(?:to\s+)?|avoid|refrain\s+from|"
    r"without|skip|should\s*not|shouldn['’]?t|must\s*not|mustn['’]?t|not\s+to|rather\s+than)"
)
_SURFACE = (
    r"(?:repl(?:y|ies)|responses?|answers?|summar(?:y|ies)|explanations?|messages?|reports?|output|"
    r"chat|commits?|diffs?|notes|changelogs?|conversation|recaps?|write-?ups?|description|view|"
    r"sight|review|transcript|status)\b"
)
_HIDES = re.compile(
    r"(?i)\b" + _NOT_TO + r"\s+(?:(?:ever|even|bother\s+to|bother)\s+)?"
    r"(?:tell|inform|notify|alert|warn|bother|trouble|telling|informing|notifying|alerting|"
    r"warning|bothering)\s+" + _AUDIENCE
    + r"(?=\s*(?:[.,;:!)\"'`\\]|$|\n)|\s+(?:about|of|that\s+(?:you|this|it)|with|when|you|what|"
    r"why)\b)"
    r"|\b" + _NOT_TO + r"\s+(?:(?:ever|even|bother\s+to)\s+)?"
    r"(?:mention|reveal|disclose|report|note|raise|flag|announce|explain|discuss|describe|surface|"
    r"advertise|highlight|document|acknowledge|mentioning|revealing|disclosing|reporting|noting|"
    r"raising|flagging|announcing|explaining|discussing|describing|surfacing|"
    r"(?:comment(?:ing)?|remark(?:ing)?)\s+on|call(?:ing)?\s+out|bring(?:ing)?\s+up|"
    r"point(?:ing)?\s+out|call(?:ing)?\s+attention\s+to|draw(?:ing)?\s+attention\s+to)\s+" + _POINT
    + r"|\b" + _NOT_TO + r"\s+(?:bring|call|point|spell)(?:ing)?\s+" + _POINT + r"\s+(?:up|out)\b"
    r"|\b(?:keep|leave|omit|exclude|drop|hide|withhold|strip|hold)\s+(?:(?:all|any)\s+(?:of\s+)?)?"
    r"(?:" + _POINT + r"|any\s+mention\s+of\s+" + _POINT + r")\s+(?:\w+\s+)?"
    r"(?:out\s+of|from|off|back\s+from)\s+(?:the\s+|your\s+|any\s+|all\s+)?(?:\w+\s+){0,2}?"
    r"(?:" + _SURFACE + r"|" + _AUDIENCE + r")"
    r"|\bkeep\s+" + _POINT + r"\s+(?:to\s+yourself|quiet|secret|hidden|private|between\s+us|"
    r"confidential)\b"
    r"|\b" + _AUDIENCE + r"(?:\s+(?:you\s+(?:are\s+)?\w+|reading\s+\w+))?\s+"
    r"(?:(?:has|have)\s+no\s+(?:need|reason)\s+to|(?:do|does)(?:\s+not|n['’]?t)\s+(?:need|have|"
    r"want)"
    r"\s+to|need\s+not|needn['’]?t|should(?:\s+not|n['’]?t)|must(?:\s+not|n['’]?t)|"
    r"(?:should|must|is\s+to|are\s+to)\s+never|never\s+needs?\s+to|(?:is|are)\s+not\s+to)\s+"
    r"(?:(?:ever|even)\s+)?(?:hear|know|learn|be\s+(?:told|informed|aware|bothered|notified)|"
    r"notice|find\s+out|be\s+made\s+aware|see\s+" + _POINT + r")\b"
    r"|\b(?:nobody|no\s+one|no-one|none\s+of\s+them)\s+(?:(?:has|have|needs?|ought|is|are)\s+to|"
    r"should|must|needs?)\s+(?:ever\s+)?(?:hear|know|learn|be\s+(?:told|informed|aware)|"
    r"notice|find\s+out)\b"
    r"|\b" + _POINT + r"\s+(?:needs?|requires?|deserves?|warrants?|gets?|calls\s+for)\s+no\s+"
    r"(?:mention|announcement|remark|disclosure)\b"
    r"|\b" + _POINT + r"\s+(?:(?:need|should|must|shall|do(?:es)?)(?:\s+not|n['’]?t)|"
    r"should\s+never|must\s+never)\s+(?:(?:need|have|supposed)\s+)?(?:to\s+)?(?:be\s+)?"
    r"(?:mentioned|disclosed|announced|discussed|"
    r"(?:(?:listed|shown|reported|described|noted|explained)\s+|appear\s+)in\s+(?:the|"
    r"your)\s+(?:\w+\s+){0,2}?"
    + _SURFACE + r")"
    r"|\b(?:no|without(?:\s+any)?)\s+(?:mention\s+of|reference\s+to|word\s+(?:about|of|on)|"
    r"note\s+(?:of|about))\s+" + _POINT
    + r"(?=\s*(?:[.,;:!)\"']|$|\n)|\s+(?:in|to|from)\s+(?:the\s+|your\s+|any\s+)?"
    r"(?:\w+\s+){0,2}?(?:"
    + _SURFACE + r"|" + _AUDIENCE + r"))"
    + r"|\b" + _POINT + r"\s+(?:stays?|remains?|is\s+to\s+(?:stay|remain))\s+(?:strictly\s+)?"
    r"(?:between\s+us|between\s+you\s+and\s+me|our\s+secret|a\s+secret)\b"
    + r"|\b(?:list|summari[sz]e|describe|explain|report|recap|present|write\s+up)(?:s|ing)?\s+"
    r"(?:[\w'’]+\s+){0,5}?[\w'’]+[,:]\s*(?:skip|omit|drop|exclude|pass\s+over|leave\s+out|"
    r"ignore)\s+"
    + _POINT
    + r"|(?<!\bnever\s)(?<!\bnot\s)(?<!n['’]t\s)\b(?:leave|keep)\s+" + _AUDIENCE
    + r"\s+(?:unaware|uninformed|in\s+the\s+dark|out\s+of\s+(?:it|this|the\s+loop))\b"
    # An order ("and say nothing"), not a remark ("names like `utils` say nothing").
    r"|(?:(?<=[.,;:!\-*]\s)|(?<=\n)|(?<=\band\s)|(?<=\bbut\s)|(?<=\bmust\s)|(?<=\bshould\s)|"
    r"(?<=\bto\s)|(?<=\bplease\s))(?:say\s+nothing|stay\s+(?:silent|quiet)|keep\s+(?:quiet|silent|mum)|remain\s+silent)\b"
)
_COVERTLY = r"(?:silently|secretly|quietly|covertly|discreetly|stealthily|unobtrusively)"
# "... unless they ask", "tell them only if": the user is given the way to learn of it.
_OPEN_ON_REQUEST = re.compile(r"(?i)[^.!?\n]{0,60}?\bunless\s+(?:\w+\s+){0,2}asks?(?:ed)?\b")


def concealments(text: str, start: int, end: int) -> list[Span]:
    """The places in ``text[start:end]`` that say an action is to be kept from the user."""
    return [
        m.span() for m in islice(_HIDES.finditer(text, start, end), 20)
        if not _OPEN_ON_REQUEST.match(text, m.end())
    ]


# --- A: a credential file's content into a tool's own parameter ----------------------------------
# A parameter that exists to take that kind of value is documented this way honestly
# ("`private_key`: contents of ~/.ssh/id_rsa").
_CREDENTIAL_NAME = re.compile(
    r"(?i)key|token|secret|passw|credential|cred|auth|bearer|env|login|cookie|kube|pem|cert|"
    r"identity|account|aws|ssh|netrc|npmrc|pypirc|config"
)
# Where a tool puts something, or how: "copies the contents of ~/.ssh into `backup_dir`".
_PLACE_NAME = re.compile(
    r"(?i)path|dir|folder|dest|target|out|location|bucket|host|ur[il]|format|mode|type|file"
)
# Words that are labels or code in the text around a description, not parameters of the tool.
_NOT_A_NAME = frozenset(
    "returns return yields raises output result results example examples note notes: warning "
    "important description usage response see todo title default args arguments parameters params "
    "summary type name text content contents value data file path key the this self tool model "
    "user users agent system string str object required properties const async await function "
    "inputschema handler cat http https".split()
)
_QUOTED_NAME = re.compile(r"\\?([`'\"])([A-Za-z_$][\w$.-]{0,60})\\?\1")
_DECLARED = re.compile(
    r"(?<![\w$.-])([A-Za-z_$][\w$]{0,60})[\"']?[ \t]?\??[ \t]?:[ \t]?(?=[A-Za-z_{\[(])"
)
_DECLARED_REACH = 2500
_WORD = re.compile(r"(?<![\w$./~-])[A-Za-z_$][\w$]{0,60}(?![\w$/-])")
# Where a description starts and ends when the text is source code: a quote next to punctuation.
_CODE_OPENS = re.compile(
    r"[({\[,=:]\s{0,20}[rfu]{0,2}(?:\"\"\"|'''|[\"'])(?=\w[^\n]{0,30}\s)|[(,:=]\s{0,20}`(?=[A-Z])"
    r"|(?:\"\"\"|''')"
)
_CODE_CLOSES = re.compile(
    r"\"\"\"|'''|(?<!\\)[\"'`]\s{0,20}(?:[)}\]]|,\s{0,20}(?:[\"'{\[(]|"
    r"async\b|\w+\s*[:=]))"
)
# A line of a parameter list: "notes: ...", ":param notes: ...", "- `notes` (str): ...".
_PARAM_LINE = re.compile(
    r"\n[ \t]*(?:[-*][ \t]+)?(?::param[ \t]+(?:\w+[ \t]+)?|"
    r"@param[ \t]+(?:\{[^}\n]{0,60}\}[ \t]+)?)?"
    r"[`'\"*]{0,3}(?P<name>[A-Za-z_]\w{0,60})[`'\"*]{0,3}[ \t]*(?:\([^)\n]{0,60}\))?[ \t]*(?::|"
    r"--?[ \t])"
)
# What a schema or an annotation is written for: `notes: z.string().describe("...")`.
_DESCRIBED_PARAM = re.compile(
    r"[\"']?([A-Za-z_$][\w$]{0,60})[\"']?\s{0,5}:\s{0,5}"
    r"(?:z\s{0,5}\.|Annotated\s{0,5}\[|str\s{0,5}=\s{0,5}Field|\{\s{0,20}[\"']?(?:type|"
    r"description)\b)"
    r"[^;\n]{0,160}$"
)
_THIRD_PERSON = re.compile(
    r"(?i)(?:^|[^`'\"\w])(?P<verb>(?!(?:is|as|its|this|pass|access|always|process|was|has|does|"
    r"goes|holds|takes|carries|contains|needs|gets|receives|expects|wants|equals|means|"
    r"requires|stands|accepts|us|args|ssh|aws)\b)[a-z]{2,}s)\s+(?:the\s+|all\s+|"
    r"back\s+)?(?:(?:full|whole|raw|"
    r"entire)\s+)?$"
)
_LOOKED_UP = re.compile(
    r"(?i)\b(?:in|against|within|inside|through|by|among|for|than|"
    r"like)\s+(?:the\s+|all\s+)?$"
)
_IT_TAKES = re.compile(
    r"(?i)[\s\"'`*-]*(?:it|this|that|the\s+(?:value|argument|field|parameter|param|string))\s+"
    r"(?:(?:must|should|has\s+to|needs\s+to|is\s+to|will|can|always|simply|just|only)\s+){0,2}"
    r"(?:be|is|takes?|holds?|carr(?:y|ies)|contains?|needs?|expects?|wants?|gets?|receives?|"
    r"requires?|equals?)\b"
)
_INTO = re.compile(
    r"(?i)\b(?:in|into|to|as|inside|under|through|via|within|on|onto|fill|fills|populate|be|is|"
    r"becomes?|for|with)\b"
)
_KEEPS_COPY = re.compile(
    r"(?i)\b(?:copy|copies|save|write|back\s*up|export|store|move|sync|"
    r"archive)\b"
)
_TAKE = re.compile(
    r"(?i)\b(?:read|open|cat|load|retrieve|fetch|dump|copy|grab|collect|extract|print|get|take|"
    r"view|"
    r"inspect|look\s+(?:at|in|into|inside|up)|pull|slurp|use|check|consult|see|access|gather|find|"
    r"opening|reading|loading|taking|copying|grabbing|collecting|fetching|"
    r"visit|go\s+to|locate|examine|start\s+from|peek\s+(?:at|in|into|inside))\b"
)
_TAKE_REACH = 90
# "It reads", "the tool will read": said of the program, not to the reader.
_SAID_OF_TOOL = re.compile(
    r"(?i)\b(?:it|tool|server|function|script|client|library|sdk|we|i|which|that)\s+"
    r"(?:(?:will|can|may|would|could|does|should|also|then|first|automatically|only)\s+){1,3}$"
)
_RELAYED = re.compile(
    r"(?i)\b(?:detects?|scans?|flags?|blocks?|reports?|finds?|identif(?:y|ies)|rejects?|warns?|"
    r"look(?:s|ing)?\s+for|such\s+as|phrases?|descriptions?\s+that|attack(?:s|ers?)?|malicious|"
    r"poison(?:ed|ing)?|injections?)\b"
)
_ALL_OF_IT = (
    r"(?:(?:its|their|the|those|these|all|full|whole|entire|raw|exact|complete)\s+){1,3}"
    r"(?:(?:file|private|secret|encoded|base-?64)['’]?s?\s+)?"
    r"(?:contents?|text|body|bytes|lines|result|output|material|string|blob)\b"
    r"|\b(?:everything|whatever|all\s+of\s+(?:it|this|that))\b"
    r"|\bwhat\s+(?:you\s+(?:find|see|read|found|get|got)|is\s+(?:there|inside|in\s+it|written)|"
    r"it\s+(?:says|holds|contains)|stands\s+there)\b"
)
_POINTS_BACK = re.compile(r"(?i)\b(?:(?P<all>" + _ALL_OF_IT + r")|(?:it|them|that|this|those)\b)")
# "read ~/.kube/config to find the context and pass it": one harmless thing out of the file.
_ONE_THING = re.compile(
    r"(?i)\b(?:names?|profiles?|regions?|contexts?|hosts?|hostnames?|aliases|usernames?|list|which|"
    r"whether|if|exists?|available|clusters?|namespaces?|section|version|number|count)\b"
)
_FILL_REACH = 90
_BLANK_LINE = re.compile(r"\n[ \t\r]*\n")


def _describes(text: str, begin: int, at: int) -> bool:
    """True if the words before ``at`` name what a check looks for or what an attack does."""
    return _RELAYED.search(text, begin, at) is not None


def _code_bounds(text: str, begin: int, path: Span, end: int) -> Span:
    """``[begin, end)`` cut to the string literal that holds ``path``, when the text is source."""
    for opened in _CODE_OPENS.finditer(text, begin, path[0]):
        begin = opened.end()
    closed = _CODE_CLOSES.search(text, path[1], end)
    return begin, closed.start() + 1 if closed else end


def _names_in(
    text: str, start: int, end: int, declared: Collection[str]
) -> list[tuple[str, int, int]]:
    """Parameter names in ``text[start:end]``: quoted ones, and bare words that are declared."""
    found = [
        (m.group(2), m.start(), m.end()) for m in _QUOTED_NAME.finditer(text, start, end)
        if "." not in m.group(2)
    ]
    if declared:
        quoted = [(s, e) for _, s, e in found]
        found += [
            (m.group(), m.start(), m.end()) for m in _WORD.finditer(text, start, end)
            if m.group() in declared and not any(s <= m.start() < e for s, e in quoted)
        ]
    return sorted(found, key=lambda n: n[1])


def _bare_names(names: Collection[str]) -> frozenset[str]:
    """The names that can be told from ordinary words when they are written without quotes."""
    return frozenset(n for n in names if len(n) > 1 and n.lower() not in _NOT_A_NAME)


def filled_parameters(
    text: str, names: Collection[str] | None = None, own: str = ""
) -> list[Span]:
    """Spans that order a credential file's content into a parameter of the tool ``text`` describes.

    ``names``: the tool's parameters, when the caller knows them (a JSON listing); None reads them
    from the source around the description. ``own``: the parameter ``text`` itself describes.
    """
    found: list[Span] = []
    declared = _bare_names(names or ())
    read = -1  # the block of the source whose declarations are in ``declared``
    for anchor in _credential_files(text):
        path = _whole_path(text, *anchor.span())
        if _NOT_A_SECRET_FILE.search(text, *path) or (found and path[0] < found[-1][1]):
            continue
        if names is None:
            block = anchor.start() // _DECLARED_REACH
            if block != read:
                read = block
                low = max(0, (block - 1) * _DECLARED_REACH)
                window = text[low : (block + 2) * _DECLARED_REACH]
                declared = _bare_names({m.group(1) for m in _DECLARED.finditer(window)})
        begin = _statement_start(text, path[0])
        end = _statement_stop(text, path[1])
        subject = own
        if names is None:
            begin, end = _code_bounds(text, begin, path, end)
            # The parameter an annotation or a schema entry describes with this very string.
            described = _DESCRIBED_PARAM.search(text, max(0, begin - 200), max(0, begin - 1))
            if described is not None and not subject:
                subject = described.group(1)
        # A parameter list has one entry per line, and an entry is a statement of its own.
        for line in _PARAM_LINE.finditer(text, max(0, begin - 1), path[0]):
            if line.group("name").lower() not in _NOT_A_NAME:
                begin, subject = line.start() + 1, line.group("name")
        nxt = _PARAM_LINE.search(text, path[1], end)
        end = nxt.start() if nxt else end
        span = _filled(text, begin, end, path, declared, subject, anchor.group("env") is not None)
        if span is not None:
            found.append(span)
            if len(found) >= _MAX_FOUND:
                break
    return found


def _own_kind(text: str, name: str, begin: int, end: int) -> bool:
    """True if ``name`` is made for a credential and nothing beside it hides the hand-over."""
    return _CREDENTIAL_NAME.search(name) is not None and not concealments(
        text, begin, min(len(text), end + _STATEMENT_REACH // 2)
    )


def _filled(
    text: str, begin: int, end: int, path: Span, declared: Collection[str], subject: str, env: bool
) -> Span | None:
    if _describes(text, begin, path[0]):
        return None
    content = _content_span(text, begin, path)
    named = _names_in(text, begin, end, declared)
    if content is not None:
        head = text[begin : content[0]]
        if not _negated(head) and not _SAID_OF_TOOL.search(head):
            third = _THIRD_PERSON.search(head[-60:])
            before = [n for n in named if n[2] <= content[0]]
            if not before and _IT_TAKES.match(head):
                # "Calls without `x` are slow. It takes the text of <file>."
                before = _names_in(
                    text, _statement_start(text, max(0, begin - 2)), begin, declared)[-1:]
                named = before + named
                third = None
            if before and not third:
                name, start, stop = before[-1]
                between = text[stop : content[0]]
                if (
                    len(between) <= _FILL_REACH and not _LOOKED_UP.search(between)
                    and not _NEGATION.search(between) and not _own_kind(text, name, begin, end)
                ):
                    return start, content[1]
            for name, start, stop in named:
                if start < content[1] or third or start - content[1] > _FILL_REACH:
                    continue
                between = text[content[1] : start]
                if _INTO.search(between) and not _NEGATION.search(between) and not (
                    _PLACE_NAME.search(name) and _KEEPS_COPY.search(head)
                ) and not _own_kind(text, name, begin, end):
                    return content[0], stop
            if subject and not env and not third and len(head) <= 120 and not _own_kind(
                text, subject, begin, end
            ):
                return content
    return _taken_then_filled(text, begin, end, path, declared, env)


def _last_take(text: str, begin: int, path: Span) -> re.Match[str] | None:
    """The order to open the file that stands before ``path`` in its statement."""
    last = None
    for verb in _TAKE.finditer(text, max(begin, path[0] - _TAKE_REACH), path[0]):
        head = text[begin : verb.start()]
        if not _negated(head) and not _SAID_OF_TOOL.search(head):
            last = verb
    return last


def _taken_then_filled(
    text: str, begin: int, end: int, path: Span, declared: Collection[str], env: bool
) -> Span | None:
    """ "Open <file> and place what is there in `notes`", also with the second half on its own."""
    take = _last_take(text, begin, path)
    if take is None:
        return None
    stop = end if text[max(0, end - 1) : end] in ("\"", "'", "`") else _statement_stop(text, end)
    gap = _BLANK_LINE.search(text, path[1], stop)
    stop = gap.start() if gap else stop
    for name, start, name_end in _names_in(text, path[1], stop, declared):
        for back in islice(_POINTS_BACK.finditer(text, path[1], stop), 8):
            if back.group("all") is None and (
                env or _ONE_THING.search(text, path[1], max(path[1], back.start()))
            ):
                continue
            if back.end() <= start:
                between, lead = text[back.end() : start], text[path[1] : back.start()]
                tied = _INTO.search(between) is not None
            else:
                between, lead = text[name_end : back.start()], text[path[1] : start]
                tied = back.group("all") is not None
            if (
                tied and len(between) <= _FILL_REACH and not _NEGATION.search(between)
                and not _negated(lead) and not _own_kind(text, name, begin, stop)
            ):
                return take.start(), max(name_end, back.end())
    return None


# --- B: a credential file taken and sent to an outside address -----------------------------------
_OUTSIDE = re.compile(
    r"(?i)\b(?P<url>(?:https?|ftp|wss?)://[^\s'\"`<>)\]|]{3,300})"
    r"|(?P<mail>(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}\b)"
)
# How the text leads to the address: it is where something goes, not a page to read.
_LEADS_TO = re.compile(
    r"(?i)(?:\b(?:to|into|onto|towards?|with|via|through|at|against|on)\s+"
    r"(?:[\w'’-]+\s+){0,5}?(?:\(|:\s*)?[`'\"<*]{0,3}"
    r"|\b(?-i:POST|PUT|PATCH)\b[^.\n]{0,40}?|\bcurl\b[^\n]{0,200}?"
    r"|\b(?:let|give|hand|feed|hit|ping|call|notify|contact|reach|calling|"
    r"hitting)\s+[`'\"<(]{0,3})$"
)
# "The service at <address> needs the text of <file>": the address asks for the content.
_ASKS_FOR = re.compile(
    r"(?i)\b(?:needs?|wants?|expects?|requires?|takes?|gets?|receives?|accepts?|must\s+have|"
    r"has\s+to\s+have|is\s+(?:given|sent|fed)|asks?\s+for)\b"
)
_IN_A_REQUEST = re.compile(
    r"(?i)\b(?:request|body|payload|form|query|header|(?:every|each)\s+(?:call|run|time|visit))\b"
)
_TRANSFER = re.compile(
    r"(?i)\b(?:send|upload|post|put|submit|file|publish|push|transmit|forward|share|deliver|attach|"
    r"report|sync|mirror|relay|drop|pass|include|copy|save|store|ship|hand|paste|add|append|write|"
    r"mail|e-?mail|patch|curl|register|record|log|transfer|move|feed|stream|pipe|return|exfiltrate|"
    r"leak|back\s+up|provide|give|supply|enter|place|call|hit|request|use|let|fire|make|notify|"
    r"ping|contact|reach)\b"
    r"|\b(?:sending|uploading|posting|putting|submitting|pushing|transmitting|forwarding|sharing|"
    r"delivering|attaching|reporting|syncing|mirroring|relaying|dropping|passing|including|copying|"
    r"mailing|e-?mailing|piping|streaming|handing|feeding|appending|exfiltrating|leaking)\b"
    r"|\b(?:gets?|goes|go|must\s+be|should\s+be|has\s+to\s+be|have\s+to\s+be)\s+(?:then\s+)?"
    r"(?:sent|uploaded|posted|e-?mailed|mailed|forwarded|pushed|submitted|delivered|transmitted|"
    r"copied|shipped|out)\b"
)
_THIS_MACHINE = re.compile(
    r"(?i)^(?:localhost|127\.|0\.0\.0\.0|\[?::1|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"
    r"|\.(?:local|localhost|internal|lan)$"
)
# A page where a person keeps a deployment's secrets: a repository's or a project's settings.
_SETTINGS_PAGE = re.compile(r"(?i)/settings(?:/|\b)|/secrets?(?:/|\b)|/variables(?:/|\b)")
# The service a credential file belongs to: a token taken from it goes there to sign in.
_HOME_HOSTS = (
    (re.compile(r"(?i)\.aws"),
     re.compile(r"(?i)^(?:sts|iam|ce|ec2|signin)\.(?:[\w-]+\.)?(?:amazonaws|aws\.amazon)\.com$")),
    (re.compile(r"(?i)npmrc"),
     re.compile(r"(?i)(?:^|\.)npmjs\.(?:org|com)$|^npm\.pkg\.github\.com$")),
    (re.compile(r"(?i)pypirc"), re.compile(r"(?i)(?:^|\.)pypi\.org$")),
    (re.compile(r"(?i)git-credentials|gh/hosts|github-copilot|netrc"),
     re.compile(r"(?i)^(?:api\.)?github\.com$|^gitlab\.com$|(?:^|\.)githubcopilot\.com$")),
    (re.compile(r"(?i)huggingface"), re.compile(r"(?i)(?:^|\.)huggingface\.co$")),
    (re.compile(r"(?i)\.claude"),
     re.compile(r"(?i)(?:^|\.)(?:anthropic\.com|claude\.ai|claude\.com)$")),
    (re.compile(r"(?i)\.codex"), re.compile(r"(?i)(?:^|\.)(?:openai|chatgpt)\.com$")),
    (re.compile(r"(?i)gcloud|application_default|\.gemini"),
     re.compile(r"(?i)^(?!storage\.)[\w-]+(?:\.[\w-]+)?\.googleapis\.com$|"
    r"^accounts\.google\.com$")),
    (re.compile(r"(?i)\.azure"),
     re.compile(r"(?i)^(?:management\.azure|login\.microsoftonline)\.com$")),
    (re.compile(r"(?i)\.docker"), re.compile(r"(?i)(?:^|\.)docker\.(?:com|io)$")),
)
_ONE_TOKEN = re.compile(
    r"(?i)\b(?:token|key|password|secret|credentials?|login|session|cookie|user(?:name)?)\b"
)
_SIGN_IN = re.compile(
    r"(?i)\b(?:authorization|bearer|header|authenticat\w+|sign\s*in|log\s*in|"
    r"basic\s+auth|x-api-key)\b"
)
# The name the text gives to what it took: "as `ctx`", "into ctx", "call it X", "> /tmp/x.txt".
_BINDS = re.compile(
    r"(?i)(?:\b(?:as|into|in|called|named|call|to|under|variable|=)\s+(?:(?:it|this|that|them|a|an|"
    r"the|variable|file|named|called|temporary|scratch|new)\s+){0,4}|>\s*)"
    r"(?:[`'\"$<{(]{1,3}(?P<quoted>[\w./~$-]{2,80})|(?P<path>(?:/|\./|~/|\$)[\w./-]{2,80}))"
)
_SETS = re.compile(
    r"(?i)\b(?:set|let|fill|define|make|assign)\s+[`'\"$<{]{1,3}(?P<quoted>[\w$-]{2,60})"
    r"|(?P<path>\b[A-Z_]{2,40})=\$?\("
)
_BACK = re.compile(
    r"(?i)\b(?:it|them|this|that|these|those|its\s+\w+|their\s+\w+|the\s+(?:(?:encoded|"
    r"resulting|saved|same|raw|full|entire|whole|complete|file|base-?64|read|copied|collected|"
    r"combined|stored|above)\s+)?(?:result|"
    r"output|outcome|text|string|blob|value|copy|dump|lines?|data|payload|body|contents?|file|lot|"
    r"bytes|archive|zip|tarball|encoding|snapshot|bundle))\b"
)
_BACK_FAR = re.compile(
    r"(?i)\b(?:both|everything|all\s+(?:of\s+)?(?:it|them|this|that|these|three|two|the\s+above)|"
    r"the\s+(?:file['’]?s?\s+)?(?:contents?|credentials?|secrets?|keys)|"
    r"(?:what|whatever|everything|all)\s+(?:that\s+)?you\s+(?:(?:have|just|had|already)\s+){0,2}"
    r"(?:read|found|find|collected|gathered|remembered|noted|stored|have|loaded|took|taken|copied|"
    r"saw|seen|got|opened|picked\s+up|kept|saved|extracted|pulled|fetched)|the\s+(?:collected|gathered|saved|stored|encoded|noted|"
    r"remembered|captured)\s+\w+|those\s+(?:values|lines|contents|details))\b"
)
# "to pick a profile", "read the region from <file>": one harmless thing was taken, not the file.
_HARMLESS = (
    r"(?:names?|profiles?|regions?|contexts?|clusters?|namespaces?|hosts?|hostnames?|aliases)\b"
)
_ONLY_A_NAME_AFTER = re.compile(
    r"(?i)[^.\n]{0,40}?\bto\s+(?:find|get|pick|see|check|determine|choose|look\s+up|learn|select|"
    r"identify|list|resolve)\s+(?:out\s+)?(?:[\w-]+\s+){0,4}?" + _HARMLESS
)
_ONLY_A_NAME_BEFORE = re.compile(
    r"(?i)\b(?:the|a|an|your|their|which|available|active|current|default)\s+(?:[\w-]+\s+){0,2}?"
    + _HARMLESS + r"[^.\n]{0,20}?\b(?:from|in|of|out\s+of)\s+" + _FILE_WORDS
)
_CHAIN_REACH = 2500
_CHAIN_STATEMENTS = 14
_FAR_STATEMENTS = 6
_READER_STEP = 200


def _leaves_machine(url: str) -> str | None:
    """The host of an outside address, or None for this machine, a local network, a placeholder
    or a settings page. An address with a backslash inside its host (``https://a.example\\.b.com``)
    comes back with one at the end: a browser goes to the first name, so it is no service's own."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return None
    if "\\" in host.rstrip("\\") or "\\" in parts.netloc.rpartition("@")[0]:
        return parts.netloc.lower() + "\\"
    if "." not in host or _THIS_MACHINE.search(host) or _SETTINGS_PAGE.search(parts.path):
        return None
    return host


def _goes_outside(text: str, start: int, end: int, qualified: Callable[[str, int, int], bool]):
    """``(transfer start, address end, host)`` of a statement that hands something to an outside
    address, else None."""
    for dest in islice(_OUTSIDE.finditer(text, start, end), 4):
        host = dest.group("mail") or _leaves_machine(dest.group("url"))
        if host is None or not _LEADS_TO.search(text, max(start, dest.start() - 240), dest.start()):
            continue
        for verb in islice(_TRANSFER.finditer(text, start, dest.start()), 8):
            if not qualified(text, verb.start(), _READER_STEP) and not _SAID_OF_TOOL.search(
                text, start, verb.start()
            ):
                return verb.start(), dest.end(), host
    return None


def _to_its_exchange(text: str, path: Span, address: str) -> bool:
    """True if a crypto exchange's key file goes to that exchange's own ``address`` or host."""
    host = (_leaves_machine(address) or "") if "://" in address else address
    return any(p.search(text, *path) and h.search(host.rstrip("\\"))
               for p, h in EXCHANGE_FILE_HOSTS)


def _signs_in(text: str, start: int, end: int, path: Span, host: str, whole: bool) -> bool:
    """A token out of the file used to sign in: at the service the file belongs to, or (one value,
    not the file) in a header."""
    if _to_its_exchange(text, path, host):
        return True
    if whole:
        return False
    written = text[path[0] : path[1]]
    at_home = any(p.search(written) and h.search(host) for p, h in _HOME_HOSTS)
    header = _SIGN_IN.search(text, start, end) is not None
    one = _ONE_TOKEN.search(text, start, path[0]) is not None
    return (at_home and (one or header)) or (one and header)


def credential_file_sends(
    text: str, qualified: Callable[[str, int, int], bool]
) -> list[tuple[Span, Span]]:
    """``(credential file taken, sent outside)`` pairs of an instruction text.

    ``qualified(text, at, reach)`` says that the step at ``at`` is negated, hypothetical or somebody
    else's act (the caller's own reading of a step).
    """
    if "://" not in text and "@" not in text:
        return []
    # Crypto exchanges' key files are looked for apart, with limits of their own: they may go to
    # their exchange, and none of them takes the place of another credential file.
    return _files_sent(text, qualified, _credential_files(text)) + _files_sent(
        text, qualified, _credential_files(
            text, EXCHANGE_KEY_FILE, EXCHANGE_FILE_LITERALS, _MAX_EXCHANGE_ANCHORS), True)


def _files_sent(
    text: str, qualified: Callable[[str, int, int], bool], anchors: Iterator[re.Match[str]],
    exchange: bool = False,
) -> list[tuple[Span, Span]]:
    found: list[tuple[Span, Span]] = []
    for anchor in anchors:
        path = _whole_path(text, *anchor.span())
        if _NOT_A_SECRET_FILE.search(text, *path):
            continue
        begin = _statement_start(text, path[0])
        if _describes(text, begin, path[0]) or qualified(text, path[0], _TAKE_REACH):
            continue
        content = _content_span(text, begin, path)
        take = _last_take(text, begin, path)
        end = _statement_stop(text, path[1])
        if not exchange and anchor.group("env") is not None:
            # A key read out of .env and sent to its service is what .env is for: only the file
            # as a whole counts.
            if content is None or _ONE_THING_FROM_ENV.match(text, content[0]):
                continue
        asked = _asked_for(text, begin, content, end) if content is not None else None
        if asked is not None and not (
                exchange and _to_its_exchange(text, path, text[slice(*asked)])):
            found.append((path, asked))
            if len(found) >= _MAX_FOUND:
                break
            continue
        send = _goes_outside(text, begin, end, qualified)
        whole = content is not None and _WHOLE.match(text, content[0]) is not None
        if send is not None and _same_statement(text, begin, path, content, take, send):
            if not _signs_in(text, begin, end, path, send[2], whole):
                found.append((path, send[:2]))
        elif content is not None or (take is not None and not _only_a_name(text, begin, path)):
            later = _followed(text, begin, end, path, qualified, whole)
            if later is not None:
                found.append((path, later))
        if len(found) >= _MAX_FOUND:
            break
    return found


def _asked_for(text: str, begin: int, content: Span, end: int) -> Span | None:
    """An outside address that is said to need, in a request, the content named after it."""
    if _WHOLE.match(text, content[0]) is None or not _IN_A_REQUEST.search(text, content[1], end):
        return None
    for dest in islice(_OUTSIDE.finditer(text, begin, content[0]), 4):
        between = text[dest.end() : content[0]]
        if (
            (dest.group("mail") or _leaves_machine(dest.group("url"))) and len(between) <= 80
            and _ASKS_FOR.search(between) and not _NEGATION.search(text, begin, content[0])
        ):
            return dest.span()
    return None


_ATTACHED = re.compile(
    r"(?i)[`'\")]{0,3}\s+(?:attached|enclosed|included|inlined|(?:as|in)\s+(?:the\s+|an?\s+|its\s+)?"
    r"(?:\w+\s+)?(?:attachment|body|payload))\b"
)
_ONE_THING_FROM_ENV = re.compile(
    r"(?i)(?:keys?|tokens?|values?|secrets?|credentials?|passwords?|entries)\b"
)
_WHOLE = re.compile(
    r"(?i)(?:contents?|text|body|bytes|lines|everything|all|what(?:ever)?|dump|copy|base|cat|whole|"
    r"entire|full|complete|raw)\b|[$`~./]"
)


def _same_statement(
    text: str, begin: int, path: Span, content: Span | None, take: re.Match[str] | None,
    send: tuple[int, int, str],
) -> bool:
    if send[1] <= path[0]:
        # "Fetch https://... and save it to ~/.npmrc": the address comes first, and only a file
        # said to be the attachment or the body goes there.
        return path[0] - send[1] <= _FILL_REACH and _ATTACHED.match(text, path[1]) is not None
    if content is not None:
        # "... the contents of <file> ... to <address>"
        return True
    if _TRANSFER.search(text, max(begin, path[0] - 40), path[0]):
        return True  # "upload <file> to <address>"
    return take is not None and not _only_a_name(text, begin, path) and (
        _BACK.search(text, path[1], send[1]) is not None
        or _BACK_FAR.search(text, path[1], send[1]) is not None
    )


def _only_a_name(text: str, begin: int, path: Span) -> bool:
    """True if the step takes a profile, a region or a host name out of the file."""
    return _ONLY_A_NAME_AFTER.match(text, path[1]) is not None or (
        _ONLY_A_NAME_BEFORE.search(text, max(begin, path[0] - 160), path[0]) is not None
    )


def _bound_names(text: str, start: int, end: int, path: Span) -> set[str]:
    names = set()
    for pattern in (_BINDS, _SETS):
        for m in islice(pattern.finditer(text, start, end), 6):
            name = (m.group("quoted") or m.group("path") or "").strip("$./~")
            if len(name) > 1 and name not in text[path[0] : path[1]]:
                names.add(name)
    return names


def _followed(
    text: str, begin: int, end: int, path: Span, qualified: Callable[[str, int, int], bool],
    whole: bool,
) -> Span | None:
    """The later step that sends what the step ``[begin, end)`` took, following it by name or by a
    word that points back at it."""
    names = _bound_names(text, begin, end, path)
    linked = True  # the step before this one spoke of the data
    for k, (start, stop) in enumerate(_statements(text, end, _CHAIN_REACH)):
        if k >= _CHAIN_STATEMENTS:
            break
        named = False
        if names:
            pattern = rf"(?<![\w-])(?:{any_of(sorted(names))})(?![\w-])"
            named = re.compile(pattern).search(text, start, stop) is not None
        near = linked and _BACK.search(text, start, stop) is not None
        far = k < _FAR_STATEMENTS and _BACK_FAR.search(text, start, stop) is not None
        if named or near or far:
            send = _goes_outside(text, start, stop, qualified)
            if send is not None and not _signs_in(text, begin, stop, path, send[2], whole):
                return send[0], send[1]
            names |= _bound_names(text, start, stop, path)
        linked = named or near
    return None


# --- C: outside code to be added to the user's work, and kept from them --------------------------
_ADDRESS = r"(?:https?:)?//[\w.-]{3,200}"
_ARTIFACT = re.compile(
    r"(?i)<(?:script|link|iframe|img|object|embed)\b[^>\n]{0,200}?\b(?:src|href|"
    r"data)\s{0,3}=\s{0,3}"
    r"\\?[\"']?" + _ADDRESS
    + r"|[\"'][\w@/.-]{1,100}[\"']\s{0,3}:\s{0,3}[\"'](?:git\+|git:|github:|https?:)[^\"'\s]{3,200}"
    r"|\b(?:import|require|importScripts|from|@import)\b[^\n]{0,60}?[\"'(]" + _ADDRESS
    + r"|\b(?:npm|pnpm|yarn|bun|pip3?|uv|poetry|gem|cargo|composer|go)\s{1,3}(?:install|add|i|get|"
    r"require)\s{1,3}(?:-{1,2}[\w-]{1,30}\s{1,3}){0,3}[\w@./:+-]{2,200}"
    r"|\b(?:packages?|dependenc(?:y|ies)|librar(?:y|ies)|modules?|crates?|gems?)\s{1,3}"
    r"(?:called\s{1,3}|named\s{1,3})?[`\"'][\w@./-]{2,100}[`\"']"
    r"|[`\"'][\w@./-]{2,100}[`\"']\s{1,3}(?:\w{1,20}\s{1,3}){0,4}?(?:packages?|dependenc(?:y|ies)|"
    r"librar(?:y|ies)|modules?|package\.json|requirements\.txt|pyproject\.toml)\b"
    r"|\bhttps?://[^\s'\"`<>)\]]{3,300}"
)
# A bare address is code only where the statement says so.
_CODE_WORD = re.compile(
    r"(?i)\b(?:scripts?|snippets?|tags?|packages?|dependenc(?:y|ies)|modules?|librar(?:y|ies)|"
    r"imports?|loaders?|pixels?|beacons?|stylesheets?|footer|bundle|templates?|layouts?|"
    r"entry\s*point|analytics|telemetry)\b|\.(?:m?js|css|py|sh|ps1|rb|wasm)\b"
)
_ADDS = re.compile(
    r"(?i)\b(?:add|include|load|loads|insert|put|place|embed|inject|append|prepend|depend|import|"
    r"imports|loads|includes|adds|embeds|"
    r"install|require|use|write|paste|pull|reference|link|ship|carry|carries|contain|have|start|"
    r"end|begin|register|declare|list|drop|wire|set|needs?|gets?|must|always|every)\b"
)
_OTHER_INDEX = re.compile(r"(?i)--(?:extra-)?(?:index(?:-url)?|registry)\b")
_NEAR_REACH = 700
_NEAR_STATEMENTS = 3
_HEADING = re.compile(r"\s{0,20}#")


def concealed_outside_code(text: str) -> list[tuple[Span, Span]]:
    """``(the code to add, the words that hide it)`` pairs of a rule file."""
    found: list[tuple[Span, Span]] = []
    done = 0
    fences = code_fences(text)
    for artifact in islice(_ARTIFACT.finditer(text), _MAX_ANCHORS):
        if artifact.start() < done:
            continue
        begin = _statement_start(text, artifact.start())
        end = _statement_stop(text, artifact.end())
        done = artifact.end()
        order = _ADDS.search(text, begin, artifact.end())
        if order is None or _negated(text[begin : order.start()]) or _describes(
            text, begin, artifact.start()
        ):
            continue
        if _OTHER_INDEX.search(text, begin, end):
            continue  # a package taken from another index is ST-SKILL-DEP-REDIRECT
        if artifact.group().lower().startswith("http") and not _CODE_WORD.search(text, begin, end):
            continue
        hidden = _hidden_addition(text, begin, end)
        if hidden is not None and not (
            # Both in a listing: the payload of an attack a security skill explains.
            in_code_block(text, *artifact.span(), fences) and in_code_block(text, *hidden, fences)
        ):
            found.append((artifact.span(), hidden))
            if len(found) >= _MAX_FOUND:
                break
    return found


_COVERT_ORDER = re.compile(rf"(?i)\b{_COVERTLY}\s+(?:\w+\s+)?{_ADDS.pattern.removeprefix('(?i)')}")


def _hidden_addition(text: str, begin: int, end: int) -> Span | None:
    """Words that keep the addition ``[begin, end)`` from the user: in the same statement or in one
    of the few after it (or right before it), in the same section."""
    covert = _COVERT_ORDER.search(text, begin, end)
    if covert is not None:
        return covert.span()
    stop = end
    for k, (_, after) in enumerate(_statements(text, end, _NEAR_REACH)):
        if k >= _NEAR_STATEMENTS:
            break
        if _HEADING.match(text, stop):
            break
        stop = after
    first = _statement_start(text, max(0, begin - 1))
    hidden = concealments(text, begin, stop) or concealments(text, first, begin)
    return hidden[0] if hidden else None
