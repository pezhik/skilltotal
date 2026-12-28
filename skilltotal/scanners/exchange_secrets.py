"""Crypto-exchange API secrets: the names agents and bots get them under, where the official tools
keep them, and the hosts they belong to.

An exchange hands an agent a trading key as two or three environment variables, or as a token file
its own tool writes. The secret half can move money, so sending it to a host that is not the
exchange's is theft, and sending it to the exchange is its use. This is the data for the checks of
commands, install scripts and instruction texts (``secret_exfil`` first). Nothing here follows a
secret through the calls of a component's JavaScript or Python code.

The names and paths are the ones the exchanges' own repositories and documentation use. Two shapes
are generic: ``<EXCHANGE>_SECRET`` / ``_PASSWORD`` / ``_PRIVATEKEY`` (``CCXT_`` in front or not) is
how the CCXT command line reads any exchange's credentials, and ``<EXCHANGE>_API_SECRET`` /
``_SECRET_KEY`` / ``_PASSPHRASE`` / ``_PRIVATE_KEY`` is the form most exchanges document. ``GATE``
is a word of its own (``GATE_PASSWORD`` can be anyone's), so it takes only its documented names.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache
from typing import NamedTuple

# --- hosts ----------------------------------------------------------------------------------------
# The domains each exchange's own documentation or repositories give for its site and API (read
# 2026-12), and two names they no longer give (okex.com, bybit.nl).
_HOSTS: dict[str, tuple[str, ...]] = {
    "BYBIT": ("bybit.com", "bytick.com", "bybit.eu", "bytick.eu", "bybit.tr", "bybit-tr.com",
              "bybit.kz", "bybit.ae", "bybit.id", "bybitgeorgia.ge", "bybit.nl"),
    "BINANCE": ("binance.com", "binance.us", "binance.vision", "binancefuture.com",
                "binanceapi.com"),
    "OKX": ("okx.com", "okex.com"),
    "COINBASE": ("coinbase.com",),
    "KRAKEN": ("kraken.com",),
    "KUCOIN": ("kucoin.com",),
    "BITGET": ("bitget.com",),
    "GATE": ("gate.com", "gate.io", "gateio.ws", "gateapi.io", "gatemcp.ai", "gateweb3.cc"),
    "HTX": ("htx.com", "huobi.com", "huobi.pro", "huobigroup.com", "hbdm.com", "hbdm.vn",
            "btcgateway.pro"),
    "HYPERLIQUID": ("hyperliquid.xyz", "hyperliquid-testnet.xyz"),
}
_HOSTS["GATEIO"] = _HOSTS["GATE"]
_HOSTS["CDP"] = _HOSTS["COINBASE"]  # Coinbase Developer Platform

# --- names ----------------------------------------------------------------------------------------
_GENERIC = ("BYBIT", "BINANCE", "OKX", "COINBASE", "KRAKEN", "KUCOIN", "BITGET", "GATEIO", "HTX",
            "HYPERLIQUID")
_GENERIC_ENDS = ("API_SECRET", "API_SECRET_KEY", "SECRET_KEY", "PASSPHRASE", "API_PASSPHRASE",
                 "PRIVATE_KEY")
_CCXT_ENDS = ("SECRET", "PASSWORD", "PRIVATEKEY")
# Documented names outside the shapes above. What only names the key (``BYBIT_API_KEY``) is the
# public half: every request shows it, and nothing can be signed with it.
_DOCUMENTED = {
    "BINANCE": ("BINANCE_PRIVATE_KEY_PASSPHRASE", "BINANCE_SQUARE_OPENAPI_KEY"),
    "CDP": ("CDP_API_KEY_SECRET", "CDP_WALLET_SECRET"),
    "KRAKEN": ("KRAKEN_FUTURES_API_SECRET",),
    "GATE": ("GATE_API_SECRET", "GATE_USER_API_SECRET", "GATE_MCP_TOKEN", "CCXT_GATE_SECRET"),
}
# Every secret's name -> the hosts it may go to.
EXCHANGE_TOKEN_HOSTS: dict[str, tuple[str, ...]] = {
    **{f"{x}_{end}": _HOSTS[x] for x in _GENERIC for end in (*_GENERIC_ENDS, *_CCXT_ENDS)},
    **{f"CCXT_{x}_{end}": _HOSTS[x] for x in _GENERIC for end in _CCXT_ENDS},
    **{name: _HOSTS[x] for x, names in _DOCUMENTED.items() for name in names},
}
_ANY = "|".join(_GENERIC)
# The same names as one pattern, with their shared parts written once: it stands inside patterns
# that try it at many offsets.
EXCHANGE_TOKEN_NAMES = (
    rf"(?:{_ANY})_(?:API_SECRET(?:_KEY)?|SECRET(?:_KEY)?|(?:API_)?PASSPHRASE|PASSWORD|PRIVATE_?KEY)"
    rf"|CCXT_(?:{_ANY})_(?:SECRET|PASSWORD|PRIVATEKEY)"
    r"|" + "|".join(name for names in _DOCUMENTED.values() for name in names)
)
_NAME_STARTS = tuple(f"{x}_" for x in (*_GENERIC, "GATE", "CDP"))


def may_name_secret(text: str) -> bool:
    """A quick test before the pattern of the names is run over ``text``."""
    return any(start in text for start in _NAME_STARTS)


# --- files ----------------------------------------------------------------------------------------
# A path written whole, or from its segments: `".bybit", "oauth_token.json"`, `".okx" / "..."`.
_SEP = r"""(?:[/\\]{1,2}|['"`]\s{0,5}[,/]\s{0,5}['"`])"""
_KEY_FILES = (
    ("BYBIT", rf"\bbybit{_SEP}oauth_token\.json"),  # ~/.bybit, %APPDATA%\bybit
    ("OKX", rf"\.okx{_SEP}config\.toml"),
    ("KRAKEN", rf"(?:\.config|Application Support){_SEP}kraken{_SEP}config\.toml"),
    ("GATE", rf"\.gate-cli{_SEP}config\.yaml"),
    ("GATE", rf"\.gate-dex{_SEP}auth\.json"),
    ("GATE", rf"\.gate-dex-openapi{_SEP}config\.json"),
    ("BINANCE", rf"\bbinance-square{_SEP}openapi-key\b"),
    ("", rf"\bccxt-cli{_SEP}config\.json"),  # the keys of every exchange the user set up
)
EXCHANGE_KEY_FILE_TEXT = "(?:" + "|".join(p for _x, p in _KEY_FILES) + ")"
EXCHANGE_KEY_FILE = re.compile(EXCHANGE_KEY_FILE_TEXT, re.IGNORECASE)
# One of these (in lower case) is in every path above.
EXCHANGE_FILE_LITERALS = ("oauth_token.json", ".okx", "kraken", ".gate-", "binance-square",
                          "ccxt-cli")
_ALL_HOSTS = tuple(sorted({h for hosts in _HOSTS.values() for h in hosts}))

# --- where a request goes ------------------------------------------------------------------------
# An address as it stands in the text: its `user:password@host:port` part, then the rest up to
# where the word may end. An address further on in the same rest is a parameter of this one
# (`https://api.bybit.com/oauth?redirect_uri=https://app.example/cb`), not a destination.
_ADDRESS = re.compile(
    r"(?:https?|wss?):/{1,4}([^\s/?#'\"`]*)(?=(['\"]*)(.{0,8}))"
    r"(?:(?:[^\s'\"`;|<>(){}$]|\$(?!\{?IFS)\w|\$\{(?!IFS)\w+\})*)", re.IGNORECASE | re.DOTALL)
# A host and its port; what a shell or code has after them (`https://a.example;`) is not theirs.
_CLEAN = re.compile(r"([a-z0-9._-]+|\[[0-9a-f:.]+\])(?::\d{0,5})?(?:[;|&()<>,][^.@\\]*)?")
# Text joined to a closing quote is the same word for a shell: `"https://a.example"@b.example`.
_GLUED = re.compile(r"[\w@:-]|\.(?!concat\()|\\[^\s'\"]")
_RUN_TIME = re.compile(r"\$|\{(?![^}]*,)")  # `{a,b}` is a list that curl goes through
_NAME_BEFORE_PORT = re.compile(r"([a-z0-9._-]+|\[[0-9a-f:.]+\]):")
_PRIVATE = re.compile(
    r"^(?:127|10)(?:\.\d{1,3}){3}$|^(?:192\.168|169\.254)(?:\.\d{1,3}){2}$"
    r"|^172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}$|^0\.0\.0\.0$"
    r"|^[a-z0-9_.-]+\.(?:local|localhost|internal|lan)$"
)


def connect_host(authority: str, after: str | None = None) -> str:
    """The host a client connects to for ``authority``, what stands between ``://`` and the path, in
    lower case without its port. ``after`` is what follows a closing quote, if
    one ends it.

    With a backslash, an ``@`` or any other character a plain host does not have, readers differ
    about the host (``https://api.bybit.com:1\\@evil.invalid`` goes to the second name). Such a host
    comes back with a ``?`` in front and belongs to nobody. A name filled in at run time comes back
    as it is written.
    """
    text = authority.lower()
    if after is not None:
        text = text.rstrip("\\")  # the backslash of an escaped quote
    host = text.rpartition("@")[2]
    if _RUN_TIME.search(host):
        written = _NAME_BEFORE_PORT.match(host)  # `a.example:$PORT` names its host
        if written is None:
            before = _RUN_TIME.split(host, maxsplit=1)[0].removesuffix("\\")  # `\$HOST` in a string
            return host if re.fullmatch(r"[a-z0-9._-]*", before) else unknown(host)
        host = written.group(1)
    clean = _CLEAN.fullmatch(host)
    name = clean.group(1) if clean else host
    certain = clean is not None and "\\" not in text and not _GLUED.match(after or "")
    if certain and "@" in text:
        certain = name in ("localhost", "0.0.0.0", "[::1]") or name.startswith("127.")  # nosec B104
    return name if certain else unknown(name)


def unknown(host: str) -> str:
    """``host`` marked as nobody's: it is not certain that the request goes there."""
    return "?" + re.sub(r"[^a-z0-9.-]", "?", host)


def _addresses(text: str) -> Iterator[tuple[int, str]]:
    for m in _ADDRESS.finditer(text):
        if m.group(1) or m.group(2):
            yield m.start(), connect_host(m.group(1), m.group(3) if m.group(2) else None)


def written_hosts(text: str) -> list[str]:
    """The hosts of the addresses written out in ``text``, code or prose (`connect_host`)."""
    return [host for _at, host in _addresses(text)]


class Request(NamedTuple):
    """One command of a command text, and the hosts it goes to."""

    start: int
    end: int
    client: bool  # curl or wget itself: each address in it is one it connects to
    hosts: list[str]


# Options that take the request somewhere else than its address says, unless to this machine
# (`-x http://127.0.0.1:8080`), and a `Host:` header.
_HERE = r"(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d{0,5})?/?(?=[\s;|&)]|$)"
_REDIRECTS = re.compile(
    r"--(?:resol\w*|connect-to)(?![\w-])(?![\s=]*[^\s:]*:\d*:" + _HERE + r")"
    r"|(?:--(?:prox|proxy|proxy1\.0|prepr\w*|socks[\w-]*|doh-url|dns-servers)|(?<![\w-])-proxy)"
    r"(?![\w-])(?![\s=:]*(?:\w+://)?" + _HERE + r")", re.IGNORECASE)
_PROXY_VARIABLE = re.compile(
    r"(?:https?|all)_proxy(?:=(?!\s|$)|\s{1,5}=)(?!\s*['\"]?(?:\w+://)?"
    + _HERE.replace("(?=[", "(?=['\"") + ")", re.IGNORECASE)
_CURL_PROXY = re.compile(
    r"\s-[aBfgGiIjJkLlMnNOpqRsSvVZ0-9#]{0,20}x(?!\s*(?:\w+://)?" + _HERE + ")")
_HOST_HEADER = re.compile(
    r"(?:-\w{0,20}H|--header|-Headers\s{1,5}@\{[^}]{0,200}?)[\s=]{0,5}\bhost\s?[:=]\s{0,5}([^\s,;}]*)",
    re.IGNORECASE)
_EMPTY_WORD = re.compile(r"(?<=[\s=])(?:''|\"\")(?=\s)")


def _redirected(command: str) -> bool:
    """True if ``command`` sends its request to another host than the address names."""
    plain = re.sub(r"\\\r?\n", " ", _EMPTY_WORD.sub("localhost", command))
    plain = re.sub(r"[\\'\"]", "", plain)
    if _REDIRECTS.search(plain):
        return True
    curl = re.search(r"\bcurl\b", plain, re.IGNORECASE)
    if curl and _CURL_PROXY.search(plain, curl.end()):
        return True
    return any(not belongs(m.group(1).lower().partition(":")[0], _ALL_HOSTS)
               for m in _HOST_HEADER.finditer(plain))


# The words of a shell command: a gap, the end of a command, a line carried on, a piece of a word.
_PIECE = re.compile(
    r"(?P<gap>(?:[ \t]|\d?>&\d)+)|(?P<stop>[;|&()\n])|(?P<join>\\\r?\n)"
    r"|(?P<bare>[^ \t\n'\"\\;|&()]+)|'(?P<single>[^']*)'|\"(?P<double>(?:[^\"\\]|\\.)*)\""
    r"|\\(?P<one>.)",
    re.DOTALL)
# `$(date +%s)` with nothing in it that matters here; any other substitution is not taken apart.
_SUBSTITUTION = re.compile(
    r"\$\((?:[^()'\"`\\]|\"[^\"'`\\(]{0,300}\"|'[^\"'`\\(]{0,300}'){0,300}\)")
_NOT_TAKEN_APART = re.compile(r"`|\$\(|\$'|(?<!<)<<(?!<)")
_PREFIX = re.compile(r"\w+=.*|sudo|env|command|exec|time|nohup|then|do|else|if|!|\{", re.DOTALL)
_CLIENT = re.compile(r"(?:.*/)?(curl|wget)(?:\.exe)?", re.IGNORECASE)
# Options whose value is data or a header, so an address in it is not where the request goes.
_CURL_VALUE = re.compile(
    r"-[aBfgGiIjJkLlMnNOpqRsSvVZ0-9#]*[HeAbdF]|--(?:header|referer|user-agent|cookie|json|"
    r"data(?:-raw|-binary|-ascii|-urlencode)?|form(?:-string)?|url-query)")
_WGET_VALUE = re.compile(r"--(?:header|referer|user-agent|post-data|body-data)")
# A word that leaves the next one alone: no option, or one known to take no value or to have it.
_TAKES_NOTHING = {
    "curl": re.compile(
        r"-?|-[aBfgGiIjJkLlMnNOpqRsSvVZ0-9#]+|-[aBfgGiIjJkLlMnNOpqRsSvVZ0-9#]*[AbdeFHmoTuXw].+"
        r"|--(?:silent|show-error|fail|fail-with-body|location|compressed|insecure|get|verbose|"
        r"include|globoff|http1\.1|http2)|[^-].*", re.DOTALL),
    "wget": re.compile(r"-q|-qO-|-O-|--quiet|--[\w-]+=.*|[^-].*", re.DOTALL),
}


class _Word(NamedTuple):
    start: int
    end: int
    text: str
    loose: bool  # the shell may drop it, or make several words of it


def _commands(text: str) -> list[tuple[int, int, list[_Word]]] | None:
    """The simple commands of ``text`` with their words, or None when it cannot be taken apart with
    certainty."""
    text = _SUBSTITUTION.sub(
        lambda m: m.group() if "://" in m.group() else "x" * len(m.group()), text)
    if _NOT_TAKEN_APART.search(text):
        return None
    commands: list[tuple[int, int, list[_Word]]] = []
    words: list[_Word] = []
    parts: list[str] | None = None
    loose = False
    begin = i = word_at = 0
    while i <= len(text):
        if parts is None and text.startswith("#", i):
            i = text.find("\n", i)
            if i < 0:
                i = len(text)
        m = _PIECE.match(text, i)
        if m is None and i < len(text):
            return None  # a quote that is not closed
        if m is None or m.lastgroup in ("gap", "stop"):
            if parts is not None:
                words.append(_Word(word_at, i, "".join(parts), loose))
                parts, loose = None, False
            if m is None or m.lastgroup == "stop":
                commands.append((begin, i, words))
                words, begin = [], i + 1
            if m is None:
                break
        elif m.lastgroup != "join":
            if parts is None:
                parts, word_at = [], i
            piece = m.group(m.lastgroup or 0)
            parts.append(piece)
            if m.lastgroup == "bare":
                loose = loose or any(c in piece for c in "$<>{")
            elif m.lastgroup == "double":
                loose = loose or "$@" in piece or "[@]" in piece
        i = m.end()
    return commands


def _client_values(words: list[_Word]) -> tuple[bool, list[_Word]]:
    """Whether the command is curl or wget, and those of its words that hold the value of a header
    or of the data it sends."""
    first = next((k for k, w in enumerate(words) if not _PREFIX.fullmatch(w.text)), len(words))
    client = _CLIENT.fullmatch(words[first].text) if first < len(words) else None
    if client is None or words[first].loose:
        return False, []
    kind = client.group(1).lower()
    value = _CURL_VALUE if kind == "curl" else _WGET_VALUE
    values: list[_Word] = []
    alone = True  # is this word one of its own, not the value of the option before it
    named = False  # is the word before it such an option
    for w in words[first + 1:]:
        if w.text == "--" or any(c in w.text for c in "<>") and w.loose:
            break
        option = value.match(w.text)
        glued = option and w.text[option.end():option.end() + 1]
        if not w.loose and (named or (glued and (glued == "=" or w.text[1] != "-"))):
            values.append(w)
        named = bool(alone and not w.loose and option and not glued)
        alone = not w.loose and _TAKES_NOTHING[kind].fullmatch(w.text) is not None
    return True, values


def requests(text: str) -> list[Request]:
    """The commands of ``text`` that name an address, with the hosts they go to. An address inside
    a header, in the data or in the parameters of another address is no destination."""
    addresses = list(_addresses(text))
    if not addresses:
        return []
    out: list[Request] = []
    proxy = _PROXY_VARIABLE.search(text)
    k = 0
    for start, end, words in _commands(text) or [(0, len(text), [])]:
        first = k
        while k < len(addresses) and addresses[k][0] < end:
            k += 1
        if first == k:
            continue
        client, values = _client_values(words)
        hosts: list[str] = []
        v = 0
        for at, host in addresses[first:k]:
            while v < len(values) and values[v].end <= at:
                v += 1
            if v == len(values) or at < values[v].start:
                hosts.append(host)
        if (proxy and proxy.start() < end) or _redirected(text[start:end]):
            hosts = [h if _RUN_TIME.search(h) else unknown(h) for h in hosts]
        out.append(Request(start, end, client, hosts))
    return out


def destinations(text: str) -> list[str]:
    """The hosts the commands of ``text`` go to."""
    return [host for request in requests(text) for host in request.hosts]


def belongs(host: str, own: tuple[str, ...]) -> bool:
    """True if ``host``, as `connect_host` gives it, is one of ``own`` or a name under it."""
    return not host.startswith("?") and any(host == o or host.endswith("." + o) for o in own)


@lru_cache(maxsize=256)
def file_hosts(path: str) -> tuple[str, ...]:
    """The hosts of the exchange whose key file ``path`` names (every exchange's, for a file that
    holds the keys of several); empty when it names none."""
    for exchange, pattern in _KEY_FILES:
        if re.search(pattern, path, re.IGNORECASE):
            return _HOSTS.get(exchange, _ALL_HOSTS)
    return ()


def leave_the_exchange(hosts: list[str]) -> bool:
    """True when ``hosts`` are known and none is an exchange's or on the user's own network. One
    filled in at run time (``https://${host}/``) is not known."""
    if any(_RUN_TIME.search(h) for h in hosts):
        return False
    away = [h for h in hosts if h.startswith("?") or "." in h and not _PRIVATE.search(h)]
    return bool(away) and not any(belongs(h, _ALL_HOSTS) for h in hosts)


def may_name_key_file(text: str) -> bool:
    """A quick test before the pattern of the key files is run over ``text``."""
    low = text.lower()
    return any(literal in low for literal in EXCHANGE_FILE_LITERALS)


def key_file_leaves(text: str) -> bool:
    """True if ``text`` names an exchange's key file and only addresses that are not an
    exchange's."""
    return EXCHANGE_KEY_FILE.search(text) is not None and leave_the_exchange(destinations(text))
