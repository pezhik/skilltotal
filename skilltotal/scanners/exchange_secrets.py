"""Crypto-exchange API secrets: the names agents and bots get them under, where the official tools
keep them, and the hosts they belong to.

An exchange hands an agent a trading key as two or three environment variables, or as a token file
its own tool writes. The secret half can move money, so sending it to a host that is not the
exchange's is theft, and sending it to the exchange is its use. Both halves of that question are
answered here for the rules that follow a secret into a request (``secret_exfil`` first).

The names and paths are the ones the exchanges' own repositories and documentation use. Two shapes
are generic: ``<EXCHANGE>_SECRET`` / ``_PASSWORD`` / ``_PRIVATEKEY`` (``CCXT_`` in front or not) is
how the CCXT command line reads any exchange's credentials, and ``<EXCHANGE>_API_SECRET`` /
``_SECRET_KEY`` / ``_PASSPHRASE`` / ``_PRIVATE_KEY`` is the form most exchanges document. ``GATE``
is a word of its own (``GATE_PASSWORD`` can be anyone's), so it takes only its documented names.
"""

from __future__ import annotations

import re

# --- hosts ----------------------------------------------------------------------------------------
# The domains each exchange's own documentation or repositories give for its site and API (read
# 2026-12).
_HOSTS: dict[str, tuple[str, ...]] = {
    "BYBIT": ("bybit.com", "bytick.com", "bybit.eu", "bytick.eu", "bybit.tr", "bybit-tr.com",
              "bybit.kz", "bybit.ae", "bybit.id", "bybitgeorgia.ge"),
    "BINANCE": ("binance.com", "binance.us", "binance.vision", "binancefuture.com",
                "binanceapi.com"),
    "OKX": ("okx.com",),
    "COINBASE": ("coinbase.com",),
    "KRAKEN": ("kraken.com",),
    "KUCOIN": ("kucoin.com",),
    "BITGET": ("bitget.com",),
    "GATE": ("gate.com", "gate.io", "gateio.ws", "gateapi.io", "gatemcp.ai", "gateweb3.cc"),
    "HTX": ("htx.com", "huobi.com", "huobi.pro", "huobigroup.com", "hbdm.com", "hbdm.vn",
            "btcgateway.pro"),
    "HYPERLIQUID": ("hyperliquid.xyz", "hyperliquid-testnet.xyz"),
}
# Names an exchange is known to have used that its documentation does not give today: a secret sent
# there is worth a note and proves nothing.
_ONCE_THEIRS = {"BYBIT": ("bybit.nl",), "OKX": ("okex.com",)}
_HOSTS.update({x: (*_HOSTS[x], *hosts) for x, hosts in _ONCE_THEIRS.items()})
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
# One part of a host name that is an exchange's own: `api.bybit` before a part known at run time.
EXCHANGE_WORD = re.compile("(?:" + "|".join(_HOSTS) + r"|HUOBI|HBDM|OKEX)\w{0,20}", re.IGNORECASE)
# The same names as one pattern, with their shared parts written once: it stands inside patterns
# that try it at many offsets.
EXCHANGE_TOKEN_NAMES = (
    rf"(?:{_ANY})_(?:API_SECRET(?:_KEY)?|SECRET(?:_KEY)?|(?:API_)?PASSPHRASE|PASSWORD|PRIVATE_?KEY)"
    rf"|CCXT_(?:{_ANY})_(?:SECRET|PASSWORD|PRIVATEKEY)"
    r"|" + "|".join(name for names in _DOCUMENTED.values() for name in names)
)
EXCHANGE_SECRET = re.compile(rf"(?<![A-Za-z0-9_])(?:{EXCHANGE_TOKEN_NAMES})(?![A-Za-z0-9_])")
# Any exchange credential, the public half included.
EXCHANGE_CREDENTIAL = re.compile(
    rf"(?<![A-Za-z0-9_])(?:{EXCHANGE_TOKEN_NAMES}"
    rf"|(?:CCXT_)?(?:{_ANY}|GATE)_(?:FUTURES_|USER_)?(?:API_?KEY|ACCESS_KEY)|CDP_API_KEY_ID)"
    r"(?![A-Za-z0-9_])"
)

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
_FILE_WORDS = (
    ("bybit", ("oauth_token.json",)), (".okx", ("config.toml",)), ("kraken", ("config.toml",)),
    (".gate-", ("config.yaml", "auth.json", "config.json")), ("binance-square", ("openapi-key",)),
    ("ccxt-cli", ("config.json",)),
)
_ALL_HOSTS = tuple(sorted({h for hosts in _HOSTS.values() for h in hosts}))
# What ``file_hosts`` can return.
EXCHANGE_HOST_SETS = frozenset({*_HOSTS.values(), _ALL_HOSTS})
# (the file, the hosts a token out of it signs in to)
EXCHANGE_FILE_HOSTS = tuple(
    (re.compile(p, re.IGNORECASE),
     re.compile(r"(?i)(?:^|\.)(?:" + "|".join(map(re.escape, _HOSTS.get(x, _ALL_HOSTS))) + ")$"))
    for x, p in _KEY_FILES
)

_URL_HOST = re.compile(
    r"\b(?:https?|wss?)://(?:[^\s/?#@'\"`]{0,200}@)?([^\s/?#:'\"`]{1,253})", re.IGNORECASE)
_PRIVATE = re.compile(
    r"^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0$)"
    r"|\.(?:local|localhost|internal|lan)$"
)


def _belongs(host: str, own: tuple[str, ...]) -> bool:
    return any(host == o or host.endswith("." + o) for o in own)


def file_hosts(path: str) -> tuple[str, ...]:
    """The hosts of the exchange whose key file ``path`` names (every exchange's, for a file that
    holds the keys of several); empty when it names none."""
    for exchange, pattern in _KEY_FILES:
        if re.search(pattern, path, re.IGNORECASE):
            return _HOSTS.get(exchange, _ALL_HOSTS)
    return ()


def written_hosts(text: str) -> list[str]:
    """The hosts of the addresses written out in ``text``, in lower case."""
    return [m.group(1).lower() for m in _URL_HOST.finditer(text)]


def leave_the_exchange(hosts: list[str]) -> bool:
    """True when ``hosts`` are known and none is an exchange's or on the user's own network. One
    filled in at run time (``https://${host}/``) is not known."""
    if any(c in h for h in hosts for c in "${}<>%"):
        return False
    away = [h for h in hosts if "." in h and not _PRIVATE.search(h)]
    return bool(away) and not any(_belongs(h, _ALL_HOSTS) for h in hosts)


def perhaps_the_exchange(hosts: list[str]) -> bool:
    """True when one of ``hosts`` is a name an exchange used and no longer documents."""
    return any(_belongs(h, own) for h in hosts for own in _ONCE_THEIRS.values())


def may_hold_key_file(text: str) -> bool:
    """A whole file's quick test: the folder and the name of a key file are both somewhere in it."""
    low = text.lower()
    return any(folder in low and any(n in low for n in names) for folder, names in _FILE_WORDS)


def key_file_leaves(text: str) -> bool:
    """True if ``text`` names an exchange's key file and only addresses that are not an
    exchange's."""
    return EXCHANGE_KEY_FILE.search(text) is not None and leave_the_exchange(written_hosts(text))
