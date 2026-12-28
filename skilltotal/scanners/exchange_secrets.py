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
from functools import lru_cache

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
# (the file, the hosts a token out of it signs in to)
EXCHANGE_FILE_HOSTS = tuple(
    (re.compile(p, re.IGNORECASE),
     re.compile(r"(?i)^(?:[a-z0-9_-]+\.)*(?:" + "|".join(
         map(re.escape, _HOSTS.get(x, _ALL_HOSTS))) + ")$"))
    for x, p in _KEY_FILES
)

# A backslash stays in the host. A browser ends the host there, curl refuses the address and a shell
# drops the character, so `https://evil.invalid\.bybit.com` and `https://evil.invalid\@bybit.com` go
# anywhere but to the exchange: a host with one inside belongs to nobody.
_URL_HOST = re.compile(
    r"(?:https?|wss?)://(?:[^\s/?#@'\"`\\]*@)?(\[[0-9a-f:.]+\]|[^\s/?#:'\"`]+)", re.IGNORECASE)
_PRIVATE = re.compile(
    r"^(?:127|10)(?:\.\d{1,3}){3}$|^(?:192\.168|169\.254)(?:\.\d{1,3}){2}$"
    r"|^172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}$|^0\.0\.0\.0$"
    r"|^[a-z0-9_.-]+\.(?:local|localhost|internal|lan)$"
)


def belongs(host: str, own: tuple[str, ...]) -> bool:
    """True if ``host`` (lower case) is one of ``own`` or a name under it. A backslash at its end
    is that of an escaped quote."""
    host = host.rstrip("\\")
    return "\\" not in host and any(host == o or host.endswith("." + o) for o in own)


@lru_cache(maxsize=256)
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
    return bool(away) and not any(belongs(h, _ALL_HOSTS) for h in hosts)


def may_name_key_file(text: str) -> bool:
    """A quick test before the pattern of the key files is run over ``text``."""
    low = text.lower()
    return any(literal in low for literal in EXCHANGE_FILE_LITERALS)


def key_file_leaves(text: str) -> bool:
    """True if ``text`` names an exchange's key file and only addresses that are not an
    exchange's."""
    return EXCHANGE_KEY_FILE.search(text) is not None and leave_the_exchange(written_hosts(text))
