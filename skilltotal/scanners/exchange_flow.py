"""Whether one request sends a crypto-exchange secret, asked back from the request itself.

``exchange_sends_js`` and ``exchange_sends_py`` read a file into the same few kinds of expression
(:class:`Node`), and :class:`Tracker` answers two questions about each request: which host its
address names, and whether the secret is in what it sends. Both are looked up field by field and
call by call. ``config["token"]`` is what was put under ``token``, not the object that also holds
the secret, and a ``post(url, body)`` helper is read once for each call of it, with that call's
address and that call's body together.

An answer is ``PROVEN`` only when nothing else can be there: one value reaches the name, or the last
one written on every way to the request. When another value may stand in its place the answer is
``MAYBE``, which is worth a review note and never a finding. All the work on a file comes out of one
budget; when it runs out the reading stops with what was proven so far. Nothing is run.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from skilltotal.js_flow import WorkLimit
from skilltotal.scanners.exchange_secrets import (
    EXCHANGE_CREDENTIAL,
    EXCHANGE_KEY_FILE,
    EXCHANGE_SECRET,
    EXCHANGE_WORD,
    leave_the_exchange,
    may_hold_key_file,
    perhaps_the_exchange,
)

# What a request was found to carry: nothing, an exchange's API key, perhaps its secret, its secret.
NOTHING, KEY, MAYBE, PROVEN = range(4)

SECRET_FIELD = re.compile(
    r"secret|pass(?:phrase|word)|private_?key|(?:access|refresh|auth|bearer)_?token|^token$|^pass$",
    re.IGNORECASE,
)
_ADDRESS = re.compile(
    r"\s{0,4}(?:https?|wss?)://(?:[^/\s?#@'\"`]{0,200}@)?([^/\s?#:'\"`]{0,253})", re.IGNORECASE)
_BARE_HOST = re.compile(r"[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}(?::\d{1,5})?")
_BASE64_HTTP = re.compile(r"aHR0[A-Za-z0-9+/]{8,400}={0,2}")
_HOST_FIELDS = ("hostname", "host")
_ADDRESS_FIELDS = ("url", "uri", "href", "baseURL", "baseUrl", *_HOST_FIELDS)

# Steps of a field path: any element of a list or an object, and what a loop over it gives (the
# keys of an object, the elements of a list).
EACH, ITER = "\0each", "\0iter"
HOLE = "\0"  # a part of a text that is known only at run time
_MAX_PATH = 8
_MAX_TEXTS = 12
_MAX_TEXT = 500
_MAX_DEPTH = 150
_MAX_CALLS_DEEP = 3
_MAX_FRAMES = 400
_WORK_BASE, _WORK_PER_CHAR, _WORK_MOST = 10_000, 0.4, 120_000

Path = tuple[str | int, ...]


def may_send(text: str) -> bool:
    """A whole file's quick test: it names an exchange's credential or its key file."""
    return EXCHANGE_CREDENTIAL.search(text) is not None or may_hold_key_file(text)


def named(text: str) -> int:
    """What a variable or setting called ``text`` holds."""
    if EXCHANGE_SECRET.fullmatch(text):
        return PROVEN
    return KEY if EXCHANGE_CREDENTIAL.fullmatch(text) else NOTHING


@dataclass(eq=False)
class Block:
    """A stretch of code that may be passed over: a branch, a loop's body, a handler."""

    parent: Block | None = None
    loop: bool = False
    leaves: bool = False  # it ends in `return`, `throw`, `break`: nothing after it follows it

    def around(self) -> Iterator[Block]:
        block: Block | None = self
        while block is not None:
            yield block
            block = block.parent


@dataclass(eq=False)
class Function:
    root: Block
    outer: Function | None = None
    # name's key -> (position of the argument, its keyword, fields taken out of it, default)
    params: dict[Any, tuple[int, str, Path, Any]] = field(default_factory=dict)
    returns: list[Any] = field(default_factory=list)
    sites: list[tuple[Args, Function | None]] = field(default_factory=list)
    makes: bool = False  # a constructor
    yields: bool = False


@dataclass(eq=False)
class Args:
    given: list[Any]
    named: dict[str, Any] = field(default_factory=dict)
    known: bool = True  # no `*args`
    sure: bool = True  # the call is one of this function, not of another with its name


@dataclass(eq=False)
class Node:
    """One expression. ``kind`` says how ``parts`` and ``value`` are read (:class:`Tracker`)."""

    kind: str
    parts: list[Any] = field(default_factory=list)
    value: Any = None
    at: int = 0
    fn: Function | None = None
    block: Block | None = None


@dataclass(eq=False)
class Event:
    """A value written to a name, or under ``fields`` of it. ``sets``: replaces the one before."""

    at: int
    value: Any
    fn: Function | None
    block: Block
    fields: Path = ()
    path: Path = ()  # what is taken out of the value: `const { a } = value`
    sets: bool = True


@dataclass(eq=False)
class Request:
    span: tuple[int, int]  # (first line, last line)
    fn: Function | None
    address: list[Any]
    sent: list[Any]
    bare: bool = False
    channel: Any = None  # the connection it is made on, when the address is not in the call
    base: Any = None  # what a path (`/v1/x`) is under


OTHER = Node("other")


class Tracker:
    """The reading of one file. A subclass fills the tables and turns its own expressions into
    nodes (``node``)."""

    def __init__(self, chars: int) -> None:
        self.left = min(_WORK_BASE + int(_WORK_PER_CHAR * chars), _WORK_MOST)
        self.exhausted = False
        self.events: dict[Any, list[Event]] = {}
        self.opened: dict[Any, list[tuple[Any, Function | None]]] = {}  # `x.open("POST", url)`
        self.requests: list[Request] = []
        self._levels: dict[Any, int] = {}
        self._texts: dict[Any, list[tuple[str, bool]]] = {}
        self._frames: list[tuple[Function | None, Args | None, int]] = [(None, None, 0)]
        self._frame_ids: dict[Any, int] = {}
        self._deep = 0

    # --- what a subclass gives --------------------------------------------------------------------
    def node(self, ref: Any) -> Node:
        raise NotImplementedError

    def handed(self, _fn: Function, _index: int) -> tuple[Node, Path] | None:
        """What a function written inside a call is given by it (`list.map((x) => ...)`)."""
        return None

    def written(self, key: Any) -> list[Event]:
        """What is written to the name ``key``."""
        return self.events.get(key, [])

    def sites(self, fn: Function) -> list[tuple[Args, Function | None]]:
        """``(what it is given, the function around)`` of each call of ``fn`` in the file."""
        return fn.sites

    def returns(self, fn: Function) -> list[Any]:
        return fn.returns

    # --- the budget -------------------------------------------------------------------------------
    def spend(self, steps: int = 1) -> None:
        self.left -= steps
        if self.left < 0:
            self.exhausted = True
            raise WorkLimit

    # --- calls ------------------------------------------------------------------------------------
    def _frame(self, fn: Function, args: Args, parent: int) -> int:
        key = id(fn), id(args), parent
        if key not in self._frame_ids:
            self._frame_ids[key] = len(self._frames)
            self._frames.append((fn, args, parent))
        return self._frame_ids[key]

    def _calls_deep(self, ctx: int) -> int:
        deep = 0
        while ctx:
            deep, ctx = deep + 1, self._frames[ctx][2]
        return deep

    def _frame_of(self, ctx: int, fn: Function | None) -> int:
        """The call that ``fn``, or a function around it, runs in when ``ctx`` is the last one."""
        while fn is not None:
            at = ctx
            while at:
                self.spend()
                if self._frames[at][0] is fn:
                    return at
                at = self._frames[at][2]
            fn = fn.outer
        return 0

    def _frames_for(self, fn: Function | None, deep: int = 0) -> Iterator[int]:
        """Each way the file itself calls ``fn``; 0 when it does not."""
        while fn is not None and not (fn.params and self.sites(fn)):
            fn = fn.outer
        if fn is None or deep >= _MAX_CALLS_DEEP:
            yield 0
            return
        for args, caller in self.sites(fn):
            self.spend()
            for parent in self._frames_for(caller if caller is not fn else None, deep + 1):
                yield self._frame(fn, args, parent)

    def _given(self, fn: Function, param: Any, ctx: int) -> Iterator[tuple[Node, Path, int, bool]]:
        """``(value, fields taken out of it, call, sure)`` of a parameter of ``fn``."""
        index, keyword, path, default = fn.params[param]
        frame = self._frame_of(ctx, fn)
        if self._frames[frame][0] is not fn:
            handed = self.handed(fn, index)
            if handed is not None:
                yield handed[0], (*handed[1], *path), ctx, True
                return
            frame = 0
        calls: list[tuple[Args | None, int, bool]] = [(self._frames[frame][1], frame, True)]
        if not frame:
            sites = self.sites(fn)
            calls = [(args, 0, args.sure and len(sites) == 1)
                     for args, _caller in sites[:_MAX_TEXTS]] or [(None, 0, True)]
        for args, at, sure in calls:
            self.spend()
            parent = self._frames[at][2]
            if args is not None and keyword in args.named:
                yield self.node(args.named[keyword]), path, parent, sure and args.sure
            elif args is not None and 0 <= index < len(args.given):
                yield self.node(args.given[index]), path, parent, sure and args.sure
            elif default is not None and (args is None or args.known):
                yield self.node(default), (), at, sure

    # --- names ------------------------------------------------------------------------------------
    def _is_empty(self, event: Event) -> bool:
        node = self.node(event.value)
        return node.kind in ("none", "text") or (node.kind in ("obj", "list") and not node.parts)

    def _values(self, use: Node, path: Path, ctx: int) -> Iterator[tuple[Node, Path, int, bool]]:
        """``(value, fields wanted of it, call, sure)`` of each value ``use`` may have."""
        key = use.value
        events = self.written(key)
        self.spend(1 + 2 * len(events))
        blocks = set(use.block.around()) if use.block else set()
        loops = {b for b in blocks if b.loop}
        here = [e for e in events if e.fn is use.fn]
        elsewhere = [e for e in events if e.fn is not use.fn]
        # (fields, on every way here, blocks around, whether it was a value)
        written: list[tuple[Path, bool, set[Block], bool]] = []
        whole = False  # written anew here, so nothing from before or from elsewhere is left
        live: list[tuple[Event, bool]] = []
        for e in sorted((e for e in here if e.at <= use.at), key=lambda e: -e.at):
            around = set(e.block.around())
            self.spend(1 + len(written) + len(around))
            certain = e.block in blocks
            if any(e.fields[:len(w)] == w and always for w, always, _b, _v in written):
                continue
            if any(b.leaves for b in around - blocks):
                continue
            sure = (certain or use.block in around) and not any(
                v and e.fields[:len(w)] == w for w, _always, _b, v in written)
            if e.sets:
                written.append((e.fields, certain, around, not self._is_empty(e)))
                whole = whole or (certain and not e.fields)
            live.append((e, sure))
        for e in here:
            if e.at > use.at:
                shared = loops & set(e.block.around())
                if shared and not any(
                        e.fields[:len(w)] == w and always and shared & b
                        for w, always, b, _v in written):
                    live.append((e, False))
        fn: Function | None = use.fn
        while fn is not None and key not in fn.params:
            fn = fn.outer
        given: list[tuple[Node, Path, int, bool]] = []
        if not whole:
            live += [(e, e.sets or e.fn is None or e.fn.makes or (fn is not None and e.fn is fn))
                     for e in elsewhere]
            if fn is not None:
                given = list(self._given(fn, key, ctx))
        full = [e for e, _sure in live if e.sets and not self._is_empty(e)]
        self.spend(len(live) * len(full))
        for e, sure in live:
            wanted = self._under(e.fields, path)
            if wanted is None:
                continue
            exact = all(f not in (EACH, ITER) for f in e.fields) or bool(
                not path or path[0] in (EACH, ITER))
            # Another value may be in its place, and not one written before it on every way.
            rivals = [o for o in full if o is not e and (
                o.fields == e.fields if e.sets else not o.fields)]
            if e.sets or e.fn is not use.fn:
                rivals = [o for o in rivals if not (
                    o.fn is use.fn is e.fn and o.at < e.at and e.block in blocks)]
                sure = sure and not rivals and (not given or not e.sets or bool(e.fields)
                                                or e.block in blocks)
            yield (self.node(e.value), (*e.path, *wanted)[:_MAX_PATH],
                   self._frame_of(ctx, e.fn) if ctx else 0, sure and exact)
        alone = len(given) == 1 and not any(e.sets and not e.fields for e, _sure in live)
        for node, taken, parent, sure in given:
            yield node, (*taken, *path)[:_MAX_PATH], parent, sure and alone

    @staticmethod
    def _under(fields: Path, path: Path) -> Path | None:
        """What is wanted of a value written under ``fields`` when ``path`` is wanted of the whole;
        None when they are different fields."""
        for f, p in zip(fields, path, strict=False):
            if p == ITER and f != EACH:
                return None
            if f != p and EACH not in (f, p):
                return None
        return path[len(fields):]

    # --- what is sent -----------------------------------------------------------------------------
    def _level(self, node: Node, path: Path, ctx: int) -> int:
        key = id(node), path, ctx
        known = self._levels.get(key)
        if known is not None:
            return known
        self.spend()
        if self._deep > _MAX_DEPTH or len(path) >= _MAX_PATH:
            self.exhausted = self.exhausted or self._deep > _MAX_DEPTH
            return NOTHING
        self._levels[key] = NOTHING  # a value made of itself adds nothing
        self._deep += 1
        try:
            found = self._levels[key] = self._level_of(node, path, ctx)
        finally:
            self._deep -= 1
        return found

    def _best(self, nodes: Iterable[Node], path: Path, ctx: int) -> int:
        best = NOTHING
        for node in nodes:
            best = max(best, self._level(node, path, ctx))
            if best == PROVEN:
                break
        return best

    def _one_of(self, nodes: Iterable[Node], path: Path, ctx: int) -> int:
        """One of ``nodes``, and nothing says which."""
        levels = [self._level(n, path, ctx) for n in nodes if n.kind not in ("none", "text")]
        if not levels:
            return NOTHING
        return max(levels) if min(levels) == PROVEN else min(max(levels), MAYBE)

    def _level_of(self, node: Node, path: Path, ctx: int) -> int:
        kind, parts = node.kind, node.parts
        fixed = any(p not in (EACH, ITER) for p in path)
        if kind == "named":
            return min(node.value, MAYBE) if fixed else node.value
        if kind == "all":  # `[f(x) for x in xs]`
            return self._level(parts[0], path[1:], ctx)
        if kind == "swap":  # `text.replace(old, new)`
            if self._level(parts[1], (), ctx) == PROVEN:
                return self._level(parts[2], (), ctx)
            return self._best((parts[0], parts[2]), path, ctx)
        if kind == "env":
            return named(path[0]) if path and isinstance(path[0], str) else NOTHING
        if kind == "file":
            if not any(EXCHANGE_KEY_FILE.search(t) for t, _sure in self._read(parts[0], (), ctx)):
                return NOTHING
            fields = [p for p in path if isinstance(p, str) and p not in (EACH, ITER)]
            return PROVEN if not fields or SECRET_FIELD.search(fields[-1]) else NOTHING
        if kind == "var":
            best, known = NOTHING, False
            for value, wanted, call, sure in self._values(node, path, ctx):
                known = True
                level = self._level(value, wanted, call)
                best = max(best, level if sure else min(level, MAYBE))
            return best if known else self._by_name(path)
        if kind == "get":
            best = NOTHING
            for name, sure in self._fields_named(node, ctx):
                level = self._level(parts[0], (name, *path), ctx)
                best = max(best, level if sure else min(level, MAYBE))
            return best
        if kind == "obj":
            return self._level_in_object(parts, path, ctx)
        if kind == "list":
            return self._level_in_list(parts, path, ctx)
        if kind == "or" and self._level(parts[0], path, ctx) == PROVEN:
            return PROVEN
        if kind in ("or", "alt"):
            return self._one_of(parts, path, ctx)
        if kind in ("join", "same", "about"):
            best = self._best(parts, path, ctx)
            return min(best, MAYBE) if fixed and len(parts) > 1 else best
        if kind == "part":
            return min(self._best(parts, path, ctx), MAYBE)
        if kind == "entries":
            if path[:1] in ((EACH,), (ITER,)):
                if len(path) == 1:
                    return self._level(parts[0], (EACH,), ctx)
                return self._level(parts[0], (EACH, *path[2:]), ctx) if path[1] == 1 else NOTHING
            return min(self._level(parts[0], (), ctx), MAYBE if path else PROVEN)
        if kind == "values":
            if path[:1] == (ITER,):
                path = (EACH, *path[1:])
            return self._level(parts[0], path, ctx)
        if kind == "own":
            if self._calls_deep(ctx) > _MAX_CALLS_DEEP:
                return NOTHING
            best = []
            for fn in node.value:
                wanted = path[1:] if fn.yields and path[:1] in ((EACH,), (ITER,)) else path
                best.append(self._one_of([self.node(r) for r in self.returns(fn)], wanted,
                                         self._frame(fn, parts[0], ctx)))
            one = len(best) == 1 and parts[0].sure
            return min(max(best, default=NOTHING), PROVEN if one else MAYBE)
        return self._by_name(path) if kind in ("made", "other") else NOTHING

    @staticmethod
    def _by_name(path: Path) -> int:
        """What a field of something the file does not show holds: `env.BYBIT_API_SECRET`."""
        return named(path[0]) if path and isinstance(path[0], str) else NOTHING

    def _fields_named(self, node: Node, ctx: int) -> list[tuple[str | int, bool]]:
        """The field a ``get`` node reads, or the ones it may read."""
        if not isinstance(node.value, Node):
            return [(node.value, True)]
        return [(t, sure) for t, sure in self._read(node.value, (), ctx) if HOLE not in t] or [
            (EACH, False)]

    def _level_in_object(self, parts: list[Any], path: Path, ctx: int) -> int:
        if path[:1] == (ITER,):
            return NOTHING  # the names, not what is under them
        whole = not path or path[0] == EACH
        best = NOTHING
        for name, value in reversed(parts):
            self.spend()
            if name is None:  # `...rest`, `**rest`
                best = max(best, self._level(value, path, ctx))
            elif whole:
                best = max(best, self._level(value, path[1:], ctx))
            elif name == path[0]:
                return max(best, self._level(value, path[1:], ctx))
            elif isinstance(name, Node):
                best = max(best, min(self._level(value, path[1:], ctx), MAYBE))
            if best == PROVEN:
                break
        return best

    def _level_in_list(self, parts: list[Node], path: Path, ctx: int) -> int:
        spread = any(p.kind == "spread" for p in parts)
        if path and isinstance(path[0], int) and not spread:
            return self._level(parts[path[0]], path[1:], ctx) if (
                -len(parts) <= path[0] < len(parts)) else NOTHING
        if path and isinstance(path[0], str) and path[0] not in (EACH, ITER):
            return NOTHING
        best = NOTHING
        for p in parts:
            self.spend()
            best = max(best, self._level(p.parts[0], path, ctx) if p.kind == "spread"
                       else self._level(p, path[1:], ctx))
            if best == PROVEN:
                break
        return min(best, MAYBE) if path and isinstance(path[0], int) else best

    # --- where it goes ----------------------------------------------------------------------------
    def _read(self, node: Node, path: Path, ctx: int) -> list[tuple[str, bool]]:
        """The texts ``node`` may be, each with whether it is that one; ``HOLE`` stands for what is
        known only at run time. Empty when nothing is known of it."""
        key = id(node), path, ctx
        known = self._texts.get(key)
        if known is not None:
            return known
        self.spend()
        if self._deep > _MAX_DEPTH or len(path) >= _MAX_PATH:
            return []
        self._texts[key] = []
        self._deep += 1
        try:
            found = self._texts[key] = self._read_of(node, path, ctx)[:_MAX_TEXTS]
        finally:
            self._deep -= 1
        return found

    def _read_of(self, node: Node, path: Path, ctx: int) -> list[tuple[str, bool]]:
        kind, parts = node.kind, node.parts
        if kind == "text":
            return [(node.value[:_MAX_TEXT], True)] if not path else []
        if kind == "var":
            out: list[tuple[str, bool]] = []
            for value, wanted, call, sure in self._values(node, path, ctx):
                out += [(t, s and sure) for t, s in self._read(value, wanted, call) if t]
                if len(out) >= _MAX_TEXTS:
                    break
            return out
        if kind == "get":
            return [(t, s and sure) for name, sure in self._fields_named(node, ctx)
                    for t, s in self._read(parts[0], (name, *path), ctx)]
        if kind == "obj" and path and path[0] != ITER:
            out = []
            for name, value in reversed(parts):
                self.spend()
                if name is None:
                    out += self._read(value, path, ctx)
                elif EACH in (name, path[0]) or name == path[0]:
                    out += self._read(value, path[1:], ctx)
                    if name == path[0]:
                        break
                if len(out) >= _MAX_TEXTS:
                    break
            return out if len(out) < 2 else [(t, False) for t, _s in out]
        if kind == "list" and path:
            if isinstance(path[0], int):
                return self._read(parts[path[0]], path[1:], ctx) if (
                    -len(parts) <= path[0] < len(parts)) else []
            # A loop takes every element; an index known only at run time, one of them.
            return [(t, s and path[0] == ITER) for p in parts[:_MAX_TEXTS] for t, s in self._read(
                p, path[1:], ctx)] if path[0] in (EACH, ITER) else []
        if kind == "all" and path:
            return self._read(parts[0], path[1:], ctx)
        if kind == "swap" and not path:
            whole, old, new = (self._read(p, (), ctx) for p in parts)
            if not old or not new:
                return [(t, False) for t, _s in whole]
            was, now, one = old[0][0], new[0][0], old[0][1] and new[0][1]
            return [(t.replace(was, now)[:_MAX_TEXT] if was else t, s and one) for t, s in whole]
        if kind == "join" and not path:
            whole = [("", True)]
            for part in parts:
                said = self._read(part, (), ctx) or [(HOLE, True)]
                self.spend(len(whole) * len(said))
                whole = [(a + b, s and t) for a, s in whole for b, t in said][:_MAX_TEXTS]
                if all(len(t) > _MAX_TEXT for t, _s in whole):
                    break
            return whole
        if kind == "or":  # `process.env.URL || "https://..."`: the default is what the file says
            return [t for p in parts[:_MAX_TEXTS] for t in self._read(p, path, ctx)]
        if kind == "alt":
            said = [self._read(p, path, ctx) for p in parts if p.kind != "none"]
            return [(t, s and len(said) == 1) for one in said for t, s in one]
        if kind == "same":
            said = [self._read(p, path, ctx) for p in parts]
            return next((s for s in said if any(_ADDRESS.match(t) for t, _s in s)),
                        said[0] if said else [])
        if kind in ("about", "part", "made"):
            return [(t, False) for p in parts for t, _s in self._read(p, path, ctx)]
        if kind == "own" and self._calls_deep(ctx) <= _MAX_CALLS_DEEP:
            out = [t for fn in node.value for r in self.returns(fn) for t in self._read(
                self.node(r), path, self._frame(fn, parts[0], ctx))]
            one = parts[0].sure and sum(len(self.returns(fn)) for fn in node.value) == 1
            return [(t, s and one) for t, s in out]
        return []

    def _hosts(self, node: Node, ctx: int, bare: bool) -> list[tuple[str, bool]]:
        """The hosts of the address ``node`` is, or of the request options it is."""
        out = [h for t, sure in self._read(node, (), ctx) for h in _host_in(t, sure, bare)]
        if bare or out:
            return out
        for name in _ADDRESS_FIELDS:
            out = [h for t, sure in self._read(node, (name,), ctx)
                   for h in _host_in(t, sure, name in _HOST_FIELDS)]
            if out:
                break
        return out

    def _channel_hosts(self, node: Node, ctx: int, deep: int = 0) -> list[tuple[str, bool]]:
        """The hosts of the connection ``node`` is, from the call that made it or opened it."""
        self.spend()
        if deep > _MAX_CALLS_DEEP:
            return []
        if node.kind == "conn":
            for ref in node.parts:
                hosts = self._hosts(self.node(ref), ctx, node.value)
                if hosts:
                    return hosts
            return []
        if node.kind != "var":
            return []
        out = []
        for value, wanted, call, sure in self._values(node, (), ctx):
            if not wanted:
                out += [(h, s and sure) for h, s in self._channel_hosts(value, call, deep + 1)]
        opened = self.opened.get(node.value, []) if not out else []
        for ref, fn in opened[:_MAX_TEXTS]:
            out += [(h, s and len(opened) == 1) for h, s in self._hosts(
                self.node(ref), self._frame_of(ctx, fn), True)]
        return out

    # --- the answer -------------------------------------------------------------------------------
    def _sends(self, request: Request, ctx: int) -> int:
        hosts: list[tuple[str, bool]] = []
        for ref in request.address:
            hosts = self._hosts(self.node(ref), ctx, request.bare)
            if hosts:
                break
        if not hosts and request.base is not None and any(
                t.startswith("/") for t, _s in self._read(self.node(request.address[0]), (), ctx)):
            hosts = self._hosts(self.node(request.base), ctx, False)
        if not hosts and request.channel is not None:
            hosts = self._channel_hosts(self.node(request.channel), ctx)
        self.spend()
        names = [h for h, _sure in hosts]
        perhaps = perhaps_the_exchange(names)
        if not perhaps and not leave_the_exchange(names):
            return NOTHING
        level = self._best((self.node(ref) for ref in request.sent), (), ctx)
        if perhaps:
            return MAYBE if level >= MAYBE else NOTHING
        return level if any(sure for _h, sure in hosts) else min(level, MAYBE)

    def found(self) -> dict[int, list[tuple[int, int]]]:
        """The requests that send an exchange's credential to a host of nobody's exchange, by what
        they carry."""
        out: dict[int, list[tuple[int, int]]] = {KEY: [], MAYBE: [], PROVEN: []}
        for request in self.requests:
            best = NOTHING
            try:
                for k, ctx in enumerate(self._frames_for(request.fn)):
                    if k >= _MAX_FRAMES:
                        self.exhausted = True
                        break
                    best = max(best, self._sends(request, ctx))
                    if best == PROVEN:
                        break
            except (WorkLimit, RecursionError):
                self.exhausted = True
            if best:
                out[best].append(request.span)
            if self.left < 0:
                break
        return out


def _host_in(text: str, sure: bool, bare: bool) -> list[tuple[str, bool]]:
    m = _ADDRESS.match(text) or (
        _ADDRESS.match(_decoded(text)) if _BASE64_HTTP.fullmatch(text) else None)
    if m is None:
        named_only = bare and _BARE_HOST.fullmatch(text)
        return [(text.split(":", 1)[0].lower(), sure)] if named_only else []
    host, hole, rest = m.group(1).lower().partition(HOLE)
    if not host:
        return []
    if hole and (rest or host[-1] in ".-" or "." not in host
                 or EXCHANGE_WORD.fullmatch(host.rsplit(".", 1)[-1])):
        return []  # `https://api.${region}.okx.com`: the host is not written out
    return [(host, sure)]


def _decoded(literal: str) -> str:
    try:
        return base64.b64decode(literal + "=" * (-len(literal) % 4)).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return ""
