#!/usr/bin/env python3
"""Lists every container image a release deploys, with the tag that actually gets used.

For repos that deploy with Terraform and local Helm charts. The most specific layer
wins: the root variables.tf default, else what the module call passes, else the
module's default, else a helm_release `set` or the module's values file, else the
chart's values.yaml, else its appVersion. The script evaluates the Terraform with the
repo's defaults (variables, locals, module calls, templatefile), renders each chart
offline with `helm template`, and reads the images from the result: every image some
setting deploys. Those a setting turns on are listed with enabled_by_default=false, as
are those a root variable's other allowed values deploy (`contains(["3", "4"], var.spark_version)`; only_with names it).
Apply-time values (resources, data sources, remote state) are unknown, render as
"nx1-unknown" and never decide a tag. Trino gets release_tag | image_name | image_tag,
which joins the Trivy scan table.

  release-images.py collect --root TIER=DIR [--chart TIER=DIR] [--built-image NAME]
                            [--release-tag TAG] [--repo DIR] [--out F] [--summary F]
  release-images.py upload images.json [--channel C]   # Trino, from TRINO_* env vars

Needs python-hcl2, PyYAML (and trino for upload), and helm. Used by
.github/workflows/release-images.yml.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import datetime
import json
import operator
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import hcl2
import yaml
from lark import Token, Tree

REPO = Path.cwd()  # the repo being released; set from --repo
PLACEHOLDER = "nx1-unknown"
MAX_INSTANCES = 50  # for_each keys evaluated per module/resource (more are warned about)


# ---- Values ----


class EvalError(Exception):
    """An expression Terraform itself would reject (missing key, bad index...)."""


class _Unknown:
    def __repr__(self):
        return "<unknown>"


UNKNOWN = _Unknown()


class Src(str):
    """A string written literally in the code, and where: (file, line, kind).

    It survives being passed through variables, locals and module inputs unchanged,
    so when it reaches a chart or a container it still says where it was set.
    """

    origin: tuple

    def __new__(cls, value, origin):
        obj = super().__new__(cls, value)
        obj.origin = origin
        return obj


def _concrete(v):
    """The value with unknowns replaced by the placeholder, for yamlencode and helm."""
    if v is UNKNOWN:
        return PLACEHOLDER
    if isinstance(v, dict):
        return {str(k): _concrete(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_concrete(x) for x in v]
    if isinstance(v, str):
        return str(v)  # Src -> str: yaml's safe dumper only takes exact types
    return v


def to_str(v) -> str:
    if v is UNKNOWN:
        return PLACEHOLDER
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, (int, float, str)):
        return str(v)
    return json.dumps(_concrete(v))


def truthy(v):
    if v is UNKNOWN:
        return UNKNOWN
    if isinstance(v, str):
        if v in ("true", "false"):
            return v == "true"
        raise EvalError(f"not a bool: {v!r}")
    return bool(v)


# ---- Parsing: .tf files into blocks, templates into parts ----


def _trees(node):
    return [c for c in node.children if isinstance(c, Tree) and c.data != "new_line_or_comment"]


def _tokens(node):
    return [c for c in node.children if isinstance(c, Token)]


def _first_token(node) -> str:
    for c in node.children:
        if isinstance(c, Token):
            return str(c)
        t = _first_token(c)
        if t:
            return t
    return ""


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}


def _unescape(s: str) -> str:
    def rep(m):
        e = m.group(1)
        if e[0] in "uU":
            return chr(int(e[1:], 16))
        return _ESCAPES.get(e, "\\" + e)

    return re.sub(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)", rep, s)


@dataclass
class Block:
    type: str
    labels: list
    attrs: dict
    blocks: list
    file: Path


def _label(node) -> str:
    if node.data == "string":
        return "".join(_unescape(str(t)) for p in _trees(node) for t in _tokens(p))
    return _first_token(node)


def parse_body(body, file: Path):
    attrs, blocks = {}, []
    for ch in _trees(body):
        if ch.data == "attribute":
            attrs[_first_token(ch.children[0])] = ch.children[-1]
        elif ch.data == "block":
            labels, inner = [], None
            for c in _trees(ch):
                if c.data == "body":
                    inner = c
                else:
                    labels.append(_label(c))
            a, b = parse_body(inner, file) if inner is not None else ({}, [])
            blocks.append(Block(labels[0], labels[1:], a, b, file))
    return attrs, blocks


_EXPR_CACHE: dict = {}


def parse_expr(src: str):
    if src not in _EXPR_CACHE:
        tree = hcl2.parses_to_tree(f"__x = (\n{src}\n)\n")
        attr = _trees(tree.children[0])[0]
        _EXPR_CACHE[src] = attr.children[-1]
    return _EXPR_CACHE[src]


def _match_brace(text: str, i: int) -> int:
    """Index of the } closing a ${ or %{ whose body starts at i."""
    depth = 1
    while i < len(text):
        c = text[i]
        if c == '"':
            i = _skip_string(text, i)
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise EvalError("unterminated template sequence")


def _skip_string(text: str, i: int) -> int:
    i += 1
    while i < len(text) and text[i] != '"':
        if text[i] == "\\":
            i += 2
            continue
        if text.startswith("${", i) or text.startswith("%{", i):
            i = _match_brace(text, i + 2) + 1
            continue
        i += 1
    return i


_DIRECTIVE = re.compile(
    r"^(?:(?P<else>else)|(?P<endif>endif)|(?P<endfor>endfor)"
    r"|if\s+(?P<cond>.*)"
    r"|for\s+(?P<k>[A-Za-z_][\w-]*)\s*(?:,\s*(?P<v>[A-Za-z_][\w-]*))?\s+in\s+(?P<coll>.*))$",
    re.S,
)


def _directive(inner: str, ls: bool, rs: bool) -> dict:
    m = _DIRECTIVE.match(inner.strip())
    if not m:
        raise EvalError(f"unknown template directive %{{{inner}}}")
    base = {"ls": ls, "rs": rs}
    for kw in ("else", "endif", "endfor"):
        if m.group(kw):
            return {"k": kw, **base}
    if m.group("cond") is not None:
        return {"k": "if", "expr": parse_expr(m.group("cond")), **base}
    names = [m.group("k")] + ([m.group("v")] if m.group("v") else [])
    return {"k": "for", "names": names, "expr": parse_expr(m.group("coll")), **base}


def scan_template(text: str) -> list:
    """Flat parts of a template file or heredoc: literals, interpolations, directives."""
    parts, buf, i = [], [], 0

    def flush():
        if buf:
            parts.append({"k": "lit", "s": "".join(buf)})
            buf.clear()

    while i < len(text):
        if text.startswith("$${", i) or text.startswith("%%{", i):
            buf.append(text[i + 1 : i + 3])
            i += 3
            continue
        if text.startswith("${", i) or text.startswith("%{", i):
            j = _match_brace(text, i + 2)
            inner = text[i + 2 : j]
            ls, rs = inner.startswith("~"), inner.endswith("~")
            inner = inner[1 if ls else 0 : len(inner) - (1 if rs else 0)]
            flush()
            if text[i] == "$":
                parts.append({"k": "interp", "expr": parse_expr(inner), "ls": ls, "rs": rs})
            else:
                parts.append(_directive(inner, ls, rs))
            i = j + 1
            continue
        buf.append(text[i])
        i += 1
    flush()
    return parts


def _string_parts(node) -> list:
    """Flat parts of a quoted HCL string from the parse tree."""
    parts = []
    for sp in _trees(node):
        c = sp.children[0]
        if isinstance(c, Token):
            if c.type == "STRING_CHARS":
                parts.append({"k": "lit", "s": _unescape(str(c))})
            else:  # $${ or %%{ escapes
                parts.append({"k": "lit", "s": str(c)[1:]})
            continue
        if c.data == "interpolation":
            parts.append({"k": "interp", "expr": _trees(c)[0], "ls": False, "rs": False})
            continue
        toks = [str(t) for t in _tokens(c)]
        kw_at = next(i for i, t in enumerate(toks) if t in ("if", "else", "endif", "for", "endfor"))
        ls = "~" in toks[:kw_at]
        rs = "~" in toks[kw_at + 1 :]
        kw = toks[kw_at]
        p = {"k": kw, "ls": ls, "rs": rs}
        if kw == "if":
            p["expr"] = _trees(c)[0]
        elif kw == "for":
            ts = _trees(c)
            p["names"] = [_first_token(t) for t in ts[:-1]]
            p["expr"] = ts[-1]
        parts.append(p)
    return parts


def structure(parts: list) -> list:
    """Applies ~ strip markers and nests if/for parts.

    HCL scans template literals line by line, so a strip marker only reaches the
    neighbouring line's whitespace and at most one newline: `%{ if x ~}` followed by
    "\\n      key: v" keeps the indentation of key.
    """
    for i, p in enumerate(parts):
        if p["k"] == "lit":
            continue
        if p.get("ls") and i > 0 and parts[i - 1]["k"] == "lit":
            parts[i - 1]["s"] = re.sub(r"[ \t]*(?:\r?\n)?$", "", parts[i - 1]["s"], count=1)
        if p.get("rs") and i + 1 < len(parts) and parts[i + 1]["k"] == "lit":
            parts[i + 1]["s"] = re.sub(r"^[ \t]*(?:\r?\n)?", "", parts[i + 1]["s"], count=1)
    pos = 0

    def seq(stop):
        nonlocal pos
        out = []
        while pos < len(parts):
            p = parts[pos]
            if p["k"] in stop:
                return out
            pos += 1
            if p["k"] == "if":
                then = seq({"else", "endif"})
                other = []
                if pos < len(parts) and parts[pos]["k"] == "else":
                    pos += 1
                    other = seq({"endif"})
                pos += 1
                out.append({"k": "if", "expr": p["expr"], "then": then, "else": other})
            elif p["k"] == "for":
                body = seq({"endfor"})
                pos += 1
                out.append({"k": "for", "names": p["names"], "expr": p["expr"], "body": body})
            else:
                out.append(p)
        return out

    return seq(set())


def _heredoc_body(tok: str, trim: bool) -> str:
    lines = tok.split("\n")
    body = lines[1:-2]  # drop <<EOF and the closing marker (+ trailing "")
    if trim:
        indents = [len(l) - len(l.lstrip()) for l in body if l.strip()]
        cut = min(indents) if indents else 0
        body = [l[cut:] for l in body]
    return "\n".join(body) + ("\n" if body else "")


# ---- Modules and instances ----

_MODULES: dict = {}
PARSE_ERRORS: list[str] = []  # .tf files python-hcl2 couldn't parse; they are skipped


class Module:
    def __init__(self, path: Path):
        self.path = path
        self.variables, self.calls = {}, {}
        self.locals: dict = {}  # name -> (expr, file)
        self.outputs: dict = {}  # name -> (expr, file)
        self.resources: list[Block] = []
        for f in sorted(path.glob("*.tf")):
            try:
                tree = hcl2.parses_to_tree(f.read_text())
            except Exception as e:  # noqa: BLE001 - one unparsable file mustn't stop the rest
                PARSE_ERRORS.append(f"{_rel(f)}: couldn't be parsed, skipped ({e.__class__.__name__})")
                continue
            _, blocks = parse_body(tree.children[0], f)
            for b in blocks:
                if b.type == "variable":
                    self.variables[b.labels[0]] = b
                elif b.type == "locals":
                    self.locals.update({k: (v, f) for k, v in b.attrs.items()})
                elif b.type == "output":
                    self.outputs[b.labels[0]] = (b.attrs.get("value"), f)
                elif b.type == "module":
                    self.calls[b.labels[0]] = b
                elif b.type == "resource":
                    self.resources.append(b)

    @staticmethod
    def load(path: Path) -> "Module":
        path = path.resolve()
        if path not in _MODULES:
            _MODULES[path] = Module(path)
        return _MODULES[path]


_IN_PROGRESS = object()
_META = {"source", "count", "for_each", "depends_on", "providers", "version"}


class Instance:
    """One module instance: a module plus the inputs its parent passed."""

    def __init__(self, ev, module, inputs, address, tier, enabled, chain):
        self.ev, self.module, self.inputs = ev, module, inputs
        self.address, self.tier, self.enabled = address, tier, enabled
        self.chain = chain  # module dirs from the root to here
        self._vars, self._locals, self._children = {}, {}, {}

    def var(self, name):
        if name not in self._vars:
            blk = self.module.variables.get(name)
            v = self.inputs.get(name, UNKNOWN if blk is None else None)
            if name not in self.inputs or (v is None and blk is not None and _nullable_false(blk)):
                v = UNKNOWN
                if blk is not None and "default" in blk.attrs:
                    with self.ev.at(blk.file, "variable default"):
                        v = self.ev.safe_eval(blk.attrs["default"], Scope(self))
            self._vars[name] = v
        return self._vars[name]

    def local(self, name):
        cur = self._locals.get(name)
        if cur is _IN_PROGRESS:
            return UNKNOWN
        if name not in self._locals:
            if name not in self.module.locals:
                raise EvalError(f"no local.{name}")
            expr, f = self.module.locals[name]
            self._locals[name] = _IN_PROGRESS
            with self.ev.at(f, "local"):
                self._locals[name] = self.ev.safe_eval(expr, Scope(self))
        return self._locals[name]

    def _sources(self, call):
        """[(dir, default?)]: the module dir, or every dir a templated source can name.

        `source = "./${var.monitoring_type}"` (a const variable) picks one of several
        sibling modules; the others are walked too, as not enabled by default.
        """
        node = call.attrs.get("source")
        with self.ev.at(call.file, "module source"):
            src = self.ev.safe_eval(node, Scope(self))
        default = (self.module.path / src).resolve() if isinstance(src, str) and src.startswith(".") else None
        string = _string_node(node)
        parts = _string_parts(string) if string is not None else []
        if not any(p["k"] != "lit" for p in parts):
            return [(default, True)] if default else []
        pattern = "".join(p["s"] if p["k"] == "lit" else "*" for p in parts)
        dirs = sorted(d.resolve() for d in self.module.path.glob(pattern) if d.is_dir() and any(d.glob("*.tf")))
        return [(d, d == default) for d in dirs] or ([(default, True)] if default else [])

    def children(self, name) -> list:
        """Instances of a module call, as [(key, instance)]; evaluated once."""
        if name not in self._children:
            self._children[name] = []
            call = self.module.calls[name]
            sources = self._sources(call)
            if not sources:
                self.ev.warn(f"{self.tier}:{self.address}: module {name} has a non-local source, skipped")
            for path, is_default in sources:
                for key, extra, enabled in self.ev.instances(call, self):
                    scope = Scope(self, extra)
                    with self.ev.at(call.file, "module call argument"):
                        inputs = {k: self.ev.safe_eval(v, scope) for k, v in call.attrs.items() if k not in _META}
                    addr = f"{self.address}.module.{name}".lstrip(".")
                    if key is not None:
                        addr += f"[{json.dumps(key)}]"
                    if len(sources) > 1:
                        addr += f"<{path.name}>"
                    child = Instance(
                        self.ev,
                        Module.load(path),
                        inputs,
                        addr,
                        self.tier,
                        _and(_and(self.enabled, enabled), is_default),
                        self.chain + [path],
                    )
                    # A call's own outputs come from the instance the defaults pick.
                    self._children[name].append((key if is_default else ("<alt>", path), child))
        return self._children[name]

    def output(self, call, key, name):
        kids = [(k, i) for k, i in self.children(call) if not (isinstance(k, tuple) and k[0] == "<alt>")]
        if not kids:
            return UNKNOWN
        inst = dict(kids).get(key, kids[0][1]) if key is not None else kids[0][1]
        expr, f = inst.module.outputs.get(name, (None, None))
        if expr is None:
            raise EvalError(f"module.{call} has no output {name}")
        with self.ev.at(f, "output"):
            return self.ev.safe_eval(expr, Scope(inst))


def _string_node(node):
    while node is not None and node.data == "expr_term" and len(_trees(node)) == 1:
        node = _trees(node)[0]
    return node if node is not None and node.data == "string" else None


def _nullable_false(blk: Block) -> bool:
    n = blk.attrs.get("nullable")
    return n is not None and _first_token(n) == "false"


def _and(a, b):
    if a is False or b is False:
        return False
    if a is None or b is None:
        return None
    return True


@dataclass
class Scope:
    inst: Instance | None
    names: dict = field(default_factory=dict)

    def with_names(self, extra):
        return Scope(self.inst, {**self.names, **extra})


# ---- Expression evaluation ----

_TRAVERSALS = {"get_attr_expr_term", "index_expr_term", "full_splat_expr_term"}


class Evaluator:
    def __init__(self):
        self.warnings: list[str] = []
        self.files_used: list[Path] | None = None  # set while a resource is evaluated
        self.origins: dict | None = None  # value -> {origin}, set while a resource is evaluated
        self._templates: dict = {}
        self._where: list = [(None, "")]  # (file, kind) of the code being evaluated
        self._strict = 0  # inside try()/can(): a missing attribute is an error, not null

    @contextlib.contextmanager
    def at(self, file, kind):
        """Evaluates a new piece of code: a local, a default, an output, a call's arguments.

        Its value is cached and shared, so a try() around the reference that first
        reached it mustn't make it strict.
        """
        self._where.append((file, kind))
        strict, self._strict = self._strict, 0
        try:
            yield
        finally:
            self._where.pop()
            self._strict = strict

    def note(self, v):
        """Remembers where literal strings that reach a chart or container were set."""
        if self.origins is None:
            return
        if isinstance(v, Src):
            self.origins.setdefault(str(v), set()).add(v.origin)
        elif isinstance(v, dict):
            for x in v.values():
                self.note(x)
        elif isinstance(v, list):
            for x in v:
                self.note(x)

    def warn(self, msg):
        if msg not in self.warnings:
            self.warnings.append(msg)

    def safe_eval(self, node, scope):
        if node is None:
            return None
        try:
            return self.eval(node, scope)
        except EvalError:
            return UNKNOWN

    # -- dispatch ----------------------------------------------------------

    def eval(self, node, scope: Scope):
        d = node.data
        if d == "expr_term":  # a wrapper, or ( expression )
            return self.eval(_trees(node)[0], scope)
        if d in _TRAVERSALS or d == "identifier":
            return self.traverse(node, scope)
        if d == "int_lit":
            return int(str(node.children[0]))
        if d == "float_lit":
            return float(str(node.children[0]))
        if d == "literal_value":
            return {"true": True, "false": False, "null": None}[_first_token(node)]
        if d == "string":
            parts = _string_parts(node)
            if all(p["k"] == "lit" for p in parts):
                file, kind = self._where[-1]
                line = next((t.line for t in node.scan_values(lambda t: isinstance(t, Token))), 0)
                return Src("".join(p["s"] for p in parts), (file, line, kind))
            return self.render(structure(parts), scope)
        if d in ("heredoc_template", "heredoc_template_trim"):
            body = _heredoc_body(str(node.children[0]), d.endswith("trim"))
            return self.render(structure(scan_template(body)), scope)
        if d == "tuple":
            return [self.safe_eval(c, scope) for c in _trees(node)]
        if d == "object":
            out = {}
            for elem in _trees(node):
                key_node, val_node = _trees(elem)[0], _trees(elem)[-1]
                out[self.object_key(key_node, scope)] = self.safe_eval(val_node, scope)
            return out
        if d == "conditional":
            cond, a, b = _trees(node)
            c = truthy(self.eval(cond, scope))
            if c is UNKNOWN:
                va, vb = self.safe_eval(a, scope), self.safe_eval(b, scope)
                return va if va == vb else UNKNOWN
            return self.eval(a if c else b, scope)
        if d == "binary_op":
            left, term = _trees(node)[0], _trees(node)[1]
            op_node, right = _trees(term)
            return self.binary(str(_tokens(op_node)[0]), left, right, scope)
        if d == "unary_op":
            op = str(_tokens(node)[0])
            v = self.eval(_trees(node)[0], scope)
            if v is UNKNOWN:
                return UNKNOWN
            if op == "!":
                t = truthy(v)
                return UNKNOWN if t is UNKNOWN else not t
            return -v
        if d == "function_call":
            return self.call(node, scope)
        if d in ("for_tuple_expr", "for_object_expr"):
            return self.for_expr(node, scope)
        raise EvalError(f"unsupported expression {d}")

    def object_key(self, key_node, scope):
        inner = _trees(key_node)[0] if _trees(key_node) else key_node
        if inner.data == "keyword":
            return _first_token(inner)
        if inner.data == "expr_term" and _trees(inner) and _trees(inner)[0].data == "identifier":
            if not (isinstance(inner.children[0], Token) and inner.children[0].type == "LPAR"):
                return _first_token(inner)
        if inner.data == "identifier":
            return _first_token(inner)
        return to_str(self.eval(inner, scope))

    # -- references --------------------------------------------------------

    def traverse(self, node, scope: Scope):
        steps = []
        while True:
            if node.data == "expr_term":
                kids = _trees(node)
                lpar = isinstance(node.children[0], Token) and node.children[0].type == "LPAR"
                if not lpar and len(kids) == 1 and (kids[0].data in _TRAVERSALS or kids[0].data == "identifier"):
                    node = kids[0]
                    continue
                break
            if node.data in _TRAVERSALS:
                base, step = _trees(node)
                steps.insert(0, step)
                node = base
                continue
            break
        if node.data != "identifier":
            return self.apply(self.eval(node, scope), steps, scope)
        name = _first_token(node)
        if name in scope.names:
            return self.apply(scope.names[name], steps, scope)
        attrs = [self.step_name(s) for s in steps]
        inst = scope.inst
        if name == "var" and inst and attrs:
            return self.apply(inst.var(attrs[0]), steps[1:], scope)
        if name == "local" and inst and attrs:
            return self.apply(inst.local(attrs[0]), steps[1:], scope)
        if name == "path" and inst and attrs:
            p = {"module": inst.module.path, "root": inst.chain[0], "cwd": inst.chain[0]}.get(attrs[0])
            return str(p) if p else UNKNOWN
        if name == "module" and inst and attrs and attrs[0] in inst.module.calls:
            rest, key = steps[1:], None
            if rest and rest[0].data in ("braces_index", "short_index"):
                key = self.index_key(rest[0], scope)
                rest = rest[1:]
            if not rest:
                return UNKNOWN
            return self.apply(inst.output(attrs[0], key, self.step_name(rest[0])), rest[1:], scope)
        # resources, data sources, terraform.workspace, count/each outside a loop: apply-time
        return UNKNOWN

    @staticmethod
    def step_name(step):
        if step.data == "get_attr":
            return _first_token(_trees(step)[0]) if _trees(step) else str(_tokens(step)[-1])
        return None

    def index_key(self, step, scope):
        if step.data == "short_index":
            return int(str(_tokens(step)[-1]))
        return self.eval(_trees(step)[0], scope)

    def apply(self, v, steps, scope):
        for i, step in enumerate(steps):
            if v is UNKNOWN:
                return UNKNOWN
            if step.data == "full_splat":
                items = v if isinstance(v, list) else ([] if v is None else [v])
                return [self.apply(x, _trees(step) + steps[i + 1 :], scope) for x in items]
            if step.data == "get_attr":
                key = self.step_name(step)
            else:
                key = self.index_key(step, scope)
                if key is UNKNOWN:
                    return UNKNOWN
            if v is None and not self._strict:
                return None  # an optional attribute left null
            if isinstance(v, dict):
                if str(key) not in v:
                    if self._strict:
                        raise EvalError(f"no key {key!r}")
                    return None  # an optional() object attribute: null in Terraform
                v = v[str(key)]
            elif isinstance(v, list):
                try:
                    v = v[int(key)]
                except (ValueError, IndexError, TypeError):
                    raise EvalError(f"bad index {key!r}")
            else:
                raise EvalError(f"can't index {type(v).__name__} with {key!r}")
        return v

    # -- operators ---------------------------------------------------------

    def binary(self, op, left, right, scope):
        a = self.eval(left, scope)
        if op in ("&&", "||"):
            ta = truthy(a)
            if ta is False and op == "&&":
                return False
            if ta is True and op == "||":
                return True
            tb = truthy(self.eval(right, scope))
            if ta is UNKNOWN or tb is UNKNOWN:
                if (op == "&&" and tb is False) or (op == "||" and tb is True):
                    return tb
                return UNKNOWN
            return (ta and tb) if op == "&&" else (ta or tb)
        b = self.eval(right, scope)
        if a is UNKNOWN or b is UNKNOWN:
            return UNKNOWN
        if op == "==":
            return _norm(a) == _norm(b)
        if op == "!=":
            return _norm(a) != _norm(b)
        try:
            return _OPS[op](_num(a), _num(b))
        except (TypeError, ZeroDivisionError) as e:
            raise EvalError(str(e))

    def for_expr(self, node, scope):
        kids = _trees(node)
        intro, rest = kids[0], kids[1:]
        cond = rest.pop() if rest and rest[-1].data == "for_cond" else None
        grouped = any(isinstance(t, Token) and t.type == "ELLIPSIS" for t in node.children)
        ids = [_first_token(t) for t in _trees(intro) if t.data == "identifier"]
        coll = self.eval(_trees(intro)[-1], scope)
        if coll is UNKNOWN:
            return UNKNOWN
        pairs = sorted(coll.items()) if isinstance(coll, dict) else list(enumerate(coll or []))
        out_list, out_map = [], {}
        for k, v in pairs:
            names = {ids[0]: v} if len(ids) == 1 else {ids[0]: k, ids[1]: v}
            s = scope.with_names(names)
            if cond is not None:
                c = truthy(self.safe_eval(_trees(cond)[0], s))
                if c is not True:
                    continue
            if node.data == "for_tuple_expr":
                out_list.append(self.safe_eval(rest[0], s))
            else:
                key = to_str(self.safe_eval(rest[0], s))
                val = self.safe_eval(rest[1], s)
                if grouped:
                    out_map.setdefault(key, []).append(val)
                else:
                    out_map[key] = val
        return out_list if node.data == "for_tuple_expr" else out_map

    # -- templates ---------------------------------------------------------

    def render(self, nodes, scope):
        if len(nodes) == 1 and nodes[0]["k"] == "interp":
            v = self.eval(nodes[0]["expr"], scope)
            self.note(v)
            return v
        return "".join(self._render(nodes, scope))

    def _render(self, nodes, scope):
        out = []
        for n in nodes:
            k = n["k"]
            if k == "lit":
                out.append(n["s"])
            elif k == "interp":
                v = self.safe_eval(n["expr"], scope)
                self.note(v)
                out.append(to_str(v))
            elif k == "if":
                c = truthy(self.safe_eval(n["expr"], scope))
                # Unknown: take the "then" branch, which is where optional images live.
                out.extend(self._render(n["then"] if c is not False else n["else"], scope))
            elif k == "for":
                coll = self.safe_eval(n["expr"], scope)
                if coll is UNKNOWN or coll is None:
                    continue
                pairs = sorted(coll.items()) if isinstance(coll, dict) else list(enumerate(coll))
                for key, val in pairs:
                    names = {n["names"][0]: val} if len(n["names"]) == 1 else dict(zip(n["names"], (key, val)))
                    out.extend(self._render(n["body"], scope.with_names(names)))
        return out

    def templatefile(self, path, variables):
        p = Path(path)
        if not p.is_absolute():
            p = REPO / p
        if self.files_used is not None:
            self.files_used.append(p)
        if p not in self._templates:
            self._templates[p] = structure(scan_template(p.read_text()))
        names = variables if isinstance(variables, dict) else {}
        with self.at(p, "values file"):
            return "".join(self._render(self._templates[p], Scope(None, dict(names))))

    # -- functions ---------------------------------------------------------

    def call(self, node, scope):
        name = _first_token(node)
        arg_nodes = []
        expand = False
        for c in node.children:
            if isinstance(c, Tree) and c.data == "arguments":
                arg_nodes = _trees(c)
                expand = any(isinstance(t, Token) and t.type == "ELLIPSIS" for t in c.children)
        if name in ("try", "can"):
            self._strict += 1
            try:
                for a in arg_nodes:
                    try:
                        v = self.eval(a, scope)
                        return True if name == "can" else v
                    except EvalError:
                        if name == "can":
                            return False
            finally:
                self._strict -= 1
            raise EvalError("try: no argument succeeded")
        args = [self.safe_eval(a, scope) for a in arg_nodes]
        if expand and args:
            last = args.pop()
            if last is UNKNOWN:
                return UNKNOWN
            args.extend(last)
        fn = FUNCTIONS.get(name)
        if fn is None:
            self.warn(f"function {name}() isn't modelled, its result is unknown")
            return UNKNOWN
        if name not in LENIENT and any(a is UNKNOWN for a in args):
            return UNKNOWN
        try:
            return fn(self, *args)
        except EvalError:
            raise
        except Exception as e:  # noqa: BLE001 - a bad call is an evaluation error, as in Terraform
            raise EvalError(f"{name}(): {e}")

    # -- count / for_each --------------------------------------------------

    def instances(self, blk: Block, inst: Instance):
        """(key, scope names, enabled) per instance of a module call or resource."""
        with self.at(blk.file, "count/for_each"):
            scope = Scope(inst)
            if "count" in blk.attrs:
                n = self.safe_eval(blk.attrs["count"], scope)
                if n is UNKNOWN:
                    return [(None, {"count": {"index": 0}}, None)]
                try:
                    n = int(_num(n))
                except (TypeError, ValueError, EvalError):
                    return [(None, {"count": {"index": 0}}, None)]
                return [(None, {"count": {"index": 0}}, n > 0)]
            if "for_each" in blk.attrs:
                fe = self.safe_eval(blk.attrs["for_each"], scope)
                if fe is UNKNOWN or fe is None:
                    return [(None, {"each": {"key": UNKNOWN, "value": UNKNOWN}}, None)]
                items = sorted(fe.items()) if isinstance(fe, dict) else [(k, k) for k in fe]
                if not items:
                    return [(None, {"each": {"key": UNKNOWN, "value": UNKNOWN}}, False)]
                if len(items) > MAX_INSTANCES:
                    self.warn(f"{inst.tier}:{inst.address}: {blk.type} {'.'.join(blk.labels)} has {len(items)} "
                              f"for_each keys; only the first {MAX_INSTANCES} were read")
                return [(k, {"each": {"key": k, "value": v}}, True) for k, v in items[:MAX_INSTANCES]]
            return [(None, {}, True)]


_OPS = {"+": operator.add, "-": operator.sub, "*": operator.mul, "/": operator.truediv, "%": operator.mod,
        "<": operator.lt, ">": operator.gt, "<=": operator.le, ">=": operator.ge}


def _norm(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return float(v)
    return v


def _num(v):
    if isinstance(v, str):
        try:
            return float(v) if "." in v else int(v)
        except ValueError:
            raise EvalError(f"not a number: {v!r}")
    return v


def _replace(_, s, sub, rep):
    if len(sub) > 1 and sub.startswith("/") and sub.endswith("/"):
        return re.sub(sub[1:-1], re.sub(r"\$(\d+)", r"\\\1", rep), s)
    return s.replace(sub, rep)


def _yamlencode(ev, v):
    ev.note(v)
    return yaml.safe_dump(_concrete(v), default_flow_style=False, sort_keys=False)


def _file(ev, p):
    p = Path(p)
    if ev.files_used is not None:
        ev.files_used.append(p)
    return p.read_text()


def _merge(ev, *maps):
    out = {}
    for m in maps:
        if m is UNKNOWN:
            ev.warn("merge() of an unknown map: its keys are left out")
            continue
        out.update(m or {})
    return out


def _concat(_, *lists):
    out = []
    for l in lists:
        if l is not UNKNOWN:
            out.extend(l or [])
    return out


def _coalesce(_, *args):
    # An unknown argument may be null at apply time; prefer the first known value.
    for a in args:
        if a is not UNKNOWN and a is not None and a != "":
            return a
    if any(a is UNKNOWN for a in args):
        return UNKNOWN
    raise EvalError("coalesce: no non-null argument")


def _lookup(_, m, k, *default):
    if m is UNKNOWN or k is UNKNOWN:
        return UNKNOWN
    if isinstance(m, dict) and str(k) in m:
        return m[str(k)]
    if default:
        return default[0]
    raise EvalError(f"lookup: no key {k!r}")


def _flatten(_, l):
    out = []
    for x in l:
        out.extend(_flatten(_, x) if isinstance(x, list) else [x])
    return out


# The functions the Terraform repos here call; any other is unknown, with a warning.
FUNCTIONS = {
    "templatefile": lambda ev, p, v: ev.templatefile(p, v),
    "file": _file,
    "yamlencode": _yamlencode,
    "jsonencode": lambda ev, v: ev.note(v) or json.dumps(_concrete(v), separators=(",", ":")),
    "jsondecode": lambda _, s: json.loads(s),
    "merge": _merge,
    "concat": _concat,
    "coalesce": _coalesce,
    "lookup": _lookup,
    "join": lambda _, sep, l: sep.join(to_str(x) for x in l),
    "split": lambda _, sep, s: s.split(sep),
    "replace": _replace,
    "trimspace": lambda _, s: s.strip(),
    "trim": lambda _, s, c: s.strip(c),
    "trimsuffix": lambda _, s, p: s[: -len(p)] if p and s.endswith(p) else s,
    "indent": lambda _, n, s: s.replace("\n", "\n" + " " * int(n)),
    "startswith": lambda _, s, p: s.startswith(p),
    "strcontains": lambda _, s, sub: sub in s,
    "substr": lambda _, s, o, n: s[int(o) :] if int(n) < 0 else s[int(o) : int(o) + int(n)],
    "length": lambda _, v: len(v),
    "contains": lambda _, l, v: v in l,
    "keys": lambda _, m: sorted(m),
    "values": lambda _, m: [m[k] for k in sorted(m)],
    "distinct": lambda _, l: [json.loads(x) for x in dict.fromkeys(json.dumps(_concrete(x)) for x in l)],
    "flatten": _flatten,
    "sort": lambda _, l: sorted(l),
    "slice": lambda _, l, a, b: l[int(a) : int(b)],
    "range": lambda _, *a: list(range(*[int(x) for x in a])),
    "max": lambda _, *a: max(a),
    "floor": lambda _, a: a // 1,
    "alltrue": lambda _, l: all(truthy(x) for x in l),
    "anytrue": lambda _, l: any(truthy(x) for x in l),
    "setunion": lambda _, *ls: list(dict.fromkeys(x for l in ls for x in l)),
    "setsubtract": lambda _, a, b: [x for x in a if x not in b],
    "regex": lambda _, p, s: re.search(p, s).group(0),
    "regexall": lambda _, p, s: re.findall(p, s),
    "tostring": lambda _, v: v if v is None else to_str(v),
    "tonumber": lambda _, v: _num(v),
    "toset": lambda _, v: list(dict.fromkeys(v)),
    "nonsensitive": lambda _, v: v,
    "base64encode": lambda _, s: base64.b64encode(s.encode()).decode(),
    "base64decode": lambda _, s: base64.b64decode(s).decode(),
    "urlencode": lambda _, s: __import__("urllib.parse").parse.quote(s, safe=""),
}
# Functions that look at their unknown arguments instead of turning unknown as a whole.
LENIENT = {"merge", "concat", "coalesce", "lookup", "yamlencode", "jsonencode", "templatefile", "tostring"}


# ---- Image discovery ----



def split_image(ref: str):
    """(registry, repository, tag, digest) of an image reference."""
    ref = ref.strip()
    digest = ""
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    name, tag = ref, ""
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = ref.rsplit(":", 1)
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, repo = first, rest
    else:
        registry, repo = "docker.io", name if "/" in name else f"library/{name}"
    return registry, repo, tag or ("" if digest else "latest"), digest


@dataclass
class Found:
    image: str
    tier: str
    module: str
    resource: str
    workload: str
    enabled: bool | None
    how: str  # rendered | values | terraform | reference | pipeline
    chain: list
    files: list
    origins: dict
    chart: Path | None = None
    only_with: str = ""  # found only with a root variable at a non-default value, e.g. spark_version=4


def _workload_images(doc):
    """(image, "Kind/name container") for every image: key in a rendered manifest."""
    kind = f"{doc.get('kind', '?')}/{(doc.get('metadata') or {}).get('name', '?')}"

    def walk(o, ctx):
        if isinstance(o, dict):
            name = o.get("name") if isinstance(o.get("name"), str) and "image" in o else ctx
            for k, v in o.items():
                if k == "image" and isinstance(v, str) and v.strip():
                    yield v.strip(), f"{kind} {name}" if name else kind
                else:
                    yield from walk(v, name)
        elif isinstance(o, list):
            for x in o:
                yield from walk(x, ctx)

    yield from walk(doc, None)


def _strings(o):
    if isinstance(o, str):
        yield o
    elif isinstance(o, dict):
        for v in o.values():
            yield from _strings(v)
    elif isinstance(o, list):
        for v in o:
            yield from _strings(v)


def _deep_merge(a, b):
    if isinstance(a, dict) and isinstance(b, dict):
        out = dict(a)
        for k, v in b.items():
            out[k] = _deep_merge(a.get(k), v) if k in a else v
        return out
    return b


def _values_images(values, path=""):
    """(image, tag or None, values path) for image-looking entries in chart values."""
    if isinstance(values, dict):
        repo = values.get("repository")
        if isinstance(repo, str) and repo and "://" not in repo and not repo.endswith(".git") and (
            "tag" in values or "image" in path.lower().rsplit(".", 1)[-1]
        ):
            reg = values.get("registry")
            ref = f"{reg}/{repo}" if isinstance(reg, str) and reg else repo
            tag = values.get("tag")
            yield ref, (str(tag) if tag not in (None, "") else None), path
        name = values.get("name")
        if path.lower().rsplit(".", 1)[-1].endswith("image") and isinstance(name, str) and "/" in name and (
            "tag" in values
        ):  # z2jh style: image: {name, tag}
            tag = values.get("tag")
            yield name, (str(tag) if tag not in (None, "") else None), path
        for k, v in values.items():
            p = f"{path}.{k}".lstrip(".")
            if k == "image" and isinstance(v, str) and ("/" in v or ":" in v):
                ref, _, tag = v.rpartition(":") if ":" in v.rsplit("/", 1)[-1] else (v, "", "")
                yield ref, tag or None, p
            else:
                yield from _values_images(v, p)
    elif isinstance(values, list):
        for i, v in enumerate(values):
            yield from _values_images(v, f"{path}[{i}]")


def _bare_registry(ref: str) -> bool:
    """A registry host on its own (values whose repository is filled in elsewhere)."""
    return "/" not in ref and ("." in ref or ":" in ref)


def _secret_text(doc):
    """A Secret's data, decoded: charts like z2jh keep their config (and images) there."""
    if doc.get("kind") != "Secret" or not isinstance(doc.get("data"), dict):
        return []
    out = []
    for v in doc["data"].values():
        try:
            out.append(base64.b64decode(str(v)).decode())
        except (ValueError, UnicodeDecodeError):
            pass
    return out


def _image_name(ref: str) -> str:
    ref = ref.split("@", 1)[0]
    return ref.rsplit(":", 1)[0] if ":" in ref.rsplit("/", 1)[-1] else ref


class Collector:
    def __init__(self, release_tag: str | None, roots, charts=(), built=(), registry_var="image_repo",
                 registries=()):
        """roots, charts (installed outside Terraform): [(tier, dir)]. built: images this
        pipeline builds. registries: ours, besides the roots' registry_var."""
        self.ev = Evaluator()
        self.release_tag = release_tag
        self.roots, self.charts, self.built = list(roots), list(charts), list(built)
        self.registry_var = registry_var
        self.explicit_registries = [r.rstrip("/") for r in registries]
        self.found: list[Found] = []
        self.registries: set[str] = set(self.explicit_registries)
        self.only_with = ""  # set while a root is walked with a variable at another allowed value
        self._rendered: dict = {}  # helm template output by its inputs

    def ours(self, image: str) -> bool:
        return any(image.startswith(r + "/") for r in self.registries)

    def add(self, image, tier, module, resource, workload, enabled, how, chain, files, chart=None):
        self.found.append(Found(image, tier, module, resource, workload, enabled, how, chain, files,
                                dict(self.ev.origins or {}), chart, self.only_with))

    # -- walk ----------------------------------------------------------------

    def run(self):
        roots = [Instance(self.ev, Module.load(path), {}, "", tier, True, [path.resolve()])
                 for tier, path in self.roots]
        # Every root's registry first: an image of ours named in config text is only
        # recognised once its registry is known, whichever root declares it.
        for root in roots:
            if self.registry_var in root.module.variables:
                repo = root.var(self.registry_var)
                if isinstance(repo, str) and repo != PLACEHOLDER:
                    self.registries.add(str(repo).rstrip("/"))
        for root in roots:
            self.walk(root)
        # A variable limited to a few values (`contains(["3", "4"], var.spark_version)`) can
        # deploy other images at another value: walk each, not enabled by default. Their
        # notes repeat the default walk's, so they are dropped.
        for (tier, path), root in zip(self.roots, roots):
            for name, choices in _choices(root.module).items():
                for value in choices:
                    if value == root.var(name):
                        continue
                    n, self.only_with = len(self.ev.warnings), f"{name}={value}"
                    self.walk(Instance(self.ev, root.module, {name: value}, "", tier, False, [path.resolve()]))
                    del self.ev.warnings[n:]
        self.only_with = ""
        for tier, chart in self.charts:
            self.ev.origins = {}
            self.helm(tier, "", f"helm install {chart.name}", chart.name, chart, [], [], "default", True, [], [])
            self.ev.origins = None
        if self.release_tag:
            reg = (self.explicit_registries or sorted(self.registries) or [None])[0]
            if self.built and reg is None:
                self.ev.warn("no registry known for the built images (set registry): recorded under docker.io")
                reg = "docker.io"
            for name in self.built:
                self.add(f"{reg}/{name}:{self.release_tag}", "built", "", "this pipeline", "", True,
                         "pipeline", [], [])
        self.ev.warnings.extend(w for w in PARSE_ERRORS if w not in self.ev.warnings)
        return self

    def walk(self, inst: Instance):
        for res in inst.module.resources:
            rtype, rname = res.labels[0], res.labels[1]
            if rtype != "helm_release" and not _may_hold_images(res):
                continue  # keycloak_role, random_password...: nothing to read
            for key, names, enabled in self.ev.instances(res, inst):
                scope = Scope(inst, names)
                addr = f"{rtype}.{rname}" + (f"[{json.dumps(key)}]" if key is not None else "")
                self.ev.files_used, self.ev.origins = [], {}
                try:
                    with self.ev.at(res.file, "resource argument"):
                        if rtype == "helm_release":
                            self.helm_release(inst, res, scope, addr, _and(inst.enabled, enabled))
                        else:
                            self.tf_images(inst, res, scope, addr, _and(inst.enabled, enabled))
                except Exception as e:  # noqa: BLE001 - one unreadable resource mustn't stop the rest
                    self.ev.warn(f"{inst.tier}:{inst.address}.{addr}: couldn't be read, its images are missing "
                                 f"({e.__class__.__name__}: {e})".replace(":.", ":"))
                finally:
                    self.ev.files_used, self.ev.origins = None, None
        for name in inst.module.calls:
            for _, child in inst.children(name):
                self.walk(child)

    def tf_images(self, inst, res, scope, addr, enabled):
        """Images set straight in a resource: kubernetes_* containers, manifests, config."""

        def walk_block(attrs, blocks):
            for k, node in attrs.items():
                if k in _IMAGE_ATTRS:
                    v = self.ev.safe_eval(node, scope)
                    if k == "image" and isinstance(v, str) and v:
                        yield v, "", "terraform"
                    elif isinstance(v, (dict, list)):
                        doc = v if isinstance(v, dict) else {"items": v}
                        for img, wl in _workload_images(doc):
                            yield img, wl, "terraform"
                        for ref in self._references(doc):
                            yield ref, "(config reference)", "reference"
            for b in blocks:
                yield from walk_block(b.attrs, b.blocks)

        for img, wl, how in walk_block(res.attrs, res.blocks):
            self.add(img, inst.tier, inst.address, addr, wl, enabled, how, inst.chain, list(self.ev.files_used))

    def _references(self, obj):
        """Image references from our registries inside config text (spark conf, env vars)."""
        if not self.registries:
            return
        pat = re.compile(
            r"(?<![\w./-])((?:" + "|".join(map(re.escape, sorted(self.registries))) +
            r")/[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*)"
        )
        for s in _strings(obj):
            for m in pat.finditer(s):
                yield m.group(1).rstrip(".")

    def helm_release(self, inst, res, scope, addr, enabled):
        a = res.attrs
        ev = self.ev
        where = f"{inst.tier}:{inst.address}.{addr}".replace(":.", ":")
        name = to_str(ev.safe_eval(a.get("name"), scope)) or res.labels[1]
        ns = to_str(ev.safe_eval(a.get("namespace"), scope)) or "default"
        chart = ev.safe_eval(a.get("chart"), scope)
        repo = ev.safe_eval(a.get("repository"), scope)
        if not isinstance(chart, str) or chart == PLACEHOLDER:
            ev.warn(f"{where}: chart path is unknown, skipped")
            return
        if isinstance(repo, str) and repo and not re.match(r"^(https?|oci)://", repo):
            chart_dir = Path(repo) / chart
        elif repo:
            ev.warn(f"{where}: remote chart {repo}/{chart} isn't rendered")
            return
        else:
            chart_dir = Path(chart)
        if not chart_dir.is_absolute():
            chart_dir = inst.module.path / chart_dir
        values = ev.safe_eval(a.get("values"), scope) if "values" in a else []
        if values is UNKNOWN:
            ev.warn(f"{where}: values couldn't be evaluated, rendered with the chart's defaults")
            values = []
        sets = []
        for attr in ("set", "set_sensitive"):
            v = ev.safe_eval(a.get(attr), scope) if attr in a else None
            if isinstance(v, list):
                sets.extend(x for x in v if isinstance(x, dict))
            for b in res.blocks:  # helm provider 2.x block syntax
                if b.type == attr:
                    sets.append({k: ev.safe_eval(n, scope) for k, n in b.attrs.items()})
        for st in sets:
            ev.note(st.get("value"))
        self.helm(inst.tier, inst.address, addr, name, chart_dir.resolve(), values or [], sets, ns, enabled,
                  inst.chain, list(ev.files_used))

    def helm(self, tier, module, addr, name, chart_dir, values, sets, ns, enabled, chain, files):
        where = f"{tier}:{module}.{addr}".replace(":.", ":")
        overrides = [_safe_yaml(v) for v in values if isinstance(v, str)]
        if len(overrides) < len(values):
            self.ev.warn(f"{where}: a values entry couldn't be evaluated, left out")
        proc = self.template(name, chart_dir, ns, [v for v in values if isinstance(v, str)], sets)
        if proc.returncode != 0 and any(PLACEHOLDER in v for v in values if isinstance(v, str)):
            # An apply-time value where the chart wants a bool or number: retry with the
            # chart's own default there.
            defaults = _load_yaml(chart_dir / "values.yaml")
            typed = [yaml.safe_dump(_typed_placeholders(o, defaults), sort_keys=False) for o in overrides]
            retry = self.template(name, chart_dir, ns, typed, sets)
            if retry.returncode == 0:
                proc = retry
        rendered: set[str] = set()
        text = ""
        if proc.returncode == 0:
            try:
                docs = [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]
            except yaml.YAMLError as e:
                docs = []
                self.ev.warn(f"{where}: rendered YAML didn't parse ({e.__class__.__name__})")
            text = proc.stdout + "\n".join(t for d in docs for t in _secret_text(d))
            for doc in docs:  # pod images first, so a ConfigMap doesn't claim them
                for img, wl in _workload_images(doc):
                    rendered.add(img)
                    self.add(img, tier, module, addr, wl, enabled, "rendered", chain, files, chart_dir)
            for doc in docs:
                kind = f"{doc.get('kind')}/{(doc.get('metadata') or {}).get('name')}"
                for ref in self._references([doc, _secret_text(doc)]):
                    if ref not in rendered:
                        rendered.add(ref)
                        self.add(ref, tier, module, addr, f"{kind} (config reference)", enabled, "reference",
                                 chain, files, chart_dir)
        else:
            err = (proc.stderr.strip().splitlines() or ["?"])[-1]
            self.ev.warn(f"{where}: helm template failed, images read from values only: {err}")
        # Images in the values that aren't rendered: those an operator or spawner starts at
        # runtime (ours, named in the rendered config), or all of them if helm failed. A
        # chart component no setting turns on (a test pod, a disabled sidecar) isn't listed.
        names = {_image_name(r) for r in rendered}
        for ref, tag, path in self._chart_value_images(chart_dir, overrides):
            if PLACEHOLDER in ref or "{{" in ref or "{{" in (tag or "") or _bare_registry(ref):
                continue
            if ref in names or any(n.endswith("/" + ref) for n in names):
                continue
            names.add(ref)
            runtime = self.ours(ref) and ref in text and (not tag or tag in text)
            if runtime or proc.returncode != 0:
                self.add(f"{ref}:{tag}" if tag else ref, tier, module, addr,
                         f"values: {path}" + (" (used at runtime)" if runtime else ""), enabled, "values",
                         chain, files, chart_dir)

    def template(self, name, chart_dir, ns, values, sets):
        key = json.dumps([name, str(chart_dir), ns, values, sets], default=str)
        if key not in self._rendered:
            self._rendered[key] = self._template(name, chart_dir, ns, values, sets)
        return self._rendered[key]

    @staticmethod
    def _template(name, chart_dir, ns, values, sets):
        with tempfile.TemporaryDirectory() as tmp:
            cmd = ["helm", "template", name, str(chart_dir), "--namespace", ns, "--skip-tests"]
            for i, v in enumerate(values):
                f = Path(tmp) / f"values-{i}.yaml"
                f.write_text(v)
                cmd += ["-f", str(f)]
            for st in sets:
                key, val = to_str(st.get("name")), to_str(st.get("value"))
                flag = "--set-string" if st.get("type") == "string" else "--set"
                cmd += [flag, f"{key}={val.replace(chr(92), chr(92) * 2).replace(',', chr(92) + ',')}"]
            return subprocess.run(cmd, capture_output=True, text=True)

    def _chart_value_images(self, chart_dir, overrides):
        merged = _load_yaml(chart_dir / "values.yaml")
        for o in overrides:
            merged = _deep_merge(merged, o)
        chart = _load_yaml(chart_dir / "Chart.yaml")
        app = chart.get("appVersion")
        for ref, tag, path in _values_images(merged):
            yield ref, tag or (str(app) if app else None), path
        for sub in sorted((chart_dir / "charts").glob("*/Chart.yaml")) if (chart_dir / "charts").is_dir() else []:
            meta = _load_yaml(sub)
            alias = next((d.get("alias") or d.get("name") for d in chart.get("dependencies") or []
                          if d.get("name") == meta.get("name")), meta.get("name"))
            sub_vals = _deep_merge(_load_yaml(sub.parent / "values.yaml"), merged.get(alias) or {})
            sub_app = meta.get("appVersion")
            for ref, tag, path in _values_images(sub_vals, alias):
                yield ref, tag or (str(sub_app) if sub_app else None), path


_CHOICES = re.compile(r'contains\(\s*\[([^\]]*)\]\s*,\s*var\.([A-Za-z0-9_-]+)\s*\)')


def _choices(module: Module) -> dict:
    """{variable: [allowed values]} for string variables validated by `contains([...], var.x)`."""
    out = {}
    for name, blk in module.variables.items():
        text = blk.file.read_text()
        start = text.find(f'variable "{name}"')
        if start < 0:
            continue
        end = text.find("\nvariable ", start + 1)
        for m in _CHOICES.finditer(text[start : end if end > 0 else None]):
            values = re.findall(r'"([^"\\]*)"', m.group(1))
            if m.group(2) == name and values and len(values) == m.group(1).count(",") + 1:
                out[name] = values
    return out


def _typed_placeholders(v, default):
    """Placeholders where the chart's default is a bool or number become that default."""
    if isinstance(v, dict):
        d = default if isinstance(default, dict) else {}
        return {k: _typed_placeholders(x, d.get(k)) for k, x in v.items()}
    if isinstance(v, list):
        return [_typed_placeholders(x, None) for x in v]
    if v == PLACEHOLDER and isinstance(default, (bool, int, float)):
        return default
    return v


_IMAGE_ATTRS = ("image", "manifest", "yaml_body", "data")


def _may_hold_images(blk: Block) -> bool:
    """Whether tf_images would look at anything in this resource."""
    return any(k in _IMAGE_ATTRS for k in blk.attrs) or any(_may_hold_images(b) for b in blk.blocks)


def _safe_yaml(text: str):
    try:
        v = yaml.safe_load(text)
    except yaml.YAMLError:
        return {}
    return v if isinstance(v, dict) else {}


def _load_yaml(p: Path):
    try:
        v = yaml.safe_load(p.read_text())
    except (OSError, yaml.YAMLError):
        return {}
    return v if isinstance(v, dict) else {}


# ---- Where the tag is set ----


def _rel(p: Path) -> str:
    p = Path(p)
    return str(p.relative_to(REPO)) if p.is_relative_to(REPO) else str(p)


class TagSource:
    """Where a tag is set: the literal Terraform passed down, else the first layer that has it.

    Values that travel through Terraform (variable defaults, module call arguments,
    locals) carry their origin to the chart, so those are exact. Tags written in a
    values file, a chart, or inside a larger string are found by searching the layers
    in precedence order: root module, child modules, values files, chart values,
    appVersion, chart templates.
    """

    GENERIC = {"nx1", "spark3", "spark", "latest", "release", "image", "images", "library"}

    def __init__(self):
        self._lines: dict = {}

    def lines(self, p: Path):
        if p not in self._lines:
            try:
                self._lines[p] = p.read_text().splitlines()
            except (OSError, UnicodeDecodeError):
                self._lines[p] = []
        return self._lines[p]

    def hints(self, repo):
        words = re.split(r"[-_/.]", repo.rsplit("/", 1)[-1].lower())
        return [w for w in words if len(w) >= 3 and w not in self.GENERIC]

    def score(self, p, line, hints):
        """Prefers a line whose own text or the few lines above it name the image."""
        lines = self.lines(p)
        window = " ".join(lines[max(0, line - 5) : line + 1]).lower()
        return sum(h in window for h in hints)

    @staticmethod
    def layer_of(file: Path, kind: str, chain: list) -> str:
        root = bool(chain) and file is not None and Path(file).parent == chain[0]
        if kind == "values file":
            return "module values file"
        return f"{'root' if root else 'module'} {kind}"

    def from_origins(self, f: Found, tag: str, hints):
        exact = f.origins.get(tag)
        if not exact:
            # A tag built around the value, e.g. "v${tag}": the longest value inside it.
            inside = [v for v in f.origins if len(v) >= 3 and re.search(r"\d", v) and v in tag]
            if not inside:
                return None
            exact = f.origins[max(inside, key=len)]
        file, line, kind = max(exact, key=lambda o: (self.score(o[0], o[1] - 1, hints) if o[0] else 0, -o[1]))
        if file is None:
            return None
        return self.layer_of(file, kind, f.chain), f"{_rel(file)}:{line}"

    def layers(self, f: Found):
        for i, d in enumerate(f.chain):
            for tf in sorted(d.glob("*.tf"), key=lambda p: (p.name != "variables.tf", p.name)):
                if tf.name == "variables.tf":
                    yield ("root" if i == 0 else "module") + " variable default", tf
                else:
                    yield ("root" if i == 0 else "module") + " code", tf
        for p in dict.fromkeys(f.files):
            yield "module values file", p
        if f.chart:
            yield "chart values.yaml", f.chart / "values.yaml"
            for sub in sorted((f.chart / "charts").glob("*/values.yaml")):
                yield "chart values.yaml", sub
            yield "chart appVersion", f.chart / "Chart.yaml"
            for sub in sorted((f.chart / "charts").glob("*/Chart.yaml")):
                yield "chart appVersion", sub
            for t in sorted(f.chart.rglob("*")):
                if t.is_file() and "templates" in t.relative_to(f.chart).parts:
                    yield "chart template", t

    @staticmethod
    def sets(line: str, tag: str, p: Path) -> bool:
        """Whether a line assigns the tag, not just mentions it (a comment, a description)."""
        t = re.escape(tag)
        bare = r"(?<![\w.-])" + t + r"(?![\w.-])"
        code = line.split("#", 1)[0] if not line.lstrip().startswith(("#", "//")) else ""
        if p.suffix == ".tf":
            return bool(re.search(r'"[^"]*' + bare + r'[^"]*"', code))
        if "templates" in p.parts:
            return bool(re.search(bare, line))
        return bool(re.search(r"(?::|^\s*-)\s*[\"']?[^#]*" + bare, code))

    def find(self, f: Found, image: str, repo: str, tag: str):
        if f.how == "pipeline":
            return "built by this pipeline", os.environ.get("GITHUB_WORKFLOW_REF", "").split("@", 1)[0]
        last = image.split("@", 1)[0].rsplit("/", 1)[-1]
        if ":" not in last:
            return "no tag (latest)", ""
        hints = self.hints(repo)
        hit = self.from_origins(f, tag, hints)
        if hit:
            return hit
        for layer, p in self.layers(f):
            lines = self.lines(p)
            hits = [i for i, l in enumerate(lines) if self.sets(l, tag, p)]
            if hits:
                best = max(hits, key=lambda i: (self.score(p, i, hints), -i))
                return layer, f"{_rel(p)}:{best + 1}"
        return "computed", ""


# ---- Rows, summary, upload ----


def rows(collector: Collector) -> list[dict]:
    """One row per distinct image, named as the Trivy scan table names them."""
    by_image: dict = {}
    for f in collector.found:
        if PLACEHOLDER in f.image:
            collector.ev.warn(f"{f.tier}:{f.module}.{f.resource}: image {f.image} depends on an apply-time value")
        elif "{{" not in f.image and ("/" in f.image or ":" in f.image):
            by_image.setdefault(f.image, []).append(f)
    src, out = TagSource(), []
    for image, found in by_image.items():
        enabled = [x.enabled for x in found]
        default = True if True in enabled else None if None in enabled else False
        # The tag's source is read from the usage that deploys it by default, if any.
        f = next((x for x in found if x.enabled is default), found[0])
        registry, name, tag, digest = split_image(image)
        layer, where = src.find(f, image, name, tag)
        used_by = list(dict.fromkeys(f"{x.tier}:{x.module}.{x.resource}".replace(":.", ":") for x in found))
        out.append({
            "registry": registry,
            "image_name": name,
            "image_tag": tag,
            "image_full": image,
            "image_digest": digest,
            "nexusone_built": collector.ours(image),
            "enabled_by_default": default,
            "only_with": "" if any(not x.only_with for x in found) else
                         ", ".join(dict.fromkeys(x.only_with for x in found)),
            "tag_source": layer,
            "tag_defined_in": where,
            "used_by": "; ".join(used_by[:10]) + (f"; +{len(used_by) - 10} more" if len(used_by) > 10 else ""),
        })
    out.sort(key=lambda r: (r["enabled_by_default"] is not True, r["image_name"], r["image_tag"]))
    return out


def summary(data: dict) -> str:
    images = data["images"]
    lines = [
        f"### Images in {data['release_tag'] or 'this checkout'}",
        "",
        f"{len(images)} images, {sum(r['enabled_by_default'] is True for r in images)} deployed with the defaults.",
        "",
        "| Image | Tag | Default | NexusOne | Tag set in |",
        "|---|---|---|---|---|",
    ]
    for r in images:
        default = {True: "yes", None: "maybe", False: "no"}[r["enabled_by_default"]]
        if r["only_with"]:
            default += f" (with {r['only_with']})"
        where = f"{r['tag_source']}: `{r['tag_defined_in']}`" if r["tag_defined_in"] else r["tag_source"]
        name = r["image_name"] if r["nexusone_built"] else f"{r['registry']}/{r['image_name']}"
        lines.append(f"| `{name}` | `{r['image_tag']}` | {default} | {'yes' if r['nexusone_built'] else ''} "
                     f"| {where} |")
    if data["warnings"]:
        lines += ["", "<details><summary>Notes</summary>", ""] + [f"- {w}" for w in data["warnings"]] + [
            "", "</details>"]
    return "\n".join(lines) + "\n"


# One row per image per release; joins the Trivy scan table on (image_name, image_tag).
COLUMNS = [("release_tag", "VARCHAR"), ("image_name", "VARCHAR"), ("image_tag", "VARCHAR")]


def _lit(v):
    return "'" + str(v).replace("'", "''") + "'"


def upload(path: Path, channels=()) -> int:
    """Replaces the release's rows: a moved tag or a re-run doesn't add a second set."""
    data = json.loads(path.read_text())
    if channels and data.get("channel") not in channels:
        print(f"{data['release_tag']} is a {data.get('channel') or 'no'}-channel tag; nothing uploaded "
              f"(uploading {', '.join(channels)})")
        return 0
    missing = [v for v in ("TRINO_HOST", "TRINO_USER", "TRINO_PASSWORD", "TRINO_CATALOG", "TRINO_SCHEMA",
                           "TRINO_RELEASE_TABLE") if not os.environ.get(v)]
    if missing:
        print(f"::warning::{', '.join(missing)} not set; release images not uploaded to Trino")
        return 0
    from trino.auth import BasicAuthentication
    from trino.dbapi import connect

    host = os.environ["TRINO_HOST"]
    h, port = (host.rsplit(":", 1)[0], int(host.rsplit(":", 1)[1])) if ":" in host else (host, 443)
    catalog, schema, table = (os.environ[k] for k in ("TRINO_CATALOG", "TRINO_SCHEMA", "TRINO_RELEASE_TABLE"))
    user = os.environ["TRINO_USER"]
    conn = connect(host=h, port=port, http_scheme="https", user=user,
                   auth=BasicAuthentication(user, os.environ["TRINO_PASSWORD"]), catalog=catalog, schema=schema)
    cur = conn.cursor()
    fq = f'"{catalog}"."{schema}"."{table}"'
    cur.execute(f"CREATE TABLE IF NOT EXISTS {fq} (" + ", ".join(f"{c} {t}" for c, t in COLUMNS) + ")")
    cur.fetchall()
    release = data["release_tag"]
    try:
        cur.execute(f"DELETE FROM {fq} WHERE release_tag = {_lit(release)}")
        cur.fetchall()
    except Exception as e:  # noqa: BLE001 - the connector may not support DELETE
        print(f"::warning::Couldn't replace earlier rows for {release} ({e.__class__.__name__}); "
              "inserting anyway, so a re-run duplicates them (SELECT DISTINCT)")
    images = sorted({(r["image_name"], r["image_tag"]) for r in data["images"]})
    for i in range(0, len(images), 200):
        values = ", ".join(f"({_lit(release)}, {_lit(n)}, {_lit(t)})" for n, t in images[i : i + 200])
        cur.execute(f"INSERT INTO {fq} ({', '.join(c for c, _ in COLUMNS)}) VALUES {values}")
        cur.fetchall()
    print(f"Inserted {len(images)} rows into {catalog}.{schema}.{table}")
    return 0


SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(-((0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?$"
)
RELEASE_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.(0|[1-9][0-9]*))?$")
RELEASE_LIKE_RE = re.compile(r"^v?[0-9]+(\.[0-9]+)*$")


def classify(tag: str) -> str:
    """release (X.Y.Z, X.Y.Z-rc.N, optional v), dev (other SemVer), error (looks like
    a release but isn't SemVer, e.g. 1.17) or skip; as chart-oci.sh classify."""
    version = tag[1:] if tag.startswith("v") else tag
    if RELEASE_RE.match(version):
        return "release"
    if SEMVER_RE.match(version):
        return "dev"
    return "error" if RELEASE_LIKE_RE.match(tag) else "skip"


def _tier_dirs(specs, flag):
    out = []
    for spec in specs:
        tier, sep, path = spec.partition("=")
        if not sep or not tier or not path:
            raise SystemExit(f"{flag} wants TIER=DIR, got {spec!r}")
        d = (REPO / path).resolve()
        if not d.is_dir():
            raise SystemExit(f"{flag} {spec}: {d} isn't a directory")
        out.append((tier, d))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="list the release's images as JSON")
    c.add_argument("--root", action="append", default=[], metavar="TIER=DIR",
                   help="a Terraform root module; TIER prefixes its used_by entries (repeatable)")
    c.add_argument("--chart", action="append", default=[], metavar="TIER=DIR",
                   help="a local chart installed outside Terraform (repeatable)")
    c.add_argument("--built-image", action="append", default=[], metavar="NAME",
                   help="an image this pipeline builds, recorded at --release-tag (repeatable)")
    c.add_argument("--registry-var", default="image_repo",
                   help="root variable naming the registry the repo's own images are in")
    c.add_argument("--registry", action="append", default=[], help="another registry that counts as ours")
    c.add_argument("--repo", type=Path, default=Path.cwd(), help="the repo to read (default: .)")
    c.add_argument("--release-tag", default=os.environ.get("TAG"))
    c.add_argument("--channel", default="auto",
                   help="release, dev, error or skip; auto classifies --release-tag")
    c.add_argument("--out", type=Path)
    c.add_argument("--summary", type=Path, help="append a markdown table here (e.g. $GITHUB_STEP_SUMMARY)")
    u = sub.add_parser("upload", help="insert collected images into Trino")
    u.add_argument("file", type=Path)
    u.add_argument("--channel", action="append", default=[], dest="channels",
                   help="upload only tags of this channel (repeatable; default: any)")
    args = ap.parse_args(argv)

    if args.cmd == "upload":
        return upload(args.file, args.channels)

    global REPO
    REPO = args.repo.resolve()
    roots = _tier_dirs(args.root, "--root")
    if not roots and not args.chart:
        raise SystemExit("nothing to read: give at least one --root or --chart")
    collector = Collector(args.release_tag, roots, _tier_dirs(args.chart, "--chart"), args.built_image,
                          args.registry_var, args.registry).run()
    channel = args.channel
    if channel == "auto":
        channel = classify(args.release_tag) if args.release_tag else ""
    data = {
        "release_tag": args.release_tag or "",
        "channel": channel,
        "collected_at": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(),
        "images": rows(collector),
        "warnings": collector.ev.warnings,
    }
    text = json.dumps(data, indent=2)
    if args.out:
        args.out.write_text(text + "\n")
    else:
        print(text)
    if args.summary:
        with args.summary.open("a") as fh:
            fh.write(summary(data))
    for w in collector.ev.warnings:
        print(f"note: {w}", file=sys.stderr)
    print(f"{len(data['images'])} images", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
