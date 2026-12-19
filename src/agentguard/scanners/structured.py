"""Bounded structured inputs with source marks. No constructors for YAML data."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import yaml
from yaml import events

Key = tuple[str | int, ...]
MAX_NODES = 20_000
MAX_DEPTH = 48
MAX_CHARS = 524_288


class InvalidData(ValueError):
    """Untrusted input was malformed, unsupported, or over a structural limit."""


@dataclass(slots=True, repr=False)
class Parsed:
    data: dict[str, Any]
    marks: dict[Key, int] = field(default_factory=dict)

    def line(self, *key: str | int) -> int:
        while key:
            if key in self.marks:
                return self.marks[key]
            key = key[:-1]
        return 1


def _record(marks: dict[Key, int], key: Key, line: int) -> None:
    if len(key) > MAX_DEPTH or len(marks) >= MAX_NODES:
        raise InvalidData
    marks[key] = line


def _yaml(text: str, marks: dict[Key, int]) -> Any:
    # Parse scalar spelling literally, including the Actions trigger key "on".
    # Building from events avoids YAML object constructors and alias expansion.
    stream = iter(yaml.parse(text, Loader=yaml.SafeLoader))

    def read(event: events.Event, path: Key) -> Any:
        if not isinstance(event, (events.ScalarEvent, events.CollectionStartEvent)):
            raise InvalidData
        if event.anchor or event.tag or event.start_mark is None:
            raise InvalidData
        _record(marks, path, event.start_mark.line + 1)
        if isinstance(event, events.ScalarEvent):
            return event.value
        if isinstance(event, events.MappingStartEvent):
            obj: dict[str, Any] = {}
            while not isinstance(key := next(stream), events.MappingEndEvent):
                if (
                    not isinstance(key, events.ScalarEvent)
                    or key.tag
                    or key.anchor
                    or key.value == "<<"
                    or key.value in obj
                    or key.start_mark is None
                ):
                    raise InvalidData
                child = (*path, key.value)
                obj[key.value] = read(next(stream), child)
                marks[child] = key.start_mark.line + 1
            return obj
        items: list[Any] = []
        while not isinstance(item := next(stream), events.SequenceEndEvent):
            items.append(read(item, (*path, len(items))))
        return items

    if not isinstance(next(stream), events.StreamStartEvent) or not isinstance(
        next(stream), events.DocumentStartEvent
    ):
        raise InvalidData
    value = read(next(stream), ())
    if not isinstance(next(stream), events.DocumentEndEvent) or not isinstance(
        next(stream), events.StreamEndEvent
    ):
        raise InvalidData
    return value


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise InvalidData
    return result


def _invalid_constant(value: str) -> None:
    raise InvalidData


_JSON_TOKEN = re.compile(r'"(?:[^"\\]++|\\.)*+"|[\[{]|[^\s,:\[\]{}"]+')


def _tokens(text: str) -> Iterator[int]:
    start, line = 0, 1
    for match in _JSON_TOKEN.finditer(text):
        line += text.count("\n", start, match.start())
        start = match.end()
        yield line


def _json(text: str, marks: dict[Key, int]) -> Any:
    data = json.loads(text, object_pairs_hook=_object, parse_constant=_invalid_constant)
    tokens = _tokens(text)

    def visit(obj: Any, path: Key, key_line: int | None = None) -> None:
        value_line = next(tokens)
        _record(marks, path, key_line or value_line)
        if isinstance(obj, dict):
            for key, value in obj.items():
                visit(value, (*path, key), next(tokens))
        elif isinstance(obj, list):
            for index, value in enumerate(obj):
                visit(value, (*path, index))

    visit(data, ())
    return data


_TOML_NAME = re.compile(r"""'(?:[^']*)'|"(?:[^"\\]++|\\.)*+"|[a-zA-Z0-9_-]+""")


def _toml(text: str, marks: dict[Key, int]) -> dict[str, Any]:
    # tomllib validates the whole document. Locate ordinary dotted keys and tables
    # independently. Inline subfields fall back to the nearest marked parent.
    data = tomllib.loads(text)
    table: Key = ()
    for index, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        section = line.startswith("[")
        if not section and "=" not in line:
            continue
        raw = line.lstrip("[").partition("]")[0] if section else line.partition("=")[0]
        names = tuple(part.strip("'\"") for part in _TOML_NAME.findall(raw))
        if section:
            table = names
        _record(marks, table if section else table + names, index)
    return data


def parse(text: str, suffix: str) -> Parsed:
    """Return a single top-level mapping without copying parser errors to output."""
    if len(text) > MAX_CHARS:
        raise InvalidData
    marks: dict[Key, int] = {}
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    try:
        if suffix == ".json":
            data = _json(normalized, marks)
        elif suffix == ".toml":
            data = _toml(normalized, marks)
        elif suffix in (".yml", ".yaml"):
            data = _yaml(normalized, marks)
        else:
            raise InvalidData
        if not isinstance(data, dict):
            raise InvalidData
        return Parsed(data, marks)
    except (ValueError, OverflowError, RecursionError, StopIteration, yaml.YAMLError) as exc:
        raise InvalidData from exc
