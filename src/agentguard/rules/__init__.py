"""An explicit registry of reviewed, bundled detectors. No discovery from the scan root."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping
from types import MappingProxyType

from agentguard.engine.models import Document, Match, Rule

Detector = Callable[[Document], Iterator[Match]]


class Registry:
    def __init__(self) -> None:
        self._catalog: dict[str, Rule] = {}
        self._packs: list[tuple[frozenset[str], Detector]] = []

    def register(self, rules: tuple[Rule, ...], detector: Detector) -> None:
        ids = frozenset(rule.id for rule in rules)
        if (
            not ids
            or len(ids) != len(rules)
            or ids.intersection(self._catalog)
            or any(not re.fullmatch(r"AG-[A-Z]{2,3}-[0-9]{3}", rid) for rid in ids)
        ):
            raise ValueError("Invalid or duplicate rule ID")
        self._catalog.update((rule.id, rule) for rule in rules)
        self._packs.append((ids, detector))

    @property
    def catalog(self) -> Mapping[str, Rule]:
        return MappingProxyType(self._catalog)

    def detect(self, doc: Document, active: frozenset[str]) -> Iterator[Match]:
        for ids, detector in self._packs:
            if ids.isdisjoint(active):
                continue
            for match in detector(doc):
                if match.rule_id not in ids or match.line < 1:
                    raise ValueError("Detector violated its registered contract")
                if match.rule_id in active:
                    yield match
