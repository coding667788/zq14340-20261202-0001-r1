"""Package entry points."""

from __future__ import annotations

from .engine import Engine, Report
from .errors import InputError
from .model import Document, load_document, parse_document

__all__ = [
    "Document",
    "Engine",
    "InputError",
    "Report",
    "load_document",
    "parse_document",
    "review",
    "review_file",
]


def review(raw: dict) -> Report:
    """Parse ``raw`` and run the replay; raises :class:`InputError` on bad input."""
    return Engine(parse_document(raw)).run()


def review_file(path: str) -> Report:
    return Engine(load_document(path)).run()
