"""Error types shared by the review toolkit."""

from __future__ import annotations


class InputError(ValueError):
    """Raised when the hand-written input document is not well formed.

    All detected problems are carried together so a reviewer can fix the whole
    document in one pass instead of one field at a time.
    """

    def __init__(self, problems: list[str]):
        self.problems = list(problems)
        super().__init__("\n".join(self.problems))

    def __str__(self) -> str:  # pragma: no cover - trivial
        return "输入校验失败:\n" + "\n".join(f"  - {p}" for p in self.problems)
