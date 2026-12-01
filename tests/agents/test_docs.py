"""The README and the release notes carry the design note's Known limits verbatim."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _known_limits() -> list[str]:
    note = (ROOT / "docs/design/agent-surface.md").read_text()
    body = note.split("## Known limits\n", 1)[1].split("\n## Derived during implementation", 1)[0]
    return [line.strip() for line in body.splitlines() if line.strip()]


@pytest.mark.parametrize("name", ["README.md", "CHANGELOG.md"])
def test_known_limits_are_verbatim(name):
    lines = [line.strip() for line in (ROOT / name).read_text().splitlines()]
    position = 0
    for wanted in _known_limits():
        assert wanted in lines[position:], f"{name} is missing or reorders: {wanted[:60]}"
        position = lines.index(wanted, position) + 1


def test_registry_only_sentence_is_in_the_readme():
    readme = " ".join((ROOT / "README.md").read_text().split())
    assert "Vigil lists only agents in its registry. An AI app that is not in the registry is not shown." in readme
