"""Agent surface: one view per AI agent on this machine.

Design: ``docs/design/agent-surface.md``. Nothing in this package
persists data; every view is computed on read from existing tables and
live, read-only probes.
"""

from __future__ import annotations
