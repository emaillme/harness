"""Progressive-disclosure skills frontmatter parser and index builder."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SkillMeta:
    """Compact metadata for a markdown skill stored under ``skills/*.md``."""

    name: str
    description: str
    path: str


def parse_skill_frontmatter(path: str, content: str) -> SkillMeta:
    """Extract ``name`` and ``description`` from YAML-like ``---`` frontmatter.

    Falls back to the filename and first non-empty line if frontmatter is omitted.
    """
    text = (content or "").replace("\r\n", "\n").replace("\r", "\n")
    default_name = path.rsplit("/", 1)[-1].removesuffix(".md").strip() or "skill"
    name = default_name
    description = ""

    lines = text.split("\n")
    if lines and lines[0].strip() == "---":
        end_idx = -1
        for idx in range(1, min(len(lines), 40)):
            if lines[idx].strip() == "---":
                end_idx = idx
                break
        if end_idx > 0:
            for raw in lines[1:end_idx]:
                if ":" not in raw:
                    continue
                key, val = raw.split(":", 1)
                key = key.strip().lower()
                val = val.strip().strip('"').strip("'")
                if key == "name" and val:
                    name = val[:64]
                elif key == "description" and val:
                    description = val[:200]

    if not description:
        for line in lines:
            stripped = line.strip().lstrip("#").strip()
            if stripped and stripped != "---":
                description = stripped[:200]
                break

    return SkillMeta(name=name, description=description or "User skill", path=path)


def build_skills_index(skills: list[SkillMeta]) -> str:
    """Format a compact, deterministically sorted skills table for Layer 1 context."""
    if not skills:
        return ""
    ordered = sorted(skills, key=lambda s: (s.name.lower(), s.path))
    lines = ["Available workspace skills (call ws_read(path) only when relevant):"]
    for item in ordered:
        lines.append(f"- {item.name} ({item.path}): {item.description}")
    return "\n".join(lines)


def promote_learning_to_workspace(
    workspace: Any,
    *,
    text: str,
    scope: str = "general",
    skill_name: str = "",
) -> str:
    """Promote an owner-approved learning into ``PROFILE.md`` or ``skills/<skill>.md``.

    Always writes with ``caller="owner"`` so untrusted inbound agents cannot
    invoke this path directly. Returns the relative workspace path written.
    """
    from emaillme_harness.workspace import MAX_PROFILE_BYTES, PROFILE_PATH

    clean_text = (text or "").strip()
    if not clean_text:
        return ""

    if scope == "connection" and (skill_name or "").strip():
        slug = (
            "".join(c for c in skill_name.strip().lower() if c.isalnum() or c in "-_")[:48]
            or "connector"
        )
        rel_path = f"skills/{slug}.md"
        existing = workspace.read_text(rel_path) or ""
        if not existing.strip():
            header = (
                f"---\n"
                f"name: {slug}\n"
                f"description: Owner-approved playbook for {slug} actions.\n"
                f"---\n\n"
            )
            merged = f"{header}- {clean_text}\n"
        else:
            merged = f"{existing.rstrip()}\n- {clean_text}\n"
        workspace.write_text(rel_path, merged, caller="owner")
        return rel_path

    existing_profile = workspace.read_text(PROFILE_PATH) or ""
    if not existing_profile.strip():
        merged = f"# Account Profile\n\n- {clean_text}\n"
    else:
        merged = f"{existing_profile.rstrip()}\n- {clean_text}\n"
    if len(merged.encode()) > MAX_PROFILE_BYTES:
        merged = merged.encode()[:MAX_PROFILE_BYTES].decode("utf-8", errors="ignore").rstrip() + "\n"
    workspace.write_text(PROFILE_PATH, merged, caller="owner")
    return PROFILE_PATH
