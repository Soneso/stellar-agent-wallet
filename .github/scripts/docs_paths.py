"""The documentation path rule of classify-docs-only.py."""


def is_docs_only_path(path):
    """Whether one repository-relative path qualifies for docs-only CI."""
    if path == ".github/PULL_REQUEST_TEMPLATE.md":
        return True
    if not path.endswith(".md"):
        return False
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    if len(parts) == 1:
        return True
    if parts[0] == "docs":
        return True
    if parts[0] == "changelog.d":
        return len(parts) == 2
    return parts[:2] == ["skills", "stellar-agent-wallet"] and len(parts) > 2
