#!/usr/bin/env python3
"""Obsidian + OpenViking Read-Only Dashboard Exporter (Phase 1, v1.0).

Walks the OpenViking ``viking://`` tree strictly read-only over the HTTP MCP
endpoint (``localhost:1933/mcp``), generates one Markdown note per L2 file
with YAML frontmatter, L0/L1/L2 sections, and ``[[wikilinks]]``, and builds
the six dashboard pages under ``00_Dashboard/``.

Invariants enforced:
  - READ-ONLY: Only read-only MCP tools are allowlisted. No write-back,
    ingest, import, or OpenViking mutation path exists.
  - NO CREDENTIALS: Never reads/prints/logs secret values; sanitizes
    credential-like strings before writing any vault file (V5).
  - NEVER TOUCHES .obsidian/: Preserves Obsidian's own vault config intact.
  - FAILURE INTACTNESS (V6/V7): Stages every export in a temporary directory
    and reconciles into the target vault ONLY after all reads succeed. A
    failed run leaves the target vault byte-identical and writes FAILED to
    the run log without advancing Home's export stamp.
  - FULL IDEMPOTENT REGENERATION: Rewrites generated files each run and
    removes notes whose source URI no longer exists (logging each removal).

Usage:
    python scripts/obsidian_exporter.py
    python scripts/obsidian_exporter.py --vault-dir C:\\path\\to\\scratch-vault
"""

from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Constants & Roster
# ---------------------------------------------------------------------------

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent

DEFAULT_SETTINGS_PATH = Path(r"C:\Users\Mike\.claude\settings.json")
DEFAULT_ENDPOINT_URL = "http://localhost:1933/mcp"
DEFAULT_VAULT_DIR = REPO_ROOT / "scratch" / "viking-vault-test"
DEFAULT_RUN_LOG_PATH = REPO_ROOT / "logs" / "obsidian_exporter_runs.jsonl"
DEFAULT_STATE_PATH = REPO_ROOT / "logs" / "obsidian_exporter_state.json"

GENERATED_HEADER = (
    "> GENERATED \u2014 DO NOT EDIT. Regenerated from OpenViking on each export; "
    "edits are overwritten."
)

# Strict read-only allowlist (V4 invariant). Any call outside this set aborts.
ALLOWED_READ_ONLY_TOOLS = frozenset({
    "health",
    "list_users",
    "list_groups",
    "list",
    "tree",
    "read",
    "glob",
    "find",
    "grep",
})

# Fixed roster mapping from Dispatch Brief §2.2
ROSTER: List[Dict[str, str]] = [
    {"id": "kevin-cfb", "name": "Kevin", "role": "CFB"},
    {"id": "dwight-nfl", "name": "Dwight", "role": "NFL"},
    {"id": "creed-mcbb", "name": "Creed", "role": "MCBB"},
    {"id": "stanley-pga", "name": "Stanley", "role": "PGA / fresh-context verifier"},
    {"id": "pam-mlb", "name": "Pam", "role": "MLB"},
    {"id": "angela-wnba", "name": "Angela", "role": "WNBA"},
    {"id": "toby-mcbaseball", "name": "Toby", "role": "McBaseBall"},
    {"id": "jim-verifier", "name": "Jim", "role": "Read-only verifier"},
    {"id": "god", "name": "GOD", "role": "Orchestrator / shared decisions"},
]
ROSTER_BY_ID: Dict[str, Dict[str, str]] = {r["id"]: r for r in ROSTER}

# Sub-namespaces to never export (sensitive user config snapshots, V5)
EXCLUDED_SUBTREES = frozenset({"privacy"})

# Placeholder text OpenViking emits when L0/L1 has not been generated
UNGENERATED_MARKERS = (
    "[directory overview is not generated]",
    "[directory abstract is not generated]",
    "(no abstract)",
)

# Secret / credential redaction patterns (V5 — zero credential-like hits)
SECRET_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "discord_webhook",
        re.compile(
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_.-]+"
        ),
        "https://discord.com/api/webhooks/[REDACTED_WEBHOOK]",
    ),
    (
        "openai_anthropic_key",
        re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "[REDACTED_GOOGLE_API_KEY]",
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "[REDACTED_SLACK_TOKEN]",
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "bearer_or_jwt",
        re.compile(
            r"\b(Bearer\s+)(?:eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|[A-Za-z0-9_.-]{24,})",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        "jwt_bare",
        re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "header_or_kv_secret",
        re.compile(
            r"""((?:X-API-Key|api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|bot[_-]?token|auth[_-]?token|password|passwd|webhook[_-]?url)\s*["']?\s*[:=]\s*["']?)([A-Za-z0-9_./+:@-]{16,})(["']?)""",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_SECRET]\3",
    ),
]


# ---------------------------------------------------------------------------
# Helpers: Config, Sanitization, Parsing, Path Safety
# ---------------------------------------------------------------------------

def load_openviking_config(
    settings_path: Path = DEFAULT_SETTINGS_PATH,
    url_override: Optional[str] = None,
) -> Tuple[str, Dict[str, str]]:
    """Load OpenViking HTTP MCP URL and auth headers from Claude settings or env.

    Never returns or logs credentials to stdout; caller keeps headers private.
    """
    url = url_override or os.environ.get("OPENVIKING_URL")
    headers: Dict[str, str] = {}

    if settings_path.exists():
        cfg = json.loads(settings_path.read_text(encoding="utf-8"))
        ov = cfg.get("mcpServers", {}).get("openviking", {})
        if not url and ov.get("url"):
            url = ov["url"]
        if isinstance(ov.get("headers"), dict):
            headers.update({str(k): str(v) for k, v in ov["headers"].items()})

    if os.environ.get("OPENVIKING_API_KEY"):
        headers["X-API-Key"] = os.environ["OPENVIKING_API_KEY"]
    if os.environ.get("OPENVIKING_ACCOUNT"):
        headers["X-OpenViking-Account"] = os.environ["OPENVIKING_ACCOUNT"]

    return (url or DEFAULT_ENDPOINT_URL), headers


def sanitize_secrets(text: str, extra_secrets: Sequence[str] = ()) -> Tuple[str, int]:
    """Redact credential-like strings from text before writing to vault (V5)."""
    if not text:
        return text, 0
    redactions = 0
    out = text
    for secret_val in extra_secrets:
        if secret_val and len(secret_val) >= 8 and secret_val in out:
            count = out.count(secret_val)
            out = out.replace(secret_val, "[REDACTED_SECRET]")
            redactions += count
    for _name, pattern, repl in SECRET_PATTERNS:
        out, n = pattern.subn(repl, out)
        redactions += n
    return out, redactions


def strip_frontmatter(md_text: str) -> Tuple[Dict[str, str], str]:
    """Strip leading YAML frontmatter from OpenViking .abstract.md/.overview.md."""
    if not md_text:
        return {}, ""
    s = md_text.lstrip("\ufeff")
    if not s.startswith("---"):
        return {}, s.strip()
    lines = s.splitlines()
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, s.strip()
    meta: Dict[str, str] = {}
    for line in lines[1:end_idx]:
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip().strip('"').strip("'")
    body = "\n".join(lines[end_idx + 1 :]).strip()
    return meta, body


def is_meaningful_summary(text: str) -> bool:
    """Return True if L0/L1 text is non-empty and not OpenViking's placeholder."""
    if not text or not text.strip():
        return False
    low = text.strip().lower()
    # Strip leading single markdown heading line (e.g., "# dirname\n\n[Directory overview...]")
    body_lines = [ln.strip() for ln in low.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not body_lines:
        return False
    joined = " ".join(body_lines)
    for marker in UNGENERATED_MARKERS:
        if joined == marker or marker in joined and len(joined) <= len(marker) + 12:
            return False
    return True


def clean_single_line(text: str, max_len: int = 220) -> str:
    """Collapse text to a clean single line for YAML l0 or Markdown tables."""
    if not text:
        return ""
    s = re.sub(r"\s+", " ", text).strip()
    if len(s) > max_len:
        s = s[: max_len - 3].rstrip() + "..."
    return s


def yaml_quote(value: str) -> str:
    """Safely double-quote a YAML scalar string."""
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", " ")
        .replace("\n", " ")
    )
    return f'"{escaped}"'


def md_table_escape(value: str) -> str:
    """Escape pipes and newlines for Markdown table cells."""
    return clean_single_line(value, max_len=160).replace("|", "\\|")


def sanitize_path_segment(seg: str, max_len: int = 48) -> str:
    """Make a single path segment Windows-safe and MAX_PATH-friendly."""
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", seg).strip().strip(".")
    if not cleaned:
        cleaned = "item"
    reserved = {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
    if cleaned.upper() in reserved:
        cleaned = f"_{cleaned}"
    if len(cleaned) > max_len:
        # Preserve extension if present
        p = Path(cleaned)
        ext = p.suffix if len(p.suffix) <= 8 else ""
        stem = cleaned[: len(cleaned) - len(ext)] if ext else cleaned
        short_h = hashlib.sha1(seg.encode("utf-8")).hexdigest()[:6]
        keep = max(8, max_len - len(ext) - 7)
        cleaned = f"{stem[:keep]}_{short_h}{ext}"
    return cleaned


def enforce_max_rel_path(rel_path: Path, uri: str, max_rel_len: int = 165) -> Path:
    """Ensure vault-relative path stays safely under Windows MAX_PATH (260 chars)."""
    if len(rel_path.as_posix()) <= max_rel_len:
        return rel_path
    parts = list(rel_path.parts)
    if len(parts) <= 3:
        return rel_path
    # Preserve top 3 semantic folders (e.g. agents/god/resources) + group by parent dir hash
    head = parts[:3]
    fname = sanitize_path_segment(parts[-1], max_len=48)
    parent_h = hashlib.sha1(uri_parent_dir(uri).encode("utf-8")).hexdigest()[:8]
    mid_label = sanitize_path_segment(parts[3], max_len=36) if len(parts) > 4 else "sub"
    return Path(*head, f"{mid_label}_{parent_h}", fname)


def uri_parent_dir(uri: str) -> str:
    """Return parent directory URI ending with '/'."""
    stripped = uri.rstrip("/")
    if "/" not in stripped[len("viking://") :]:
        return "viking://"
    return stripped.rsplit("/", 1)[0] + "/"


def extract_embedded_timestamp(uri: str, content: str) -> Optional[str]:
    """Extract an ISO-8601 UTC/offset timestamp from file content or session URI if present."""
    # Check explicit timestamp lines near top of content
    head = content[:1500] if content else ""
    m = re.search(
        r"(?:Timestamp|Updated|Date|created_at|updated_at)\s*:\s*['\"]?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)",
        head,
        re.IGNORECASE,
    )
    if m:
        return m.group(1).replace(" ", "T")
    # Check session folder pattern YYYYMMDD-HHMMSS-...
    sm = re.search(r"/(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})-", uri)
    if sm:
        y, mo, d, hh, mm, ss = sm.groups()
        return f"{y}-{mo}-{d}T{hh}:{mm}:{ss}Z"
    # Check bare YYYY-MM-DD date in content head
    dm = re.search(r"(?:Date|Updated|Timestamp)\s*:\s*['\"]?(\d{4}-\d{2}-\d{2})\b", head, re.IGNORECASE)
    if dm:
        return dm.group(1)
    return None


def parse_iso_dt(ts: str) -> Optional[datetime.datetime]:
    """Parse ISO date/datetime string into timezone-aware UTC datetime."""
    if not ts or ts == "unknown":
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Read-Only OpenViking HTTP MCP Client
# ---------------------------------------------------------------------------

class OpenVikingError(RuntimeError):
    """Raised on any OpenViking MCP transport, protocol, or server error."""


class OpenVikingMcpClient:
    """Strictly read-only JSON-RPC 2.0 client over HTTP for OpenViking MCP."""

    def __init__(
        self,
        url: str,
        headers: Dict[str, str],
        timeout: int = 30,
    ):
        self.url = url
        # Avoid Windows IPv6 ::1 -> 127.0.0.1 ~2s fallback penalty on localhost
        self._connect_url = re.sub(r"^(https?://)localhost(?=[:/]|$)", r"\g<1>127.0.0.1", url)
        self._base_headers = dict(headers)
        self.timeout = timeout
        self._req_id = 0

    def secret_values(self) -> List[str]:
        """Return configured secret header values for outbound redaction (never logged)."""
        vals = []
        for k, v in self._base_headers.items():
            if k.lower() in ("x-api-key", "authorization") and v:
                vals.append(v)
        return vals

    def _next_id(self) -> int:
        self._req_id += 1
        return self._req_id

    def _post_rpc(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        user_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        req_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self._base_headers,
        }
        if user_override is not None:
            req_headers["X-OpenViking-User"] = user_override

        payload: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": method,
        }
        if params is not None:
            payload["params"] = params

        req = urllib.request.Request(
            self._connect_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=req_headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                ctype = resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise OpenVikingError(f"HTTP {exc.code} from {self.url}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise OpenVikingError(f"Connection error to {self.url}: {exc.reason}") from exc
        except OSError as exc:
            raise OpenVikingError(f"Network error to {self.url}: {exc}") from exc

        if "text/event-stream" in ctype:
            events = [ln[6:] for ln in raw.splitlines() if ln.startswith("data: ")]
            if not events:
                raise OpenVikingError(f"Empty SSE response from {self.url}")
            raw_json = events[-1]
        else:
            raw_json = raw

        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise OpenVikingError(f"Invalid JSON from {self.url}: {raw_json[:200]}") from exc

        if "error" in data:
            raise OpenVikingError(f"JSON-RPC error: {data['error']}")
        return data.get("result", {})

    def initialize(self) -> Dict[str, Any]:
        return self._post_rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "obsidian-openviking-exporter", "version": "1.0.0"},
            },
        )

    def call_tool(
        self,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        user_override: Optional[str] = None,
    ) -> str:
        if tool_name not in ALLOWED_READ_ONLY_TOOLS:
            raise RuntimeError(
                f"READ_ONLY_VIOLATION: Tool '{tool_name}' is not in ALLOWED_READ_ONLY_TOOLS"
            )
        result = self._post_rpc(
            "tools/call",
            {"name": tool_name, "arguments": arguments or {}},
            user_override=user_override,
        )
        content = result.get("content", [])
        text = content[0].get("text", "") if content else json.dumps(result)
        if result.get("isError"):
            # OpenViking returns NOT_FOUND via text or isError; preserve NOT_FOUND for callers
            if "NOT_FOUND" in text or "not found" in text.lower():
                return text
            raise OpenVikingError(f"Tool '{tool_name}' error: {text[:300]}")
        return text

    def list_users(self) -> List[str]:
        txt = self.call_tool("list_users", {"limit": 200})
        try:
            parsed = json.loads(txt)
            users = parsed.get("users", [])
            return [str(u["user_id"]) for u in users if isinstance(u, dict) and u.get("user_id")]
        except Exception:
            return []

    def walk_tree_bfs(
        self,
        root_uri: str,
        user_override: Optional[str] = None,
        page_size: int = 200,
        excluded_first_segments: Iterable[str] = (),
    ) -> Tuple[List[str], List[str]]:
        """Full-depth BFS walk using non-recursive ``list`` (no server depth cap).

        Returns (all_dirs, all_files) ordered newest-first by mtime at each level.
        """
        excluded = set(excluded_first_segments)
        root_norm = root_uri.rstrip("/") + "/"
        queue: collections.deque[str] = collections.deque([root_norm])
        seen_dirs: Set[str] = {root_norm}
        dirs: List[str] = []
        files: List[str] = []

        while queue:
            cur = queue.popleft()
            offset = 0
            while True:
                txt = self.call_tool(
                    "list",
                    {
                        "uri": cur,
                        "recursive": False,
                        "sort_by": "mtime",
                        "sort_order": "desc",
                        "offset": offset,
                        "limit": page_size,
                    },
                    user_override=user_override,
                )
                if not txt or txt.startswith("NOT_FOUND") or txt.startswith("(no entries"):
                    break
                page_entries = 0
                for raw_line in txt.splitlines():
                    line = raw_line.strip()
                    if line.startswith("[dir] "):
                        name = line[6:].strip()
                        child = name if name.startswith("viking://") else cur + name.strip("/")
                        child_norm = child.rstrip("/") + "/"
                        rel_after = child_norm[len(root_norm) :] if child_norm.startswith(root_norm) else ""
                        first_seg = rel_after.split("/", 1)[0] if rel_after else ""
                        if first_seg not in excluded and child_norm not in seen_dirs:
                            seen_dirs.add(child_norm)
                            dirs.append(child_norm)
                            queue.append(child_norm)
                        page_entries += 1
                    elif line.startswith("[file] "):
                        name = line[7:].strip()
                        furi = name if name.startswith("viking://") else cur + name.lstrip("/")
                        rel_after = furi[len(root_norm) :] if furi.startswith(root_norm) else ""
                        first_seg = rel_after.split("/", 1)[0] if rel_after else ""
                        if first_seg not in excluded:
                            files.append(furi)
                        page_entries += 1
                if "(more entries available" not in txt or page_entries == 0:
                    break
                offset += page_entries
        return dirs, files

    def read_batch(
        self,
        uris: Sequence[str],
        user_override: Optional[str] = None,
        batch_size: int = 30,
    ) -> Dict[str, Tuple[bool, str]]:
        """Batch-read URIs via MCP ``read``. Returns {uri: (found_ok, text)}."""
        results: Dict[str, Tuple[bool, str]] = {}
        uri_list = list(uris)
        header_re = re.compile(r"^=== (viking://[^\r\n]+) ===$", re.MULTILINE)

        for i in range(0, len(uri_list), batch_size):
            chunk = uri_list[i : i + batch_size]
            if not chunk:
                continue
            txt = self.call_tool("read", {"uris": chunk}, user_override=user_override)
            matches = list(header_re.finditer(txt))
            if not matches:
                # Single URI read without header delimiter
                if len(chunk) == 1:
                    u = chunk[0]
                    is_nf = txt.startswith("NOT_FOUND")
                    results[u] = (not is_nf, txt)
                continue
            for idx, m in enumerate(matches):
                u = m.group(1).strip()
                start = m.end()
                if start < len(txt) and txt[start] == "\r":
                    start += 1
                if start < len(txt) and txt[start] == "\n":
                    start += 1
                end = matches[idx + 1].start() if idx + 1 < len(matches) else len(txt)
                body = txt[start:end].rstrip("\r\n")
                is_nf = body.startswith("NOT_FOUND:")
                results[u] = (not is_nf, body)
        return results


# ---------------------------------------------------------------------------
# Vault Mapping & Wikilink Resolution
# ---------------------------------------------------------------------------

def classify_uri(uri: str, owner_user: Optional[str]) -> Tuple[str, str, str, Path]:
    """Classify a ``viking://`` file URI into (namespace, agent, note_type, vault_rel_path)."""
    rel_after_scheme = uri[len("viking://") :].lstrip("/")
    parts = [p for p in rel_after_scheme.split("/") if p]

    if len(parts) >= 3 and parts[0] == "user":
        uid = parts[1]
        sub_root = parts[2]
        rest = parts[3:]
        namespace = f"user/{uid}"
        agent = uid

        if sub_root == "resources":
            note_type = "resource"
        elif sub_root == "skills":
            note_type = "skill"
        else:
            note_type = "memory"

        if uid in ("shared", "default"):
            base_dir = Path("shared")
            if uid == "default":
                base_dir = base_dir / "default"
        else:
            base_dir = Path("agents") / sanitize_path_segment(uid)

        safe_parts = [sanitize_path_segment(sub_root)] + [sanitize_path_segment(p) for p in rest]
        rel_path = base_dir.joinpath(*safe_parts)
    elif parts and parts[0] == "resources":
        namespace = "resources"
        agent = "shared"
        note_type = "resource"
        safe_parts = [sanitize_path_segment(p) for p in parts[1:]]
        rel_path = Path("resources").joinpath(*safe_parts) if safe_parts else Path("resources") / "index"
    elif len(parts) >= 2 and parts[0] == "agent" and parts[1] == "skills":
        namespace = "agent/skills"
        agent = "shared"
        note_type = "skill"
        safe_parts = [sanitize_path_segment(p) for p in parts[2:]]
        rel_path = Path("skills").joinpath(*safe_parts) if safe_parts else Path("skills") / "index"
    else:
        namespace = parts[0] if parts else "root"
        agent = owner_user or "shared"
        note_type = "resource"
        safe_parts = [sanitize_path_segment(p) for p in parts]
        rel_path = Path("shared").joinpath(*safe_parts) if safe_parts else Path("shared") / "root"

    # Guarantee .md extension and MAX_PATH safety
    if rel_path.suffix.lower() != ".md":
        rel_path = rel_path.with_name(rel_path.name + ".md")
    rel_path = enforce_max_rel_path(rel_path, uri)

    return namespace, agent, note_type, rel_path


def wikilink_target(rel_path: Path) -> str:
    """Vault-relative POSIX path without .md extension for Obsidian [[wikilinks]]."""
    posix = rel_path.as_posix()
    return posix[:-3] if posix.lower().endswith(".md") else posix


def convert_cross_refs_to_wikilinks(
    body: str,
    self_uri: str,
    uri_to_target: Dict[str, Tuple[str, str]],
    stem_to_target: Dict[str, Tuple[str, str]],
) -> Tuple[str, List[str]]:
    """Convert ``viking://`` URIs and unambiguous note references to ``[[wikilinks]]``.

    Skips fenced code blocks so code snippets are never mangled.
    Returns (converted_body, sorted_unique_linked_targets).
    """
    if not body:
        return body, []

    linked: Set[str] = set()
    viking_re = re.compile(r"viking://[^\s)\]>\"'`]+")
    # Match explicit .md filenames or agy-session UUIDs outside code blocks
    stem_re = re.compile(r"(?<![A-Za-z0-9_/\[\-])([A-Za-z0-9][A-Za-z0-9_.-]{3,80}\.md|agy-session-[0-9a-f-]{36})\b")

    lines = body.splitlines(keepends=True)
    out_lines: List[str] = []
    in_fence = False

    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            out_lines.append(line)
            continue
        if in_fence:
            out_lines.append(line)
            continue

        def _repl_uri(m: re.Match) -> str:
            raw_u = m.group(0).rstrip(".,;:")
            trail = m.group(0)[len(raw_u) :]
            if raw_u == self_uri:
                return m.group(0)
            hit = uri_to_target.get(raw_u) or uri_to_target.get(raw_u.rstrip("/"))
            if hit:
                target, label = hit
                linked.add(f"[[{target}|{label}]]")
                return f"[[{target}|{label}]]{trail}"
            return m.group(0)

        new_line = viking_re.sub(_repl_uri, line)

        def _repl_stem(m: re.Match) -> str:
            token = m.group(1)
            hit = stem_to_target.get(token.lower())
            if hit:
                target, label = hit
                # Avoid self-link
                self_hit = uri_to_target.get(self_uri)
                if self_hit and self_hit[0] == target:
                    return m.group(0)
                linked.add(f"[[{target}|{label}]]")
                return f"[[{target}|{label}]]"
            return m.group(0)

        # Only apply stem linking if line does not already contain a wikilink for that token
        if "[[" not in new_line:
            new_line = stem_re.sub(_repl_stem, new_line)

        out_lines.append(new_line)

    return "".join(out_lines), sorted(linked)


# ---------------------------------------------------------------------------
# Note & Dashboard Rendering
# ---------------------------------------------------------------------------

def render_note_markdown(note: Dict[str, Any]) -> str:
    """Render one L2 Markdown note per Dispatch Brief §2.1."""
    l0_front = clean_single_line(note["l0_text"] if note["has_l0"] else "", max_len=240)
    lines = [
        "---",
        f"viking_uri: {yaml_quote(note['uri'])}",
        f"agent: {yaml_quote(note['agent'])}",
        f"type: {yaml_quote(note['type'])}",
        f"updated: {yaml_quote(note['updated'])}",
        f"l0: {yaml_quote(l0_front)}",
        "---",
        "",
        GENERATED_HEADER,
        "",
        f"# {note['title']}",
        "",
        "## Abstract (L0)",
        "",
        note["l0_text"].strip() if note["has_l0"] else "_No L0 abstract generated in OpenViking._",
        "",
        "## Overview (L1)",
        "",
        note["l1_text"].strip() if note["has_l1"] else "_No L1 overview generated in OpenViking._",
        "",
        "## Content (L2)",
        "",
        note["l2_rendered"].strip() if note["l2_rendered"].strip() else "_(Empty L2 file)_",
        "",
    ]
    if note["wikilinks"]:
        lines.extend([
            "## Cross-References",
            "",
            *[f"- {wl}" for wl in note["wikilinks"]],
            "",
        ])
    lines.extend([
        "---",
        f"Source: `{note['uri']}`",
        "",
    ])
    return "\n".join(lines)


def render_dashboards(
    notes: List[Dict[str, Any]],
    dir_meta: Dict[str, Dict[str, Any]],
    run_id: str,
    export_ts: str,
    endpoint_url: str,
    discovered_users: List[str],
    namespace_counts: Dict[str, int],
    growth_stats: Dict[str, Any],
) -> Dict[Path, str]:
    """Build all six dashboard pages under ``00_Dashboard/`` from exporter data only."""
    now_dt = parse_iso_dt(export_ts) or datetime.datetime.now(datetime.timezone.utc)
    by_agent: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    by_type: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    by_parent_dir: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)

    for n in notes:
        by_agent[n["agent"]].append(n)
        by_type[n["type"]].append(n)
        by_parent_dir[n["parent_uri"]].append(n)

    total_notes = len(notes)
    mem_count = len(by_type["memory"])
    res_count = len(by_type["resource"])
    skill_count = len(by_type["skill"])

    all_agent_ids: List[str] = []
    seen_agents: Set[str] = set()
    for r in ROSTER:
        all_agent_ids.append(r["id"])
        seen_agents.add(r["id"])
    for u in discovered_users:
        if u not in seen_agents and len(by_agent[u]) > 0:
            all_agent_ids.append(u)
            seen_agents.add(u)
    for a in sorted(by_agent.keys()):
        if a not in seen_agents and len(by_agent[a]) > 0:
            all_agent_ids.append(a)
            seen_agents.add(a)

    active_agents = [a for a in all_agent_ids if len(by_agent[a]) > 0]

    # 1. Home.md — first body line MUST be the freshness stamp (§2.3)
    home_lines = [
        "---",
        f"run_id: {yaml_quote(run_id)}",
        f"exported_at: {yaml_quote(export_ts)}",
        'status: "COMPLETE"',
        f"endpoint: {yaml_quote(endpoint_url)}",
        f"total_notes: {total_notes}",
        "---",
        "",
        f"**Export Stamp:** `{export_ts}` | **Run ID:** `{run_id}` | **Status:** `COMPLETE` | **Endpoint:** `{endpoint_url}`",
        "",
        GENERATED_HEADER,
        "",
        "# OpenViking Swarm Memory — Home",
        "",
        "## Totals",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Total L2 Notes | {total_notes} |",
        f"| Memories (`type: memory`) | {mem_count} |",
        f"| Resources (`type: resource`) | {res_count} |",
        f"| Skills (`type: skill`) | {skill_count} |",
        f"| Active Namespaces (with >=1 note) | {len(active_agents)} |",
        f"| Tracked Directories | {len(dir_meta)} |",
        "",
        "## Growth (24h / 7d)",
        "",
        "| Window | Embedded-Timestamp Notes | Exporter-Observed Changes |",
        "| --- | ---: | ---: |",
        f"| Last 24 hours | {growth_stats['embedded_24h']} | {growth_stats['observed_24h']} |",
        f"| Last 7 days | {growth_stats['embedded_7d']} | {growth_stats['observed_7d']} |",
        "",
        "## Per-Agent Counts",
        "",
        "| Agent | Role | Total | Memories | Resources | Skills |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for aid in all_agent_ids:
        roster_info = ROSTER_BY_ID.get(aid)
        role = roster_info["role"] if roster_info else "Discovered OpenViking user"
        anotes = by_agent[aid]
        c_mem = sum(1 for x in anotes if x["type"] == "memory")
        c_res = sum(1 for x in anotes if x["type"] == "resource")
        c_skl = sum(1 for x in anotes if x["type"] == "skill")
        home_lines.append(
            f"| `{aid}` | {md_table_escape(role)} | {len(anotes)} | {c_mem} | {c_res} | {c_skl} |"
        )
    home_lines.extend([
        "",
        "## Dashboards",
        "",
        "- [[00_Dashboard/Recent|Recent Writes]] — last ~20 writes swarm-wide",
        "- [[00_Dashboard/Memory-Health|Memory Health]] — missing L1s, empty/duplicate L0s, staleness, growth",
        "- [[00_Dashboard/Agents|Agents]] — per-agent index, counts, last write, top dirs",
        "- [[00_Dashboard/Resources|Resources]] — resource index with L0 excerpts",
        "- [[00_Dashboard/Skills|Skills]] — skill index with L0 excerpts",
        "",
        "## Namespace Reconciliation",
        "",
        "| Namespace | Exported L2 Files |",
        "| --- | ---: |",
        *[f"| `{ns}` | {cnt} |" for ns, cnt in sorted(namespace_counts.items())],
        "",
    ])

    # 2. Recent.md — last ~20 writes swarm-wide, L0 + wikilink
    # Sort by known embedded timestamp desc first, then mtime_rank asc (newest in MCP mtime sort)
    def _recent_sort_key(n: Dict[str, Any]) -> Tuple[int, float, int]:
        dt = parse_iso_dt(n["updated"])
        if dt is not None:
            return (0, -dt.timestamp(), n["mtime_rank"])
        return (1, 0.0, n["mtime_rank"])

    recent_notes = sorted(notes, key=_recent_sort_key)[:20]
    recent_lines = [
        "---",
        f"run_id: {yaml_quote(run_id)}",
        f"exported_at: {yaml_quote(export_ts)}",
        f"shown_count: {len(recent_notes)}",
        "---",
        "",
        GENERATED_HEADER,
        "",
        "# Recent Writes (Swarm-Wide)",
        "",
        f"Showing the **{len(recent_notes)}** most recent notes ordered by embedded timestamp and OpenViking `sort_by=mtime` order.",
        "",
        "| # | Agent | Type | Updated | Note | L0 Abstract |",
        "| ---: | --- | --- | --- | --- | --- |",
    ]
    for idx, n in enumerate(recent_notes, 1):
        wl = f"[[{n['wikilink_target']}|{n['title']}]]"
        l0_excerpt = md_table_escape(n["l0_text"] if n["has_l0"] else "_(no L0 abstract)_")
        recent_lines.append(
            f"| {idx} | `{n['agent']}` | `{n['type']}` | `{n['updated']}` | {wl} | {l0_excerpt} |"
        )
    recent_lines.extend(["", "Back to [[00_Dashboard/Home|Home]].", ""])

    # 3. Memory-Health.md — missing L1, empty/near-duplicate L0, no writes in 7d, fastest-growing dirs
    missing_l1_dirs = sorted(d for d, info in dir_meta.items() if not info["has_l1"])
    empty_l0_dirs = sorted(d for d, info in dir_meta.items() if not info["has_l0"])

    # Near-duplicate L0s: group meaningful L0s by normalized signature (lowercase alnum words, first 120 chars)
    l0_groups: Dict[str, List[str]] = collections.defaultdict(list)
    for d, info in dir_meta.items():
        if info["has_l0"]:
            sig = re.sub(r"[^a-z0-9]+", " ", info["l0_text"].lower()).strip()[:120]
            if sig:
                l0_groups[sig].append(d)
    dup_l0_groups = [(sig, sorted(dirs)) for sig, dirs in l0_groups.items() if len(dirs) > 1]
    dup_l0_groups.sort(key=lambda x: (-len(x[1]), x[0]))

    # Agents with no writes in 7 days
    cutoff_7d = now_dt - datetime.timedelta(days=7)
    stale_agents: List[Tuple[str, str]] = []
    for aid in all_agent_ids:
        anotes = by_agent[aid]
        if not anotes:
            stale_agents.append((aid, "0 notes in OpenViking"))
            continue
        dated = [parse_iso_dt(n["updated"]) for n in anotes]
        valid_dts = [d for d in dated if d is not None]
        if valid_dts:
            latest_dt = max(valid_dts)
            if latest_dt < cutoff_7d:
                stale_agents.append((aid, f"Latest embedded timestamp: {latest_dt.isoformat()}"))
        else:
            stale_agents.append((aid, "No embedded timestamps (OpenViking MCP omits raw mtime values)"))

    # Fastest-growing / largest directories (by 7d observed additions, then total notes)
    dir_growth_rows: List[Tuple[int, int, str]] = []
    for d_uri, d_notes in by_parent_dir.items():
        added_7d = sum(1 for n in d_notes if n.get("changed_within_7d"))
        dir_growth_rows.append((added_7d, len(d_notes), d_uri))
    dir_growth_rows.sort(key=lambda x: (-x[0], -x[1], x[2]))

    health_lines = [
        "---",
        f"run_id: {yaml_quote(run_id)}",
        f"exported_at: {yaml_quote(export_ts)}",
        f"missing_l1_dirs: {len(missing_l1_dirs)}",
        f"empty_l0_dirs: {len(empty_l0_dirs)}",
        f"duplicate_l0_groups: {len(dup_l0_groups)}",
        "---",
        "",
        GENERATED_HEADER,
        "",
        "# Memory Health",
        "",
        "## Summary",
        "",
        "| Check | Count |",
        "| --- | ---: |",
        f"| Tracked directories | {len(dir_meta)} |",
        f"| Missing / ungenerated L1 overviews | {len(missing_l1_dirs)} |",
        f"| Empty / ungenerated L0 abstracts | {len(empty_l0_dirs)} |",
        f"| Near-duplicate L0 groups | {len(dup_l0_groups)} |",
        f"| Roster/user namespaces with no 7-day writes | {len(stale_agents)} |",
        "",
        "## Missing L1 Overviews",
        "",
    ]
    if missing_l1_dirs:
        health_lines.append(f"{len(missing_l1_dirs)} directory(ies) lack a generated `.overview.md` (showing first 40):")
        health_lines.append("")
        for d in missing_l1_dirs[:40]:
            health_lines.append(f"- `{d}` ({len(by_parent_dir.get(d, []))} files)")
        if len(missing_l1_dirs) > 40:
            health_lines.append(f"- _...and {len(missing_l1_dirs) - 40} more directories._")
    else:
        health_lines.append("All tracked directories have generated L1 overviews.")

    health_lines.extend(["", "## Empty or Ungenerated L0 Abstracts", ""])
    if empty_l0_dirs:
        health_lines.append(f"{len(empty_l0_dirs)} directory(ies) lack a generated `.abstract.md` (showing first 40):")
        health_lines.append("")
        for d in empty_l0_dirs[:40]:
            health_lines.append(f"- `{d}` ({len(by_parent_dir.get(d, []))} files)")
        if len(empty_l0_dirs) > 40:
            health_lines.append(f"- _...and {len(empty_l0_dirs) - 40} more directories._")
    else:
        health_lines.append("All tracked directories have generated L0 abstracts.")

    health_lines.extend(["", "## Near-Duplicate L0 Abstracts", ""])
    if dup_l0_groups:
        for sig, dirs in dup_l0_groups[:20]:
            health_lines.append(f"- **{len(dirs)} dirs** share L0 prefix `{md_table_escape(sig)}`:")
            for d in dirs[:10]:
                health_lines.append(f"  - `{d}`")
    else:
        health_lines.append("No near-duplicate L0 abstracts detected across distinct directories.")

    health_lines.extend(["", "## No Writes in 7 Days", "", "| Agent / Namespace | Status |", "| --- | --- |"])
    for aid, reason in stale_agents:
        health_lines.append(f"| `{aid}` | {md_table_escape(reason)} |")

    health_lines.extend([
        "",
        "## Fastest-Growing / Largest Directories",
        "",
        "| Directory URI | Total Files | 7d Observed Additions |",
        "| --- | ---: | ---: |",
    ])
    for added_7d, total_d, d_uri in dir_growth_rows[:20]:
        health_lines.append(f"| `{d_uri}` | {total_d} | {added_7d} |")
    health_lines.extend(["", "Back to [[00_Dashboard/Home|Home]].", ""])

    # 4. Agents.md — per-agent index: counts, last write, top dirs
    agents_lines = [
        "---",
        f"run_id: {yaml_quote(run_id)}",
        f"exported_at: {yaml_quote(export_ts)}",
        f"active_agents: {len(active_agents)}",
        "---",
        "",
        GENERATED_HEADER,
        "",
        "# Agents Index",
        "",
        "| Agent | Display | Role | Total | Memories | Resources | Skills | Last Write | Top Directories |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | --- | --- |",
    ]
    for aid in all_agent_ids:
        rinfo = ROSTER_BY_ID.get(aid)
        disp = rinfo["name"] if rinfo else aid
        role = rinfo["role"] if rinfo else "Discovered user"
        anotes = by_agent[aid]
        c_mem = sum(1 for x in anotes if x["type"] == "memory")
        c_res = sum(1 for x in anotes if x["type"] == "resource")
        c_skl = sum(1 for x in anotes if x["type"] == "skill")
        if anotes:
            newest = sorted(anotes, key=_recent_sort_key)[0]
            last_write = f"`{newest['updated']}` ([[{newest['wikilink_target']}|{newest['title']}]])"
            dir_counts = collections.Counter(x["top_dir"] for x in anotes).most_common(3)
            top_dirs = ", ".join(f"`{d}` ({c})" for d, c in dir_counts)
        else:
            last_write = "_none_"
            top_dirs = "_none_"
        agents_lines.append(
            f"| `{aid}` | {disp} | {md_table_escape(role)} | {len(anotes)} | {c_mem} | {c_res} | {c_skl} | {last_write} | {top_dirs} |"
        )

    agents_lines.extend(["", "## Active Agent Subtrees", ""])
    for aid in active_agents:
        anotes = by_agent[aid]
        agents_lines.append(f"### `{aid}` ({len(anotes)} notes)")
        agents_lines.append("")
        for n in sorted(anotes, key=_recent_sort_key)[:10]:
            agents_lines.append(
                f"- [[{n['wikilink_target']}|{n['title']}]] (`{n['type']}`, updated: `{n['updated']}`)"
            )
        if len(anotes) > 10:
            agents_lines.append(f"- _...and {len(anotes) - 10} more notes under `agents/{aid}/`._")
        agents_lines.append("")
    agents_lines.extend(["Back to [[00_Dashboard/Home|Home]].", ""])

    # 5. Resources.md — resource index with L0 excerpts (grouped by top-level resource folder)
    res_notes = by_type["resource"]
    res_groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    for n in res_notes:
        res_groups[(n["agent"], n["resource_group"])].append(n)

    res_lines = [
        "---",
        f"run_id: {yaml_quote(run_id)}",
        f"exported_at: {yaml_quote(export_ts)}",
        f"total_resource_notes: {len(res_notes)}",
        f"resource_groups: {len(res_groups)}",
        "---",
        "",
        GENERATED_HEADER,
        "",
        "# Resources Index",
        "",
        f"Total resource L2 notes: **{len(res_notes)}** across **{len(res_groups)}** top-level resource group(s).",
        "",
    ]
    if res_groups:
        res_lines.extend([
            "| Owner | Resource Group | Files | Sample Note | L0 Excerpt |",
            "| --- | --- | ---: | --- | --- |",
        ])
        for (owner, grp), gnotes in sorted(res_groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            sample = sorted(gnotes, key=lambda x: x["uri"])[0]
            wl = f"[[{sample['wikilink_target']}|{sample['title']}]]"
            l0_ex = md_table_escape(sample["l0_text"] if sample["has_l0"] else "_(no L0 abstract)_")
            res_lines.append(f"| `{owner}` | `{grp}` | {len(gnotes)} | {wl} | {l0_ex} |")
    else:
        res_lines.append("_No resources currently stored in OpenViking (`viking://resources/` or per-agent resources)._")
    res_lines.extend(["", "Back to [[00_Dashboard/Home|Home]].", ""])

    # 6. Skills.md — skill index with L0 excerpts
    skill_notes = by_type["skill"]
    skills_lines = [
        "---",
        f"run_id: {yaml_quote(run_id)}",
        f"exported_at: {yaml_quote(export_ts)}",
        f"total_skills: {len(skill_notes)}",
        "---",
        "",
        GENERATED_HEADER,
        "",
        "# Skills Index",
        "",
        f"Total skill L2 notes: **{len(skill_notes)}**.",
        "",
    ]
    if skill_notes:
        skills_lines.extend([
            "| Owner | Skill | Updated | L0 Excerpt |",
            "| --- | --- | --- | --- |",
        ])
        for n in sorted(skill_notes, key=lambda x: x["uri"]):
            wl = f"[[{n['wikilink_target']}|{n['title']}]]"
            l0_ex = md_table_escape(n["l0_text"] if n["has_l0"] else "_(no L0 abstract)_")
            skills_lines.append(f"| `{n['agent']}` | {wl} | `{n['updated']}` | {l0_ex} |")
    else:
        skills_lines.append(
            "_No skills currently registered in OpenViking (`viking://agent/skills/` and per-agent `skills/` are empty)._"
        )
    skills_lines.extend(["", "Back to [[00_Dashboard/Home|Home]].", ""])

    dash_dir = Path("00_Dashboard")
    return {
        dash_dir / "Home.md": "\n".join(home_lines),
        dash_dir / "Recent.md": "\n".join(recent_lines),
        dash_dir / "Memory-Health.md": "\n".join(health_lines),
        dash_dir / "Agents.md": "\n".join(agents_lines),
        dash_dir / "Resources.md": "\n".join(res_lines),
        dash_dir / "Skills.md": "\n".join(skills_lines),
    }


# ---------------------------------------------------------------------------
# State, Run Log, and Safe Reconciliation (V6/V7 + .obsidian/ preservation)
# ---------------------------------------------------------------------------

def load_state(state_path: Path) -> Dict[str, Any]:
    if not state_path.exists():
        return {"uris": {}}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("uris"), dict):
            return data
    except Exception:
        pass
    return {"uris": {}}


def save_state(state_path: Path, state: Dict[str, Any]):
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = state_path.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    tmp_path.replace(state_path)


def append_run_log(run_log_path: Path, record: Dict[str, Any]):
    run_log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(run_log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def reconcile_staging_to_vault(staging_dir: Path, vault_dir: Path) -> Tuple[int, List[str]]:
    """Apply staged vault files to target ``vault_dir``, never touching ``.obsidian/``.

    Returns (files_written_count, list_of_removed_relative_paths).
    """
    vault_dir.mkdir(parents=True, exist_ok=True)

    staged_files: Dict[Path, Path] = {}
    for root, _dirs, files in os.walk(staging_dir):
        for fname in files:
            src = Path(root) / fname
            rel = src.relative_to(staging_dir)
            if rel.parts and rel.parts[0] == ".obsidian":
                continue
            staged_files[rel] = src

    # Write all staged files (full regeneration)
    written = 0
    for rel, src in sorted(staged_files.items()):
        dst = vault_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())
        written += 1

    # Remove stale files in vault (strictly skipping .obsidian/)
    removed: List[str] = []
    for root, dirs, files in os.walk(vault_dir):
        # Prune .obsidian so we never even traverse it
        dirs[:] = [d for d in dirs if d != ".obsidian"]
        for fname in files:
            fpath = Path(root) / fname
            rel = fpath.relative_to(vault_dir)
            if rel.parts and rel.parts[0] == ".obsidian":
                continue
            if rel not in staged_files:
                fpath.unlink()
                removed.append(rel.as_posix())

    # Remove empty directories (bottom-up, never touching .obsidian/)
    for root, dirs, files in os.walk(vault_dir, topdown=False):
        cur = Path(root)
        if cur == vault_dir:
            continue
        rel = cur.relative_to(vault_dir)
        if rel.parts and rel.parts[0] == ".obsidian":
            continue
        try:
            if not any(cur.iterdir()):
                cur.rmdir()
        except OSError:
            pass

    return written, sorted(removed)


# ---------------------------------------------------------------------------
# Main Export Orchestrator
# ---------------------------------------------------------------------------

def run_export(
    vault_dir: Path,
    run_log_path: Path,
    state_path: Path,
    settings_path: Path = DEFAULT_SETTINGS_PATH,
    endpoint_override: Optional[str] = None,
    timeout: int = 30,
) -> Dict[str, Any]:
    """Execute one full read-only OpenViking -> Obsidian export run."""
    started_dt = datetime.datetime.now(datetime.timezone.utc)
    export_ts = started_dt.isoformat()
    run_id = f"ov-export-{started_dt.strftime('%Y%m%dT%H%M%SZ')}-{hashlib.sha1(export_ts.encode()).hexdigest()[:6]}"

    url, headers = load_openviking_config(settings_path=settings_path, url_override=endpoint_override)
    client = OpenVikingMcpClient(url=url, headers=headers, timeout=timeout)
    secrets_to_scrub = client.secret_values()

    staging_dir = Path(tempfile.mkdtemp(prefix="viking_vault_stage_"))
    read_errors: List[str] = []
    total_redactions = 0

    try:
        # 1. Verify MCP handshake + server health
        init_res = client.initialize()
        server_info = init_res.get("serverInfo", {})
        health_txt = client.call_tool("health")
        if "error" in health_txt.lower() and "ok" not in health_txt.lower() and "healthy" not in health_txt.lower():
            raise OpenVikingError(f"OpenViking health check failed: {health_txt[:200]}")

        # 2. Discover users strictly from list_users() (never probe nonexistent users)
        discovered_users = client.list_users()
        seen_u: Set[str] = set(discovered_users)

        # 3. Enumerate every namespace over HTTP MCP (full-depth BFS, zero sampling)
        # Store tuple: (uri, owner_user_for_read, mtime_rank)
        raw_files: List[Tuple[str, Optional[str], int]] = []
        seen_file_uris: Set[str] = set()
        all_dirs: Dict[str, Optional[str]] = {}  # dir_uri -> owner_user_for_read
        namespace_counts: Dict[str, int] = {}

        global_rank = 0

        # 3a. Per-user namespaces: viking://user/<id>/ for all registered users
        for uid in discovered_users:
            ns_key = f"user/{uid}"
            dirs, files = client.walk_tree_bfs(
                f"viking://user/{uid}/",
                user_override=uid,
                excluded_first_segments=EXCLUDED_SUBTREES,
            )
            l2_files_for_user = []
            for d_norm in dirs:
                all_dirs.setdefault(d_norm, uid)

            for furi in files:
                fname = furi.rsplit("/", 1)[-1]
                # Skip OpenViking L0/L1 metadata dotfiles (attached to parent dirs)
                if fname in (".abstract.md", ".overview.md"):
                    continue
                if furi in seen_file_uris:
                    continue
                seen_file_uris.add(furi)
                l2_files_for_user.append(furi)
                raw_files.append((furi, uid, global_rank))
                global_rank += 1
                all_dirs.setdefault(uri_parent_dir(furi), uid)

            if l2_files_for_user or uid in ROSTER_BY_ID:
                namespace_counts[ns_key] = len(l2_files_for_user)

        # Ensure all fixed roster IDs appear in namespace_counts (0 if not yet registered)
        for r in ROSTER:
            namespace_counts.setdefault(f"user/{r['id']}", 0)

        # 3b. Global resources & agent skills
        default_reader = "god" if "god" in seen_u else (discovered_users[0] if discovered_users else None)
        for root_uri, ns_key in (("viking://resources/", "resources"), ("viking://agent/skills/", "agent/skills")):
            dirs, files = client.walk_tree_bfs(root_uri, user_override=default_reader)
            count = 0
            for d_norm in dirs:
                all_dirs.setdefault(d_norm, default_reader)
            for furi in files:
                fname = furi.rsplit("/", 1)[-1]
                if fname in (".abstract.md", ".overview.md"):
                    continue
                if furi in seen_file_uris:
                    continue
                seen_file_uris.add(furi)
                raw_files.append((furi, default_reader, global_rank))
                global_rank += 1
                count += 1
                all_dirs.setdefault(uri_parent_dir(furi), default_reader)
            namespace_counts[ns_key] = count

        # 4. Batch-read L0 (.abstract.md) and L1 (.overview.md) per directory, grouped by owner_user
        dir_meta: Dict[str, Dict[str, Any]] = {}
        dirs_by_owner: Dict[Optional[str], List[str]] = collections.defaultdict(list)
        for d_uri, owner in all_dirs.items():
            dirs_by_owner[owner].append(d_uri)

        for owner, d_list in dirs_by_owner.items():
            meta_uris: List[str] = []
            for d_uri in d_list:
                meta_uris.append(d_uri + ".abstract.md")
                meta_uris.append(d_uri + ".overview.md")
            batch_res = client.read_batch(meta_uris, user_override=owner, batch_size=40)
            for d_uri in d_list:
                ok0, raw0 = batch_res.get(d_uri + ".abstract.md", (False, ""))
                ok1, raw1 = batch_res.get(d_uri + ".overview.md", (False, ""))
                _m0, body0 = strip_frontmatter(raw0) if ok0 else ({}, "")
                _m1, body1 = strip_frontmatter(raw1) if ok1 else ({}, "")
                body0, r0 = sanitize_secrets(body0, secrets_to_scrub)
                body1, r1 = sanitize_secrets(body1, secrets_to_scrub)
                total_redactions += r0 + r1
                dir_meta[d_uri] = {
                    "l0_text": body0,
                    "l1_text": body1,
                    "has_l0": is_meaningful_summary(body0),
                    "has_l1": is_meaningful_summary(body1),
                }

        # 5. Batch-read all L2 files grouped by owner_user
        files_by_owner: Dict[Optional[str], List[Tuple[str, int]]] = collections.defaultdict(list)
        for furi, owner, rank in raw_files:
            files_by_owner[owner].append((furi, rank))

        l2_contents: Dict[str, str] = {}
        for owner, flist in files_by_owner.items():
            uris_only = [u for u, _r in flist]
            batch_res = client.read_batch(uris_only, user_override=owner, batch_size=30)
            for u in uris_only:
                ok, text = batch_res.get(u, (False, ""))
                if not ok:
                    read_errors.append(f"Failed reading {u}: {text[:120]}")
                    l2_contents[u] = ""
                else:
                    clean_text, r_cnt = sanitize_secrets(text, secrets_to_scrub)
                    total_redactions += r_cnt
                    l2_contents[u] = clean_text

        # 6. Build note records, deterministic vault paths, and wikilink index
        prev_state = load_state(state_path)
        prev_uris: Dict[str, Any] = prev_state.get("uris", {})
        new_uris_state: Dict[str, Any] = {}

        used_rel_paths: Set[str] = set()
        notes: List[Dict[str, Any]] = []
        uri_to_target: Dict[str, Tuple[str, str]] = {}
        stem_counts: collections.Counter = collections.Counter()
        prelim_stems: List[Tuple[str, str, str]] = []

        cutoff_24h = started_dt - datetime.timedelta(hours=24)
        cutoff_7d = started_dt - datetime.timedelta(days=7)
        embedded_24h = 0
        embedded_7d = 0
        observed_24h = 0
        observed_7d = 0

        for furi, owner, rank in raw_files:
            ns, agent, note_type, rel_path = classify_uri(furi, owner)
            # Collision-proof path deduplication
            key_lower = rel_path.as_posix().lower()
            if key_lower in used_rel_paths:
                short_h = hashlib.sha1(furi.encode("utf-8")).hexdigest()[:6]
                rel_path = rel_path.with_name(f"{rel_path.stem}_{short_h}{rel_path.suffix}")
                key_lower = rel_path.as_posix().lower()
            used_rel_paths.add(key_lower)

            parent_uri = uri_parent_dir(furi)
            dinfo = dir_meta.get(parent_uri, {"l0_text": "", "l1_text": "", "has_l0": False, "has_l1": False})
            raw_l2 = l2_contents.get(furi, "")

            # Content hash & exporter-observed change tracking
            c_hash = hashlib.sha256(
                (dinfo["l0_text"] + "\n" + dinfo["l1_text"] + "\n" + raw_l2).encode("utf-8")
            ).hexdigest()
            prev_rec = prev_uris.get(furi)
            if prev_rec and prev_rec.get("hash") == c_hash:
                first_seen = prev_rec.get("first_seen", export_ts)
                last_changed = prev_rec.get("last_changed", export_ts)
            else:
                first_seen = prev_rec.get("first_seen", export_ts) if prev_rec else export_ts
                last_changed = export_ts
            new_uris_state[furi] = {
                "hash": c_hash,
                "first_seen": first_seen,
                "last_changed": last_changed,
            }

            emb_ts = extract_embedded_timestamp(furi, raw_l2)
            updated_val = emb_ts if emb_ts else "unknown"

            emb_dt = parse_iso_dt(emb_ts) if emb_ts else None
            obs_dt = parse_iso_dt(last_changed)
            if emb_dt:
                if emb_dt >= cutoff_24h:
                    embedded_24h += 1
                if emb_dt >= cutoff_7d:
                    embedded_7d += 1
            changed_within_7d = False
            if obs_dt:
                if obs_dt >= cutoff_24h:
                    observed_24h += 1
                if obs_dt >= cutoff_7d:
                    observed_7d += 1
                    changed_within_7d = True

            fname = furi.rsplit("/", 1)[-1]
            title = fname[:-3] if fname.lower().endswith(".md") else fname
            target = wikilink_target(rel_path)

            # Determine top_dir & resource_group from canonical viking:// URI (unaffected by MAX_PATH compaction)
            uri_parts = [p for p in furi[len("viking://") :].lstrip("/").split("/") if p]
            if len(uri_parts) >= 3 and uri_parts[0] == "user":
                top_dir = "/".join(uri_parts[2:4]) if len(uri_parts) >= 4 else uri_parts[2]
                resource_group = (
                    uri_parts[3]
                    if (len(uri_parts) >= 4 and uri_parts[2] == "resources")
                    else uri_parts[2]
                )
            elif len(uri_parts) >= 2 and uri_parts[0] == "resources":
                top_dir = uri_parts[1]
                resource_group = uri_parts[1]
            else:
                top_dir = uri_parts[0] if uri_parts else "root"
                resource_group = uri_parts[1] if len(uri_parts) >= 2 else top_dir

            note_obj = {
                "uri": furi,
                "namespace": ns,
                "agent": agent,
                "type": note_type,
                "updated": updated_val,
                "mtime_rank": rank,
                "parent_uri": parent_uri,
                "rel_path": rel_path,
                "wikilink_target": target,
                "title": title,
                "filename": fname,
                "top_dir": top_dir,
                "resource_group": resource_group,
                "l0_text": dinfo["l0_text"],
                "l1_text": dinfo["l1_text"],
                "has_l0": dinfo["has_l0"],
                "has_l1": dinfo["has_l1"],
                "l2_raw": raw_l2,
                "l2_rendered": raw_l2,
                "wikilinks": [],
                "changed_within_7d": changed_within_7d,
            }
            notes.append(note_obj)
            uri_to_target[furi] = (target, fname)
            uri_to_target[furi.rstrip("/")] = (target, fname)

            # Index unambiguous filenames / session IDs for wikilink conversion
            if fname.lower().endswith(".md") and fname.lower() not in ("readme.md", "index.md"):
                stem_counts[fname.lower()] += 1
                prelim_stems.append((fname.lower(), target, fname))
            # If note is primary doc inside an agy-session-* dir, index the session ID
            sm = re.search(r"/(agy-session-[0-9a-f-]{36})/", furi)
            if sm:
                sid = sm.group(1).lower()
                stem_counts[sid] += 1
                prelim_stems.append((sid, target, sm.group(1)))

        # Only map unambiguous stems (count == 1) so wikilinks are never wrong
        stem_to_target: Dict[str, Tuple[str, str]] = {}
        for key, target, label in prelim_stems:
            if stem_counts[key] == 1:
                stem_to_target[key] = (target, label)

        # 7. Render L2 notes into staging directory
        for n in notes:
            converted_l2, links = convert_cross_refs_to_wikilinks(
                body=n["l2_raw"],
                self_uri=n["uri"],
                uri_to_target=uri_to_target,
                stem_to_target=stem_to_target,
            )
            n["l2_rendered"] = converted_l2
            n["wikilinks"] = links
            md_content = render_note_markdown(n)
            md_content, extra_r = sanitize_secrets(md_content, secrets_to_scrub)
            total_redactions += extra_r
            dst = staging_dir / n["rel_path"]
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(md_content, encoding="utf-8")

        # 8. Render the six dashboard pages into staging/00_Dashboard/
        growth_stats = {
            "embedded_24h": embedded_24h,
            "embedded_7d": embedded_7d,
            "observed_24h": observed_24h,
            "observed_7d": observed_7d,
        }
        dashboards = render_dashboards(
            notes=notes,
            dir_meta=dir_meta,
            run_id=run_id,
            export_ts=export_ts,
            endpoint_url=url,
            discovered_users=discovered_users,
            namespace_counts=namespace_counts,
            growth_stats=growth_stats,
        )
        for rel_p, md_text in dashboards.items():
            clean_dash, dash_r = sanitize_secrets(md_text, secrets_to_scrub)
            total_redactions += dash_r
            dst = staging_dir / rel_p
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(clean_dash, encoding="utf-8")

        # 9. Reconcile staged files into target vault (only reached if all reads succeeded!)
        files_written, files_removed = reconcile_staging_to_vault(staging_dir, vault_dir)

        # 10. Persist state and COMPLETE run log record
        ended_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        save_state(
            state_path,
            {
                "last_completed_run_id": run_id,
                "last_completed_at": export_ts,
                "uris": new_uris_state,
            },
        )
        run_record = {
            "run_id": run_id,
            "status": "COMPLETE",
            "started_at": export_ts,
            "ended_at": ended_ts,
            "endpoint": url,
            "server_info": server_info,
            "vault_dir": str(vault_dir),
            "namespace_counts": namespace_counts,
            "l2_notes": len(notes),
            "dashboard_pages": len(dashboards),
            "files_written": files_written,
            "files_removed_count": len(files_removed),
            "files_removed": files_removed,
            "redactions_count": total_redactions,
            "read_errors_count": len(read_errors),
            "read_errors": read_errors[:25],
        }
        append_run_log(run_log_path, run_record)
        return run_record

    except Exception as exc:
        ended_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        fail_record = {
            "run_id": run_id,
            "status": "FAILED",
            "started_at": export_ts,
            "ended_at": ended_ts,
            "endpoint": url,
            "vault_dir": str(vault_dir),
            "error": str(exc),
        }
        append_run_log(run_log_path, fail_record)
        raise
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only OpenViking -> Obsidian Markdown dashboard exporter"
    )
    parser.add_argument(
        "--vault-dir",
        type=Path,
        default=DEFAULT_VAULT_DIR,
        help=f"Target Obsidian vault directory (default: {DEFAULT_VAULT_DIR})",
    )
    parser.add_argument(
        "--endpoint",
        default=None,
        help="Override OpenViking HTTP MCP URL (default from Claude settings or http://localhost:1933/mcp)",
    )
    parser.add_argument(
        "--settings",
        type=Path,
        default=DEFAULT_SETTINGS_PATH,
        help=f"Claude settings JSON path for OpenViking MCP config (default: {DEFAULT_SETTINGS_PATH})",
    )
    parser.add_argument(
        "--run-log",
        type=Path,
        default=DEFAULT_RUN_LOG_PATH,
        help=f"JSONL run log path outside vault (default: {DEFAULT_RUN_LOG_PATH})",
    )
    parser.add_argument(
        "--state-file",
        type=Path,
        default=DEFAULT_STATE_PATH,
        help=f"State sidecar JSON outside vault (default: {DEFAULT_STATE_PATH})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="HTTP request timeout in seconds (default: 30)",
    )
    args = parser.parse_args()

    try:
        record = run_export(
            vault_dir=args.vault_dir,
            run_log_path=args.run_log,
            state_path=args.state_file,
            settings_path=args.settings,
            endpoint_override=args.endpoint,
            timeout=args.timeout,
        )
        print(json.dumps(record, indent=2))
        return 0
    except Exception as exc:
        print(f"EXPORT FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
