# SPDX-License-Identifier: Apache-2.0
# fixgap: MV2, Munim, Inc. -- made with AI agents.
"""Minimal unified-diff parser (git style). Standard library only."""
import re

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

SOURCE_EXT = {
    ".py": "python", ".pyi": "python",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js",
    ".mts": "js", ".cts": "js", ".vue": "js", ".svelte": "js",
    ".go": "go",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java",
    ".rb": "ruby", ".erb": "ruby",
    ".php": "php", ".phtml": "php",
    ".rs": "rust",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c",
    ".cs": "csharp",
    ".swift": "swift",
    ".ex": "elixir", ".exs": "elixir",
    ".sh": "shell", ".bash": "shell",
    ".lua": "lua", ".pl": "perl", ".pm": "perl",
}

TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|spec|specs|__tests__|testdata|test_data|fixtures?|e2e|examples?|docs?|"
    r"benchmarks?|vendor|node_modules|third_party|dist|build)(/|$)"
    r"|(^|/)test_[^/]*$|_test\.[a-z]+$|\.test\.[a-z]+$|\.spec\.[a-z]+$|Test\.java$|Tests?\.cs$",
    re.IGNORECASE)


def language_of(path):
    path = path or ""
    dot = path.rfind(".")
    if dot < 0:
        return None
    return SOURCE_EXT.get(path[dot:].lower())


def is_test_path(path):
    return bool(TEST_PATH_RE.search(path or ""))


class Hunk(object):
    def __init__(self, old_start, new_start):
        self.old_start = old_start
        self.new_start = new_start
        # each line: (kind, new_lineno or None, text); kind in "+", "-", " "
        self.lines = []

    def added(self):
        return [(n, t) for k, n, t in self.lines if k == "+"]

    def removed(self):
        return [t for k, _, t in self.lines if k == "-"]

    def text_new(self):
        """Added and context lines (the post-fix view of the hunk)."""
        return [(n, t) for k, n, t in self.lines if k in ("+", " ")]


class FileDiff(object):
    def __init__(self, old_path, new_path):
        self.old_path = old_path
        self.new_path = new_path
        self.hunks = []
        self.binary = False

    @property
    def path(self):
        if self.new_path and self.new_path != "/dev/null":
            return self.new_path
        return self.old_path

    @property
    def language(self):
        return language_of(self.path)

    @property
    def is_test(self):
        return is_test_path(self.path)

    @property
    def is_source(self):
        return self.language is not None and not self.is_test

    def added(self):
        out = []
        for h in self.hunks:
            out.extend(h.added())
        return out

    def n_added(self):
        return sum(len(h.added()) for h in self.hunks)

    def n_removed(self):
        return sum(len(h.removed()) for h in self.hunks)


def _strip_prefix(p):
    p = p.strip()
    if p.startswith('"') and p.endswith('"') and len(p) >= 2:
        p = p[1:-1]
    if p.startswith("a/") or p.startswith("b/"):
        return p[2:]
    return p


def parse(diff_text):
    """Parse a git unified diff into a list of FileDiff."""
    files = []
    cur = None
    hunk = None
    new_no = 0
    old_no = 0
    for raw in (diff_text or "").splitlines():
        if raw.startswith("diff --git "):
            parts = raw[len("diff --git "):].split(" b/", 1)
            a = _strip_prefix(parts[0]) if parts else ""
            b = parts[1].strip() if len(parts) > 1 else a
            cur = FileDiff(a, b)
            files.append(cur)
            hunk = None
            continue
        if cur is None:
            # tolerate diffs without "diff --git" headers
            if raw.startswith("--- "):
                cur = FileDiff(_strip_prefix(raw[4:].split("\t")[0]), None)
                files.append(cur)
            continue
        if raw.startswith("--- ") and hunk is None:
            cur.old_path = _strip_prefix(raw[4:].split("\t")[0])
            continue
        if raw.startswith("+++ ") and hunk is None:
            cur.new_path = _strip_prefix(raw[4:].split("\t")[0])
            continue
        if raw.startswith("Binary files ") or raw.startswith("GIT binary patch"):
            cur.binary = True
            continue
        m = HUNK_RE.match(raw)
        if m:
            old_no = int(m.group(1))
            new_no = int(m.group(3))
            hunk = Hunk(old_no, new_no)
            cur.hunks.append(hunk)
            continue
        if hunk is None:
            continue
        if raw.startswith("+"):
            hunk.lines.append(("+", new_no, raw[1:]))
            new_no += 1
        elif raw.startswith("-"):
            hunk.lines.append(("-", None, raw[1:]))
            old_no += 1
        elif raw.startswith(" ") or raw == "":
            hunk.lines.append((" ", new_no, raw[1:] if raw else ""))
            new_no += 1
            old_no += 1
        elif raw.startswith("\\"):
            continue
        else:
            hunk = None
    return files
