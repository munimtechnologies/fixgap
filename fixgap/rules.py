# SPDX-License-Identifier: Apache-2.0
# fixgap: MV2, Munim, Inc. -- made with AI agents.
"""Checks that look at a security fix (a diff) for shapes that published
incomplete-fix cases share: containment by prefix, denylists, strip-instead-
of-reject, unanchored validation regexes, literal address checks, case-
sensitive scheme checks, spot fixes, off-by-default hardening, comments that
admit the fix is partial, bounded decode loops, and (with the repository
checked out) unguarded sibling sinks next to the patched one.

Every finding is a question for the reviewer, not a verdict. Standard
library only.
"""
import os
import re

from . import diff as _diff

# ---------------------------------------------------------------- helpers
LITERAL_RE = re.compile(r"""(['"`])((?:\\.|(?!\1).)*)\1""")
COMMENT_MARK_RE = re.compile(r"(^\s*(#|//|/\*|\*|--|<!--|;))|(\s(#|//)\s)|/\*")
DOC_EXT = (".md", ".rst", ".txt", ".adoc")

# tokens that count only when the literal is short (the token is the point of it)
SHORT_TOKENS = ("..", ";", "|", "`", "&&", "||", "$(", "{{", "<%")
# tokens that count anywhere inside the literal
SUB_TOKENS = ("../", "..\\", "%2e", "%2f", "%5c", "%00", "<script", "127.0.0.1", "localhost",
              "169.254", "0.0.0.0", "[::1]", "__proto__", "constructor", "prototype",
              "onerror", "onload", "<iframe", "<svg")
# schemes count when the literal starts with them
SCHEME_TOKENS = ("javascript:", "vbscript:", "data:", "file:")
MEMBERSHIP_RE = re.compile(
    r"\bin\s*[\(\[\{]|\bnot\s+in\b|\bin\s+[A-Za-z_]|\.includes\s*\(|\bin_array\s*\(|\.contains\s*\(|"
    r"\.include\?\s*\(|\bslices\.Contains\s*\(|\.indexOf\s*\(|\.has\s*\(|\.some\s*\(|\bany\s*\(")
COMPARE_RE = re.compile(r"==|!=|\bequals\s*\(|\bis\s+not\b|\bstartswith\s*\(|\bstartsWith\s*\(|"
                        r"\bHasPrefix\s*\(|\.start_with\?|\bendswith\s*\(|\bendsWith\s*\(|\bEqualFold\s*\(|"
                        r"\bstrcmp\s*\(|\bstrcasecmp\s*\(|\bstrpos\s*\(|\bstr_contains\s*\(")


def literals(line):
    return [m.group(2) for m in LITERAL_RE.finditer(line)]


def payload_literals(line):
    out = []
    for lit in literals(line):
        low = lit.lower().strip()
        if not low:
            continue
        if low == "::1" or low.startswith(SCHEME_TOKENS) \
                or any(t in low for t in SUB_TOKENS) \
                or (len(low) <= 4 and low not in ("...", "....")
                    and not any(ch.isalnum() for ch in low)
                    and any(t in low for t in SHORT_TOKENS)):
            out.append(lit)
    return out


def is_comment(line):
    return bool(COMMENT_MARK_RE.search(line))


def code_part(line):
    """Drop a trailing # or // comment (rough, ignores strings)."""
    s = line.strip()
    if s.startswith(("#", "//", "*", "/*", "--", "<!--")):
        return ""
    return line


def finding(rule, title, path, line, weight, evidence, message):
    return {"rule": rule, "title": title, "path": path, "line": line,
            "weight": round(float(weight), 3), "evidence": (evidence or "").strip()[:240],
            "message": message}


# ---------------------------------------------------------------- FG001
PREFIX_RE = re.compile(
    r"\.startswith\s*\(|\.startsWith\s*\(|\bHasPrefix\s*\(|\bcommonprefix\s*\(|"
    r"\bstr_starts_with\s*\(|\bstrncmp\s*\(|\.start_with\?|"
    r"\.indexOf\s*\([^)]*\)\s*(?:===?|!==?)\s*0\b|\.find\s*\([^)]*\)\s*(?:==|!=)\s*0\b|"
    r"\bstrpos\s*\([^)]*\)\s*(?:===?|!==?)\s*0\b|\.StartsWith\s*\(")
PATHY_RE = re.compile(r"(?i)path|dir|folder|file|root|base|prefix|url|uri|host|origin|domain|"
                      r"location|redirect|dest|target|parent|cwd|home|upload|allowed")
NORM_RE = re.compile(r"realpath|abspath|normpath|\.resolve\s*\(|path\.resolve|normalize\s*\(|"
                     r"filepath\.Clean|path\.Clean|EvalSymlinks|[Cc]anonical|toRealPath|"
                     r"expand_path|GetFullPath|os\.sep|path\.sep|filepath\.Separator|\+\s*['\"]/['\"]|"
                     r"is_relative_to|relative_to\s*\(|filepath\.Rel|path\.relative")


def rule_prefix(fd, hunk, n, line):
    line = code_part(line)
    if not line or not PREFIX_RE.search(line) or not PATHY_RE.search(line):
        return None
    ctx = "\n".join(t for _, t in hunk.text_new())
    w = 0.6 if NORM_RE.search(ctx) else 1.0
    return finding("FG001", "containment checked by string prefix", fd.path, n, w, line,
                   "A prefix test on a path or URL is a common first fix that later gets "
                   "bypassed: sibling names (/srv/app vs /srv/app-evil), un-normalised input "
                   "(.., symlinks, encodings) or a host like trusted.example.evil.com. Check that "
                   "the value is canonicalised first and that the prefix ends at a separator.")


# ---------------------------------------------------------------- FG002
DENY_NAME_RE = re.compile(
    r"(?i)(deny|denied|block|black|forbid|disallow|reject|banned|unsafe|dangerous|illegal|"
    r"restricted|bad_|_bad|evil|malicious|prohibit|exclude)")


def rule_denylist(fd, hunk, n, line):
    code = code_part(line)
    if not code:
        return None
    lits = literals(code)
    pay = payload_literals(code)
    named = bool(DENY_NAME_RE.search(code)) and (len(lits) >= 2 or len(pay) >= 1)
    listy = len(pay) >= 2
    member = bool(MEMBERSHIP_RE.search(code)) and len(pay) >= 1
    if not (named or listy or member):
        return None
    return finding("FG002", "fix enumerates bad inputs (denylist)", fd.path, n, 1.0, line,
                   "Fixes that list forbidden values are the most common kind to need a second "
                   "fix: encodings, case, alternate separators or an item nobody listed get "
                   "through. Prefer an allowlist or a structural check (parse, then compare).")


# ---------------------------------------------------------------- FG003
STRIP_RE = re.compile(
    r"\.replace\s*\(|\bre\.sub\s*\(|\bstr_replace\s*\(|\bstr_ireplace\s*\(|\bpreg_replace\s*\(|"
    r"strings\.Replace(?:All)?\s*\(|\.gsub!?\s*\(|\.sub!?\s*\(|\.replaceAll\s*\(|"
    r"\.ReplaceAllString\s*\(|\.Replace\s*\(|\.tr\s*\(|\.delete\s*\(")
EMPTY_LIT_RE = re.compile(r"""(['"`])\1""")
JS_STRING_REPLACE_RE = re.compile(r"""\.replace\s*\(\s*(['"`])""")


def rule_strip(fd, hunk, n, line):
    code = code_part(line)
    if not code or not STRIP_RE.search(code):
        return None
    if not payload_literals(code) and "\\.\\." not in code and "/\\.\\./" not in code:
        return None
    if not EMPTY_LIT_RE.search(code):
        return None
    msg = ("The fix deletes a dangerous token instead of rejecting the input. One pass of "
           "removal is undone by nesting ('....//' becomes '../', '<scr<script>ipt>').")
    if fd.language == "js" and JS_STRING_REPLACE_RE.search(code):
        msg += " In JavaScript, .replace with a string pattern removes only the first match."
    return finding("FG003", "strips the bad token instead of rejecting", fd.path, n, 1.0, line, msg)


# ---------------------------------------------------------------- FG004
PY_RE_CALL = re.compile(r"""\bre\.(match|search)\s*\(\s*[rbuRBU]{0,2}(['"])(.*?)(?<!\\)\2""")
JS_TEST_RE = re.compile(r"""/((?:\\/|[^/\n])+)/[gimsuyd]*\s*\.test\s*\(""")
JS_NEW_RE = re.compile(r"""new\s+RegExp\s*\(\s*(['"`])(.*?)(?<!\\)\1""")
GO_RE_CALL = re.compile(r"""(?:MatchString|MustCompile|Compile)\s*\(\s*[`"](.*?)[`"]""")
PHP_RE_CALL = re.compile(r"""\bpreg_match\s*\(\s*(['"])(.)(.*?)\2[a-zA-Z]*\1""")
RUBY_RE = re.compile(r"""(?:=~|\.match\??\s*\(?|!~)\s*/((?:\\/|[^/\n])+)/[mixounse]*""")
VALIDATION_CTX_RE = re.compile(r"\bif\b|\bunless\b|\breturn\b|\bassert\b|\bthrow\b|\braise\b|"
                               r"!|\bnot\b|&&|\|\||\?|\bwhen\b|\bvalid")


def _anchored(pat):
    start = pat.startswith("^") or pat.startswith("\\A") or pat.startswith("(?:^") \
        or pat.startswith("(^")
    end = pat.endswith("$") or pat.endswith("\\Z") or pat.endswith("\\z") or pat.endswith("$)")
    return start, end


def rule_regex(fd, hunk, n, line):
    code = code_part(line)
    if not code or not VALIDATION_CTX_RE.search(code):
        return None
    lang = fd.language
    problem = None
    m = PY_RE_CALL.search(code) if lang == "python" else None
    if m:
        s, e = _anchored(m.group(3))
        if m.group(1) == "search" and not s:
            problem = "re.search finds the pattern anywhere in the input"
        elif not e:
            problem = "re.match anchors only the start; add \\Z or use re.fullmatch"
    if problem is None and lang == "js":
        m = JS_TEST_RE.search(code) or JS_NEW_RE.search(code)
        if m:
            pat = m.group(1) if m.re is JS_TEST_RE else m.group(2)
            s, e = _anchored(pat)
            if not (s and e):
                problem = "the regex is not anchored at both ends, so a substring match passes"
    if problem is None and lang == "go":
        m = GO_RE_CALL.search(code)
        if m:
            s, e = _anchored(m.group(1))
            if not (s and e):
                problem = "Go regexp matches substrings unless anchored with ^ and $"
    if problem is None and lang == "php":
        m = PHP_RE_CALL.search(code)
        if m:
            s, e = _anchored(m.group(3))
            if not (s and e):
                problem = "preg_match is not anchored at both ends"
    if problem is None and lang == "ruby":
        m = RUBY_RE.search(code)
        if m:
            pat = m.group(1)
            if ("^" in pat or "$" in pat) and "\\A" not in pat and "\\z" not in pat:
                problem = "in Ruby ^ and $ match at any line break; use \\A and \\z"
    if problem is None:
        return None
    return finding("FG004", "validation regex can match part of the input", fd.path, n, 0.8, line,
                   "A validation regex added by a security fix: " + problem + ".")


# ---------------------------------------------------------------- FG005
ADDR_LITS = ("localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "::1", "[::1]",
             "metadata.google.internal", "127.", "169.254.", "10.", "192.168.", "fd00:")
IP_API_RE = re.compile(r"ipaddress|is_private|is_loopback|is_link_local|is_reserved|is_global|"
                       r"ParseIP|ParseAddr|IsLoopback|IsPrivate|isLoopbackAddress|isSiteLocal|"
                       r"isAnyLocal|InetAddress|ipaddr|netaddr|is-ip|ip-address|IPAddress")


def rule_address(fd, hunk, n, line):
    code = code_part(line)
    if not code:
        return None
    hit = [l for l in literals(code) if l.lower() in ADDR_LITS or l.lower().startswith(("127.", "169.254."))]
    if not hit:
        return None
    if not (COMPARE_RE.search(code) or MEMBERSHIP_RE.search(code) or DENY_NAME_RE.search(code)):
        return None
    ctx = "\n".join(t for _, t in hunk.text_new())
    w = 0.5 if IP_API_RE.search(ctx) else 1.0
    return finding("FG005", "blocks internal addresses by literal", fd.path, n, w, line,
                   "SSRF fixes that compare hostnames or IPs as strings are routinely bypassed "
                   "by other spellings (2130706433, 0x7f.1, [::ffff:127.0.0.1], 127.1), DNS names "
                   "that resolve inside, and redirects. Resolve, then check the address class "
                   "on every hop.")


# ---------------------------------------------------------------- FG006
CASE_LITS = ("javascript:", "vbscript:", "data:", "file:", "<script", "<iframe", "<svg",
             "onerror", "onload")
CASEFOLD_RE = re.compile(r"lower\s*\(|toLowerCase|casefold|EqualFold|strtolower|downcase|"
                         r"equalsIgnoreCase|IGNORECASE|re\.I\b|\(\?i\)|/[a-z]*i[a-z]*\s*\.test|"
                         r"ToLower|ToLowerInvariant|OrdinalIgnoreCase|strcasecmp|stricmp|\bilike\b")


def rule_case(fd, hunk, n, line):
    code = code_part(line)
    if not code:
        return None
    hit = [l for l in literals(code)
           if l.lower().strip().startswith(SCHEME_TOKENS)
           or any(t in l.lower() for t in CASE_LITS[4:])]
    if not hit:
        return None
    if not (COMPARE_RE.search(code) or MEMBERSHIP_RE.search(code)):
        return None
    ctx = "\n".join(t for _, t in hunk.text_new())
    if CASEFOLD_RE.search(ctx):
        return None
    return finding("FG006", "scheme or tag compared case-sensitively", fd.path, n, 0.8, line,
                   "Browsers and URL parsers fold case and drop whitespace and control "
                   "characters (JaVaScRiPt:, java\\tscript:). Compare after parsing and "
                   "lower-casing, or allowlist schemes.")


# ---------------------------------------------------------------- FG008
OFF_DEFAULT_RE = re.compile(
    r"(?i)\b\w*(safe|strict|secure|sandbox|validat|verif|protect|restrict|sanitiz|sanitis|escape|"
    r"harden|enforce)\w*\s*(?::\s*\w+\s*)?[:=]\s*(False|off)\b")
ON_DEFAULT_RE = re.compile(
    r"(?i)\b\w*(allow|unsafe|insecure|dangerous|legacy|trust|skip_?verif|disable_?(check|valid|verif|secur))"
    r"\w*\s*(?::\s*\w+\s*)?[:=]\s*(True|on)\b")


def rule_off_default(fd, hunk, n, line):
    code = code_part(line)
    if not code:
        return None
    if not (OFF_DEFAULT_RE.search(code) or ON_DEFAULT_RE.search(code)):
        return None
    return finding("FG008", "new protection is off by default", fd.path, n, 0.6, line,
                   "The fix seems to add a switch whose default keeps the old behaviour. Users "
                   "who do not opt in stay exposed, and opt-in fixes are often followed by a "
                   "second advisory that makes them the default.")


# ---------------------------------------------------------------- FG009
PARTIAL_RE = re.compile(
    r"(?i)\b(TODO|FIXME|XXX|HACK)\b|\bfor now\b|\btemporar|\bpartial(ly)?\b|"
    r"\bnot (yet )?(fully|all|every|complete)|\bstill (vulnerable|possible|allows?|exploitable)|"
    r"\bworkaround\b|\bbest[- ]effort\b|\bdoes not (cover|handle|protect|prevent)|"
    r"\bknown limitation|\bmitigat(es|ion) (only|some|part)|\bin most cases\b")


def rule_partial(fd, hunk, n, line):
    is_doc = (fd.path or "").lower().endswith(DOC_EXT)
    if not is_doc and not is_comment(line):
        return None
    if not PARTIAL_RE.search(line):
        return None
    return finding("FG009", "the change says the fix is partial", fd.path, n, 0.7, line,
                   "A comment or note in the fix admits remaining cases. Write down what is "
                   "still open and track it; these notes often name the next advisory.")


# ---------------------------------------------------------------- FG010
DECODE_RE = re.compile(r"unquote|decodeURI|urldecode|rawurldecode|\bunescape\s*\(|PathUnescape|"
                       r"QueryUnescape|URLDecoder|CGI\.unescape|b64decode|\batob\s*\(|"
                       r"html\.unescape|unicodedata\.normalize|html_entity_decode")
BOUND_RE = re.compile(r"range\s*\(\s*\d{1,2}\s*\)|\bMAX_[A-Z_]*(DEPTH|ITER|PASS|ROUND|LOOP|DECODE)|"
                      r"(?i:max_?(depth|iter|iterations|passes|rounds|loops|decode)\w*\s*[:=]\s*\d+)|"
                      r"\d+\.times\b|\b(for|while)\b[^\n]*<\s*=?\s*\d{1,2}\b")


def rule_bounded_decode(fd, hunk):
    added = hunk.added()
    text = "\n".join(t for _, t in hunk.text_new())
    if not DECODE_RE.search(text):
        return None
    for n, t in added:
        if BOUND_RE.search(t):
            return finding("FG010", "decode loop with a fixed bound", fd.path, n, 0.8, t,
                           "The fix decodes or normalises input a fixed number of times. Input "
                           "encoded one more time than the bound passes through. Reject input "
                           "that still changes after the last pass.")
    return None


LINE_RULES = (rule_prefix, rule_denylist, rule_strip, rule_regex, rule_address, rule_case,
              rule_off_default)

# ---------------------------------------------------------------- FG007 + FG100 helpers
GUARD_CALL_RE = re.compile(
    r"\b("
    r"(?:is|has|can|must|check|allow|deny|safe|guard|permit|require|assert)(?:_|[A-Z])[A-Za-z0-9_]*"
    r"|(?:validate|verify|ensure|sanitize|sanitise|escape|secure|normalize|normalise|authorize|"
    r"authorise|restrict|reject|forbid|check|safe)[A-Za-z0-9_]*"
    r"|realpath|secure_filename|htmlspecialchars|filter_var|encodeURIComponent|quote_plus"
    r")\s*\(")
GUARD_STOP = {
    "isinstance", "issubclass", "isEmpty", "isNaN", "isArray", "isString", "isNumber",
    "isFunction", "isObject", "isNull", "isUndefined", "isNil", "hasattr", "hasOwnProperty",
    "has_key", "is_a", "is_null", "is_string", "is_array", "is_numeric", "is_int", "isdigit",
    "isalnum", "isalpha", "isspace", "islower", "isupper", "is_empty", "isBlank", "isDefined",
    "require", "require_once", "requireNonNull", "assert", "assertEqual", "assertEquals",
    "assertTrue", "assertFalse", "assertIn", "assertRaises", "assert_eq", "assert_ne",
    "is_some", "is_none", "is_ok", "is_err", "isPresent", "isInteger", "isFinite",
    "hasNext", "has", "is", "can", "clean", "cleanup", "check_output", "check_call",
    "ensure_ascii", "isoformat", "is_file", "is_dir", "isfile", "isdir", "isNotEmpty",
    "hasLength", "hasText", "hasItems", "must", "checkNotNull", "isRequired", "checkout",
    "checked", "checkbox", "checksum", "escaped", "verified", "secured",
}
SINKS = [
    ("open", re.compile(r"(?<![\w.])open\s*\(|\bfopen\s*\(|\bos\.open\s*\(|\bio\.open\s*\(")),
    ("send_file", re.compile(r"\bsend_file\s*\(|\bsend_from_directory\s*\(|\bsendFile\s*\(|\bFileResponse\s*\(")),
    ("fs_read_write", re.compile(r"\b(?:fs\.)?(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|"
                                 r"createWriteStream|unlink|unlinkSync|rmSync|readdir|readdirSync)\s*\(")),
    ("os_file", re.compile(r"\bos\.(?:remove|unlink|rename|makedirs|mkdir|listdir|scandir|walk)\s*\(|"
                           r"\bshutil\.(?:copy\w*|move|rmtree)\s*\(|\bos\.ReadFile\s*\(|\bos\.WriteFile\s*\(|"
                           r"\bos\.(?:Open|Create|Remove|RemoveAll)\s*\(|\bioutil\.ReadFile\s*\(")),
    ("path_join", re.compile(r"\bos\.path\.join\s*\(|\bpath\.join\s*\(|\bfilepath\.Join\s*\(|\bPaths\.get\s*\(|"
                             r"\bnew\s+File\s*\(|\bFile\.join\s*\(|\bPath\.Combine\s*\(")),
    ("archive_extract", re.compile(r"\bextractall\s*\(|\bextract\s*\(|\bZipFile\s*\(|\btarfile\.open\s*\(|"
                                   r"\bunzip\w*\s*\(|\bextractTo\s*\(")),
    ("process", re.compile(r"\bsubprocess\.\w+\s*\(|\bos\.system\s*\(|\bos\.popen\s*\(|\bexec\.Command\s*\(|"
                           r"\bchild_process\b|\bexecSync\s*\(|\bspawn\s*\(|\bspawnSync\s*\(|\bexecFile\s*\(|"
                           r"\bRuntime\.getRuntime\(\)\.exec\s*\(|\bProcessBuilder\s*\(|\bshell_exec\s*\(|"
                           r"\bpassthru\s*\(|\bproc_open\s*\(|\bpopen\s*\(|\bsystem\s*\(|`[^`]*\$\{")),
    ("eval", re.compile(r"(?<![\w.])eval\s*\(|(?<![\w.])exec\s*\(|\bnew\s+Function\s*\(|(?<![\w.])compile\s*\(|"
                        r"\bvm\.run\w*\s*\(|\binstance_eval\b|\bclass_eval\b|\bsetTimeout\s*\(\s*['\"]")),
    ("deserialize", re.compile(r"\bpickle\.loads?\s*\(|\byaml\.load\s*\(|\bunserialize\s*\(|\bMarshal\.load\s*\(|"
                               r"\bObjectInputStream\s*\(|\bjsonpickle\.decode\s*\(|\bdill\.loads?\s*\(|"
                               r"\btorch\.load\s*\(")),
    ("http_fetch", re.compile(r"\brequests\.(?:get|post|put|request|head)\s*\(|\burlopen\s*\(|\bhttpx\.\w+\s*\(|"
                              r"(?<![\w.])fetch\s*\(|\baxios(?:\.\w+)?\s*\(|\bhttp\.(?:Get|Post|NewRequest)\s*\(|"
                              r"\bcurl_exec\s*\(|\bfile_get_contents\s*\(|\bNet::HTTP\b|\bURI\.open\s*\(|"
                              r"\bHttpClient\b|\bgot\s*\(|\bhttp\.request\s*\(")),
    ("html_sink", re.compile(r"\.innerHTML\s*=|\bdangerouslySetInnerHTML\b|\bv-html\b|\bhtml_safe\b|\braw\s*\(|"
                             r"\bmark_safe\s*\(|\bMarkup\s*\(|\|\s*safe\b|\bdocument\.write\s*\(|"
                             r"\.outerHTML\s*=|\binsertAdjacentHTML\s*\(|\brender_template_string\s*\(")),
    ("redirect", re.compile(r"\bredirect\s*\(|\bres\.redirect\s*\(|\bRedirect\s*\(|\bredirect_to\b|"
                            r"\bHttpResponseRedirect\s*\(|\bsendRedirect\s*\(|\bheader\s*\(\s*['\"]Location")),
    ("sql", re.compile(r"\.execute\s*\(\s*f?['\"]|\.raw\s*\(|\bcursor\.execute\s*\(|\.query\s*\(\s*[`'\"]|"
                       r"\bdb\.Exec\s*\(|\bdb\.Query\s*\(|\bcreateQuery\s*\(|\bmysqli_query\s*\(|"
                       r"\bRawSQL\s*\(|\bextra\s*\(\s*where")),
    ("template", re.compile(r"\bTemplate\s*\(|\bfrom_string\s*\(|\bJinja2?\b|\bejs\.render\s*\(|"
                            r"\bHandlebars\.compile\s*\(|\bERB\.new\s*\(")),
    ("proto_merge", re.compile(r"\bmerge\s*\(|\bdeepMerge\s*\(|\bextend\s*\(|\bObject\.assign\s*\(|"
                               r"\bset\s*\(\s*\w+\s*,\s*\w+|\bdefaultsDeep\s*\(|\bunflatten\s*\(")),
    ("memory", re.compile(r"\bmemcpy\s*\(|\bstrcpy\s*\(|\bstrcat\s*\(|\bsprintf\s*\(|\bmemmove\s*\(|"
                          r"\bgets\s*\(|\bstrncpy\s*\(|\balloca\s*\(")),
]
SKIP_DIRS = {".git", "node_modules", "vendor", "third_party", "dist", "build", "__pycache__",
             ".venv", "venv", ".tox", "target", ".mypy_cache", "site-packages"}
GUARD_WINDOW_BEFORE = 12
GUARD_WINDOW_AFTER = 2
MAX_FILE_BYTES = 1_000_000
MAX_LINE_CHARS = 2000
MAX_SCAN_FILES = 4000


def guard_names(lines):
    out = []
    for t in lines:
        for m in GUARD_CALL_RE.finditer(t):
            name = m.group(1)
            if name in GUARD_STOP or len(name) < 5:
                continue
            if name not in out:
                out.append(name)
    return out


def sinks_in(text):
    return [key for key, rx in SINKS if rx.search(text)]


def _near_sinks(hunk, guard_line_nos, radius=4):
    """Sink keys on added or context lines within `radius` of an added guard line."""
    keys = []
    for n, t in hunk.text_new():
        if n is None:
            continue
        if any(abs(n - g) <= radius for g in guard_line_nos):
            for k in sinks_in(t):
                if k not in keys:
                    keys.append(k)
    return keys


def _read_lines(path):
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except (OSError, ValueError):
        return None


def sibling_sinks(files, repo_dir, max_report=20):
    """Find call sites of the patched sink (same file, then same directory) that
    have none of the fix's new guard calls nearby. Works on the post-fix tree."""
    results = []
    scanned = 0
    seen_dirs = set()
    for fd in files:
        if not fd.is_source or not fd.hunks:
            continue
        plan = []  # (guards, sink keys)
        for h in fd.hunks:
            added = h.added()
            guards = guard_names([t for _, t in added])
            if not guards:
                continue
            gl = [n for n, t in added if any(g + "(" in t.replace(" (", "(") for g in guards)]
            keys = _near_sinks(h, gl)
            if keys:
                plan.append((guards, keys))
        if not plan:
            continue
        lang = fd.language
        own = os.path.normpath(os.path.join(repo_dir, fd.path))
        d = os.path.dirname(own)
        candidates = [own]
        if d not in seen_dirs and os.path.isdir(d):
            seen_dirs.add(d)
            try:
                for name in sorted(os.listdir(d)):
                    p = os.path.join(d, name)
                    if p != own and os.path.isfile(p) and _diff.language_of(name) == lang \
                            and not _diff.is_test_path(os.path.relpath(p, repo_dir).replace(os.sep, "/")):
                        candidates.append(p)
            except OSError:
                pass
        all_guards = sorted({g for gs, _ in plan for g in gs})
        all_keys = sorted({k for _, ks in plan for k in ks})
        sink_rx = [(k, rx) for k, rx in SINKS if k in all_keys]
        for p in candidates:
            if scanned >= MAX_SCAN_FILES:
                break
            lines = _read_lines(p)
            scanned += 1
            if lines is None:
                continue
            rel = os.path.relpath(p, repo_dir).replace(os.sep, "/")
            for i, t in enumerate(lines):
                if len(t) > MAX_LINE_CHARS:
                    continue
                if is_comment(t) and not code_part(t):
                    continue
                keys = [k for k, rx in sink_rx if rx.search(t)]
                if not keys:
                    continue
                lo = max(0, i - GUARD_WINDOW_BEFORE)
                hi = min(len(lines), i + GUARD_WINDOW_AFTER + 1)
                window = "\n".join(lines[lo:hi])
                if any(g in window for g in all_guards):
                    continue
                results.append({"path": rel, "line": i + 1, "sinks": keys,
                                "same_file": p == own, "guards_missing": all_guards,
                                "evidence": t.strip()[:200]})
    results.sort(key=lambda r: (not r["same_file"], r["path"], r["line"]))
    return results[:max_report], len(results), scanned


# ---------------------------------------------------------------- driver
def check_diff(diff_text, repo_dir=None):
    files = _diff.parse(diff_text)
    findings = []
    src = [f for f in files if f.is_source]
    tests = [f for f in files if f.language is not None and f.is_test]
    for fd in files:
        lang = fd.language
        is_doc = (fd.path or "").lower().endswith(DOC_EXT)
        if fd.binary or (lang is None and not is_doc):
            continue
        if fd.is_test and not is_doc:
            continue
        for h in fd.hunks:
            for n, t in h.added():
                if len(t) > MAX_LINE_CHARS:
                    continue
                if lang is not None:
                    for r in LINE_RULES:
                        f = r(fd, h, n, t)
                        if f:
                            findings.append(f)
                f = rule_partial(fd, h, n, t)
                if f:
                    findings.append(f)
            if lang is not None:
                f = rule_bounded_decode(fd, h)
                if f:
                    findings.append(f)
    # FG007 spot fix: one source file, few added lines, adds a guard
    added_src = sum(f.n_added() for f in src)
    if len(src) == 1 and 0 < added_src <= 12:
        g = guard_names([t for _, t in src[0].added()])
        if g:
            n0 = src[0].added()[0][0] if src[0].added() else None
            findings.append(finding("FG007", "spot fix at one call site", src[0].path, n0, 0.5,
                                    ", ".join(g[:3]),
                                    "The fix adds a check in one place. Ask whether every other "
                                    "path that reaches the same sink gets the same check."))
    siblings, n_sib, scanned = [], 0, 0
    if repo_dir:
        siblings, n_sib, scanned = sibling_sinks(files, repo_dir)
        if siblings:
            same = any(s["same_file"] for s in siblings)
            top = siblings[0]
            findings.append(finding(
                "FG100", "other calls to the patched sink lack the new check", top["path"],
                top["line"], 1.0 if same else 0.8, top["evidence"],
                "%d call site(s) of the same sink in the patched file or its directory have none "
                "of the fix's new guard calls (%s) nearby. Incomplete fixes most often leave "
                "exactly such a sibling path open." % (n_sib, ", ".join(top["guards_missing"][:4]))))
    return summarize(findings, files, src, tests, siblings, n_sib, scanned, repo_dir is not None)


def summarize(findings, files, src, tests, siblings, n_sib, scanned, repo_mode):
    best = {}
    for f in findings:
        if f["rule"] not in best or f["weight"] > best[f["rule"]]:
            best[f["rule"]] = f["weight"]
    score = round(sum(best.values()), 3)
    if score >= 1.5:
        level = "high"
    elif score >= 0.7:
        level = "medium"
    elif score > 0:
        level = "low"
    else:
        level = "none"
    return {
        "score": score,
        "level": level,
        "rules_fired": sorted(best),
        "findings": findings,
        "siblings": siblings,
        "siblings_total": n_sib,
        "repo_mode": repo_mode,
        "repo_files_scanned": scanned,
        "files_changed": len(files),
        "source_files_changed": len(src),
        "test_files_changed": len(tests),
        "source_lines_added": sum(f.n_added() for f in src),
        "source_lines_removed": sum(f.n_removed() for f in src),
    }
