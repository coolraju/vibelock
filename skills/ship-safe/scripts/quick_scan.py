#!/usr/bin/env python3
"""ship-safe quick scanner.

Finds common security mistakes in AI-built ("vibe-coded") web apps:
leaked secrets, open database rules, missing row-level security,
exposed source maps, debug mode, risky CORS and injection patterns.

Results are leads to confirm, not final verdicts.
Standard library only. Usage:

    python3 quick_scan.py [PATH] [--json] [--fail-on critical|high|medium|low|none]
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITIES = ["critical", "high", "medium", "low"]
SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}

SKIP_DIRS = {
    "node_modules", ".git", ".next", ".nuxt", ".svelte-kit", ".turbo", ".vercel",
    ".venv", "venv", "env", "__pycache__", "vendor", "coverage", ".cache",
    ".idea", ".vscode", "target",
}
TEXT_EXTS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro",
    ".html", ".htm", ".py", ".go", ".rb", ".php", ".java", ".kt", ".swift",
    ".dart", ".json", ".yaml", ".yml", ".toml", ".sql", ".rules", ".env", ".sh",
    ".txt", ".md", ".cfg", ".ini", ".conf", ".tf",
}
WEB_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte", ".astro", ".html", ".htm"}
CLIENT_DIRS = {"src", "app", "pages", "components", "public", "client", "frontend",
               "web", "static", "assets", "views", "lib", "hooks", "dist", "build", "out"}
SERVER_MARKERS = {"api", "server", "functions", "backend", "routes", "middleware",
                  "actions", "migrations", "scripts", "workers"}
SERVER_FILE_RE = re.compile(r"(route|server|middleware|\.server|action)s?\.(t|j)sx?$")
MAX_BYTES = 2_000_000


@dataclass
class Finding:
    severity: str
    rule: str
    title: str
    file: str
    line: int
    evidence: str
    fix: str


def mask(value: str) -> str:
    value = value.strip()
    if len(value) <= 6:
        return "****"
    return f"{value[:4]}…({len(value)} chars)"


def is_env_file(path: Path) -> bool:
    name = path.name.lower()
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def is_env_example(path: Path) -> bool:
    name = path.name.lower()
    return is_env_file(path) and any(t in name for t in ("example", "sample", "template", "dist"))


def is_client_file(rel: Path, text: str) -> bool:
    """Best guess: is this file shipped to the browser?"""
    if rel.suffix.lower() not in WEB_EXTS:
        return False
    if rel.suffix.lower() in {".html", ".htm"}:
        return True
    head = text[:300]
    if "'use client'" in head or '"use client"' in head:
        return True
    if "'use server'" in head or '"use server"' in head:
        return False
    parts = {p.lower() for p in rel.parts[:-1]}
    if parts & SERVER_MARKERS or SERVER_FILE_RE.search(rel.name.lower()):
        return False
    return bool(parts & CLIENT_DIRS)


# ---------------------------------------------------------------- secret rules
SECRET_PATTERNS = [
    ("anthropic-key", "Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", "OpenAI API key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
    ("stripe-secret", "Stripe secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("aws-access-key", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", "GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,}")),
    ("slack-token", "Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("supabase-secret", "Supabase secret key", re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{10,}")),
    ("private-key", "Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("db-url-password", "Database URL with password",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis)://[^:\s/'\"@]+:[^@\s'\"]{3,}@[^\s'\"]+")),
]
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
PUBLIC_ENV_SECRET_RE = re.compile(
    r"\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_|NUXT_PUBLIC_|GATSBY_)"
    r"[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|OPENAI|ANTHROPIC|STRIPE_SECRET|"
    r"DATABASE_URL|DB_URL|ADMIN|WEBHOOK)[A-Z0-9_]*"
)


def jwt_role(token: str) -> str | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        return data.get("role")
    except Exception:
        return None


# ------------------------------------------------------------ line-based rules
# (rule id, severity, title, regex, applies-to predicate, fix)
def _any(rel: Path, text: str) -> bool:
    return True


def _rules_file(rel: Path, text: str) -> bool:
    n = rel.name.lower()
    return n.endswith(".rules") or n in {"firestore.rules", "storage.rules"}


def _rtdb_rules(rel: Path, text: str) -> bool:
    n = rel.name.lower()
    return n in {"database.rules.json", "database.json"} or (n.endswith(".json") and '".read"' in text)


def _code(rel: Path, text: str) -> bool:
    return rel.suffix.lower() in TEXT_EXTS - {".md", ".txt", ".json", ".env"} and not is_env_file(rel)


def _py(rel: Path, text: str) -> bool:
    return rel.suffix.lower() == ".py"


def _web(rel: Path, text: str) -> bool:
    return rel.suffix.lower() in WEB_EXTS


LINE_RULES = [
    ("browser-ai-client", "high", "AI SDK used directly in the browser",
     re.compile(r"dangerouslyAllowBrowser\s*:\s*true"), _web,
     "Move AI calls to a server route that checks login and rate-limits. See references/secrets.md."),
    ("firebase-open-rules", "critical", "Firebase rules allow anyone",
     re.compile(r"allow\s+[a-z ,]+:\s*if\s+true\s*;"), _rules_file,
     "Restrict to the owner: `if request.auth != null && request.auth.uid == userId`. See references/database-access.md."),
    ("firebase-test-mode", "high", "Firebase rules in test mode (time-limited open access)",
     re.compile(r"request\.time\s*<\s*timestamp\.date"), _rules_file,
     "Replace test-mode rules with per-user rules before launch."),
    ("firebase-auth-only", "medium", "Firebase rule only checks login, not ownership",
     re.compile(r"if\s+request\.auth\s*!=\s*null\s*;"), _rules_file,
     "Any signed-in user can access this data. Also compare request.auth.uid with the document owner."),
    ("rtdb-open-rules", "critical", "Realtime Database rules allow anyone",
     re.compile(r"\"\.(?:read|write)\"\s*:\s*(?:true|\"true\")"), _rtdb_rules,
     "Set rules per path using auth.uid. See references/database-access.md."),
    ("sql-injection-template", "high", "SQL built with string interpolation",
     re.compile(r"`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{", re.I), _code,
     "Use parameters: db.query('... WHERE id = $1', [id])."),
    ("sql-injection-fstring", "high", "SQL built with an f-string or .format()",
     re.compile(r"\bf[\"'](?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*\{|[\"'](?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*\.format\(", re.I), _code,
     "Use parameters: cur.execute('... WHERE id = %s', (id,))."),
    ("sql-injection-concat", "high", "SQL built with string concatenation",
     re.compile(r"\"(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"\n]*\"\s*\+\s*[A-Za-z_]|'(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\n]*'\s*\+\s*[A-Za-z_]", re.I), _code,
     "Use parameterized queries instead of +."),
    ("prisma-raw-unsafe", "high", "Unsafe raw SQL call",
     re.compile(r"\$(?:queryRawUnsafe|executeRawUnsafe)\s*\("), _code,
     "Use $queryRaw with a tagged template, which parameterizes values."),
    ("xss-html-sink", "medium", "Raw HTML rendering (possible XSS)",
     re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=|\bv-html\s*=|\{@html\s"), _web,
     "Sanitize with DOMPurify before rendering, or render as text."),
    ("user-id-from-request", "medium", "User ID taken from the request instead of the session",
     re.compile(r"\{[^}\n]*\b(?:userId|user_id|ownerId|owner_id)\b[^}\n]*\}\s*=\s*(?:await\s+)?(?:req\.body|req\.query|request\.body|req\.json\(\)|request\.json\(\))"
                r"|\b(?:req|request)\.(?:body|query)\.(?:userId|user_id|ownerId|owner_id)\b"), _code,
     "Read the user ID from the verified session on the server. See references/auth.md."),
    ("next-source-maps", "medium", "Production browser source maps enabled",
     re.compile(r"productionBrowserSourceMaps\s*:\s*true"), _any,
     "Set productionBrowserSourceMaps: false. See references/build-and-deploy.md."),
    ("vite-source-maps", "medium", "Build source maps enabled",
     re.compile(r"\bsourcemap\s*:\s*true"), _web,
     "Use sourcemap: false, or 'hidden' and upload maps privately to your error tracker."),
    ("django-debug", "medium", "Django DEBUG = True",
     re.compile(r"^\s*DEBUG\s*=\s*True\b"), _py,
     "Read DEBUG from an environment variable and default to False."),
    ("flask-debug", "medium", "Flask debug mode",
     re.compile(r"\.run\([^)]*debug\s*=\s*True"), _py,
     "Never run with debug=True in production. The debugger allows remote code execution."),
    ("cors-wildcard-credentials", "high", "CORS allows any origin together with credentials",
     re.compile(r"origin\s*:\s*(?:['\"]\*['\"]|true\b)"), _code,
     "List your real front-end origins explicitly when credentials are used."),
]


# ------------------------------------------------------------------ scanning
class Scanner:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.findings: list[Finding] = []
        self._seen: set[tuple] = set()
        self.files_scanned = 0

    def add(self, sev, rule, title, rel, line, evidence, fix):
        key = (rule, str(rel), line)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(sev, rule, title, str(rel), line, evidence, fix))

    def iter_files(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                p = Path(dirpath) / name
                yield p

    def run(self):
        sql_files: list[tuple[Path, str]] = []
        env_files: list[Path] = []
        for path in self.iter_files():
            rel = path.relative_to(self.root)
            suffix = path.suffix.lower()

            if suffix == ".map":
                parts = {p.lower() for p in rel.parts}
                if parts & {"public", "dist", "build", "out", "static"}:
                    self.add("medium", "source-map-file", "Source map file in a published folder",
                             rel, 0, path.name,
                             "Source maps reveal your original code. Remove them from public output.")
                continue

            if is_env_file(path) and not is_env_example(path):
                env_files.append(rel)

            if suffix not in TEXT_EXTS and not is_env_file(path) and path.name not in {"Dockerfile"}:
                continue
            try:
                if path.stat().st_size > MAX_BYTES:
                    continue
                raw = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:4096]:
                continue
            text = raw.decode("utf-8", errors="ignore")
            self.files_scanned += 1
            self.scan_text(rel, text)
            if suffix == ".sql":
                sql_files.append((rel, text))

        self.check_env_files(env_files)
        self.check_supabase_rls(sql_files)
        self.findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.file, f.line))
        return self.findings

    def scan_text(self, rel: Path, text: str):
        env = is_env_file(rel)
        client = is_client_file(rel, text)
        cors_file_has_credentials = bool(re.search(r"credentials\s*:\s*true", text))

        for lineno, line in enumerate(text.splitlines(), start=1):
            if len(line) > 5000:
                line = line[:5000]

            # Public-prefixed env var holding a secret
            for m in PUBLIC_ENV_SECRET_RE.finditer(line):
                self.add("high", "public-env-secret", "Secret in a browser-exposed environment variable",
                         rel, lineno, m.group(0),
                         "Variables with NEXT_PUBLIC_/VITE_/REACT_APP_ prefixes are bundled into the browser. "
                         "Remove the prefix, use it only on the server, and rotate the key.")

            # Hard-coded secrets (skip real .env files: secrets are expected there)
            if not env or is_env_example(rel):
                for rule, title, rx in SECRET_PATTERNS:
                    for m in rx.finditer(line):
                        sev = "critical" if client else "high"
                        where = "in browser code" if client else "hard-coded in source"
                        self.add(sev, rule, f"{title} {where}", rel, lineno, mask(m.group(0)),
                                 "Rotate this key now, then move it to a server-side environment variable.")
                for m in JWT_RE.finditer(line):
                    if jwt_role(m.group(0)) == "service_role":
                        sev = "critical" if client else "high"
                        self.add(sev, "supabase-service-role",
                                 "Supabase service_role key " + ("in browser code" if client else "hard-coded in source"),
                                 rel, lineno, mask(m.group(0)),
                                 "The service role key bypasses all RLS. Use the anon key in the browser, "
                                 "keep service_role server-only, and rotate it.")

            is_comment = line.lstrip().startswith(("//", "#", "--", "/*", "*"))
            if client and not is_comment and re.search(r"\bservice_role\b|SERVICE_ROLE", line):
                self.add("critical", "service-role-in-client", "Service role key referenced in browser code",
                         rel, lineno, line.strip()[:120],
                         "Never use the service role key in the browser. Use the anon key plus RLS.")

            for rule, sev, title, rx, pred, fix in LINE_RULES:
                if rule == "cors-wildcard-credentials" and not cors_file_has_credentials:
                    continue
                if rule == "xss-html-sink" and "DOMPurify" in text:
                    continue
                if pred(rel, text) and rx.search(line):
                    self.add(sev, rule, title, rel, lineno, line.strip()[:120], fix)

    def check_env_files(self, env_files: list[Path]):
        if not env_files:
            return
        tracked: set[str] = set()
        is_git = (self.root / ".git").exists()
        if is_git:
            try:
                out = subprocess.run(["git", "-C", str(self.root), "ls-files"],
                                     capture_output=True, text=True, timeout=20)
                tracked = set(out.stdout.splitlines())
            except Exception:
                is_git = False
        gitignore = self.root / ".gitignore"
        ignored = gitignore.exists() and re.search(r"^\s*\.env", gitignore.read_text(errors="ignore"), re.M)

        for rel in env_files:
            if is_git and rel.as_posix() in tracked:
                self.add("critical", "env-committed", ".env file is committed to git", rel, 0, rel.name,
                         "Remove it (git rm --cached), add .env* to .gitignore, and rotate every secret in it.")
            elif not ignored:
                self.add("high", "env-not-ignored", ".env file is not covered by .gitignore", rel, 0, rel.name,
                         "Add `.env*` and `!.env.example` to .gitignore before your next commit.")

    def check_supabase_rls(self, sql_files: list[tuple[Path, str]]):
        if not sql_files:
            return
        all_sql = "\n".join(t for _, t in sql_files)
        create_rx = re.compile(
            r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?(public)\"?\.)?\"?([a-z_][a-z0-9_]*)\"?",
            re.I)
        rls_on = {m.group(1).lower() for m in re.finditer(
            r"alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?(?:\"?public\"?\.)?\"?([a-z_][a-z0-9_]*)\"?\s+"
            r"enable\s+row\s+level\s+security", all_sql, re.I)}

        for rel, text in sql_files:
            for m in create_rx.finditer(text):
                # Skip tables in other schemas (auth.users, storage.objects, private.x)
                if text[m.end():m.end() + 2].lstrip('"').startswith("."):
                    continue
                table = m.group(2).lower()
                if table not in rls_on:
                    line = text.count("\n", 0, m.start()) + 1
                    self.add("critical", "supabase-no-rls",
                             f"Table '{table}' has no row-level security", rel, line, f"create table {table}",
                             f"Add: alter table {table} enable row level security; plus policies using auth.uid(). "
                             "Without RLS, anyone with the public anon key can read and change every row.")

            for m in re.finditer(r"create\s+policy[^;]*;", text, re.I | re.S):
                stmt = m.group(0)
                line = text.count("\n", 0, m.start()) + 1
                open_using = re.search(r"using\s*\(\s*true\s*\)", stmt, re.I)
                open_check = re.search(r"with\s+check\s*\(\s*true\s*\)", stmt, re.I)
                cmd = re.search(r"\bfor\s+(select|insert|update|delete|all)\b", stmt, re.I)
                cmd = cmd.group(1).lower() if cmd else "all"
                if (open_using or open_check) and cmd != "select":
                    self.add("high", "supabase-open-write-policy",
                             f"Policy lets anyone {cmd} rows", rel, line, " ".join(stmt.split())[:120],
                             "Restrict with auth.uid() = owner_id in USING and WITH CHECK.")
                elif open_using and cmd == "select":
                    self.add("medium", "supabase-open-read-policy",
                             "Policy lets anyone read every row", rel, line, " ".join(stmt.split())[:120],
                             "Fine only if this data is meant to be public. Otherwise restrict with auth.uid().")


# -------------------------------------------------------------------- output
def print_report(scanner: Scanner, findings: list[Finding]):
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    print(f"ship-safe quick scan: {scanner.root}")
    print(f"Files scanned: {scanner.files_scanned}")
    print("Findings: " + "  ".join(f"{SEV_ICON[s]} {s}: {counts[s]}" for s in SEVERITIES))
    print()
    if not findings:
        print("No pattern matches. This does not prove the app is safe: still review auth, "
              "ownership checks and database rules by hand.")
        return
    current = None
    for f in findings:
        if f.severity != current:
            current = f.severity
            print(f"== {SEV_ICON[current]} {current.upper()} ==")
        loc = f"{f.file}:{f.line}" if f.line else f.file
        print(f"- [{f.rule}] {f.title}\n    at  {loc}\n    saw {f.evidence}\n    fix {f.fix}")
    print()
    print("These are pattern matches. Confirm each one before acting, and rotate any exposed key.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ship-safe quick security scan for AI-built apps")
    ap.add_argument("path", nargs="?", default=".", help="project folder (default: current folder)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--fail-on", default="high", choices=SEVERITIES + ["none"],
                    help="exit with code 1 if a finding at this severity or worse exists (default: high)")
    args = ap.parse_args(argv)

    root = Path(args.path)
    if not root.is_dir():
        print(f"Not a folder: {root}", file=sys.stderr)
        return 2

    scanner = Scanner(root)
    findings = scanner.run()

    if args.json:
        print(json.dumps({"root": str(scanner.root), "files_scanned": scanner.files_scanned,
                          "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print_report(scanner, findings)

    if args.fail_on == "none":
        return 0
    limit = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) <= limit for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
