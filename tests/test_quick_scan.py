"""Tests for the ship-safe quick scanner. Run: python3 -m unittest discover tests"""

import base64
import json
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "skills" / "ship-safe" / "scripts" / "quick_scan.py"
VULNERABLE_APP = ROOT / "examples" / "vulnerable-app"


def scan(path):
    out = subprocess.run([sys.executable, "-I", str(SCANNER), str(path), "--json", "--fail-on", "none"],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout)["findings"]


def fake_jwt(role):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'HS256'})}.{enc({'role': role, 'iss': 'supabase'})}.fakeSignatureForTests123"


def write(root, rel, content):
    p = Path(root) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(content))


class VulnerableAppTest(unittest.TestCase):
    def test_finds_every_planted_problem(self):
        rules = {f["rule"] for f in scan(VULNERABLE_APP)}
        expected = {
            "supabase-service-role", "openai-key", "browser-ai-client", "xss-html-sink",
            "user-id-from-request", "sql-injection-template", "sql-injection-concat",
            "supabase-no-rls", "supabase-open-write-policy", "firebase-open-rules",
            "next-source-maps", "cors-wildcard-credentials", "db-url-password",
            "env-not-ignored", "public-env-secret",
        }
        self.assertEqual(expected - rules, set(), "missed rules")

    def test_secrets_are_masked(self):
        for f in scan(VULNERABLE_APP):
            self.assertNotIn("DEMOfakeKeyNotRealDoNotUse", f["evidence"])
            self.assertNotIn("demo-password-123", f["evidence"])

    def test_exit_code_fails_on_high(self):
        r = subprocess.run([sys.executable, "-I", str(SCANNER), str(VULNERABLE_APP)], capture_output=True)
        self.assertEqual(r.returncode, 1)


class CleanAppTest(unittest.TestCase):
    """A reasonably safe app should produce no findings."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        write(d, ".gitignore", ".env*\n!.env.example\n")
        write(d, ".env", "OPENAI_API_KEY=placeholder\nSUPABASE_SERVICE_ROLE_KEY=placeholder\n")
        write(d, ".env.example", "OPENAI_API_KEY=your-key-here\nNEXT_PUBLIC_SUPABASE_ANON_KEY=\n")
        write(d, "src/lib/supabase.ts", f"""
            import {{ createClient }} from "@supabase/supabase-js";
            export const supabase = createClient("https://x.supabase.co", "{fake_jwt('anon')}");
        """)
        write(d, "src/components/Post.tsx", """
            import DOMPurify from "dompurify";
            export const Post = ({ html }) => <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
        """)
        write(d, "app/api/orders/route.ts", """
            export async function GET(req) {
              const user = await getSessionUser(req);
              if (!user) return new Response("Unauthorized", { status: 401 });
              return Response.json(await db.query("SELECT * FROM orders WHERE user_id = $1", [user.id]));
            }
        """)
        write(d, "server/index.js", """
            app.use(cors({ origin: ["https://myapp.com"], credentials: true }));
        """)
        write(d, "supabase/migrations/001.sql", """
            create table public.profiles (id uuid primary key references auth.users, email text);
            alter table public.profiles enable row level security;
            create policy "own" on public.profiles for select using (auth.uid() = id);
            create policy "public posts" on posts for select using (true);
            create table posts (id bigint primary key, body text);
            alter table posts enable row level security;
        """)
        write(d, "firestore.rules", """
            match /users/{userId} {
              allow read, write: if request.auth != null && request.auth.uid == userId;
            }
        """)

    def tearDown(self):
        self.tmp.cleanup()

    def test_no_serious_findings(self):
        findings = scan(self.tmp.name)
        serious = [f for f in findings if f["severity"] in ("critical", "high")]
        self.assertEqual(serious, [], serious)

    def test_only_expected_medium(self):
        # A public read policy is reported as medium so the owner confirms it is intended.
        rules = {f["rule"] for f in scan(self.tmp.name)}
        self.assertEqual(rules, {"supabase-open-read-policy"})


class GitTrackedEnvTest(unittest.TestCase):
    def test_committed_env_is_critical(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, ".env", "SECRET=placeholder\n")
            run = lambda *a: subprocess.run(["git", "-C", d, *a], capture_output=True, check=True)
            run("init", "-q")
            run("add", ".env")
            rules = {(f["rule"], f["severity"]) for f in scan(d)}
            self.assertIn(("env-committed", "critical"), rules)


if __name__ == "__main__":
    unittest.main()
