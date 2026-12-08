# vibe-guard

**Security skills for AI-built apps.** Check your Cursor, Lovable, Bolt, Replit, v0 or Claude Code app before you launch it.

AI tools can build a working app in an afternoon. They also often leave secret keys in browser code, open the database to anyone, and skip permission checks. vibe-guard gives Claude a security checklist and a scanner so it can find these problems and explain how to fix them in plain language.

## Skills

| Skill | What it does |
|---|---|
| [ship-safe](skills/ship-safe/SKILL.md) | Pre-launch security check: leaked keys, open Supabase/Firebase databases, missing auth and ownership checks, exposed `.env` and source maps, injection, CORS, rate limits |

## What ship-safe checks

| Area | Examples |
|---|---|
| 🔑 Secrets | OpenAI, Anthropic, Stripe, AWS and GitHub keys in browser code; Supabase `service_role` key on the client; secrets in `NEXT_PUBLIC_` / `VITE_` variables; database URLs with passwords |
| 🗄️ Database rules | Supabase tables without row-level security; `using (true)` policies; Firebase `allow read, write: if true`; test-mode rules |
| 👤 Auth | API routes without login checks; user ID taken from the request instead of the session; missing ownership checks (IDOR) |
| 🌐 Web basics | SQL injection, XSS sinks, CORS wildcard with credentials, missing rate limits on login and AI endpoints, security headers |
| 📦 Build and deploy | Committed `.env` files, published source maps, debug mode, Docker and npm packaging leaks |

## Install

### Claude Code

```bash
git clone https://github.com/coolraju/vibe-guard.git
mkdir -p ~/.claude/skills
cp -r vibe-guard/skills/ship-safe ~/.claude/skills/
```

To use it in one project only, copy it into that project's `.claude/skills/` folder instead.

### Claude apps (web and desktop)

Zip the `skills/ship-safe` folder and upload it in the app's skills settings, if your plan and organization allow custom skills.

## Use

Open your project and ask:

```
Is my app safe to launch?
Run a security check before I deploy.
Did I leak any API keys?
```

Claude runs the scanner, reviews the code by hand for logic problems the scanner can't see, and gives you a report with fixes, ordered by severity.

## Scanner only (no AI needed)

The bundled scanner works on its own. It needs Python 3.8+ and has no dependencies:

```bash
python3 skills/ship-safe/scripts/quick_scan.py path/to/your-app
python3 skills/ship-safe/scripts/quick_scan.py path/to/your-app --json
```

It exits with code `1` when it finds a high or critical issue, so you can use it in CI. Change this with `--fail-on critical|high|medium|low|none`.

Example output on the included demo app:

```
ship-safe quick scan: examples/vulnerable-app
Findings: 🔴 critical: 4  🟠 high: 8  🟡 medium: 3  ⚪ low: 0

== 🔴 CRITICAL ==
- [supabase-service-role] Supabase service_role key in browser code
    at  src/lib/supabase.ts:7
    saw eyJh…(184 chars)
    fix The service role key bypasses all RLS. Use the anon key in the browser, ...
- [supabase-no-rls] Table 'profiles' has no row-level security
    at  supabase/migrations/001_init.sql:4
...
```

Secrets are always masked in the output.

### GitHub Actions

```yaml
- uses: actions/checkout@v4
- run: |
    git clone --depth 1 https://github.com/coolraju/vibe-guard.git /tmp/vibe-guard
    python3 /tmp/vibe-guard/skills/ship-safe/scripts/quick_scan.py .
```

## Try it

[`examples/vulnerable-app`](examples/vulnerable-app) is a small app with 15 deliberately planted problems. **All keys and passwords in it are fake.**

```bash
python3 skills/ship-safe/scripts/quick_scan.py examples/vulnerable-app
```

## Limits

- The scanner matches patterns. It can miss problems and can flag code that is actually fine, so Claude confirms each finding by reading the code.
- It cannot see settings in your hosting or database dashboards. The report lists what to check there.
- Use it only on code and systems you own or are allowed to test.
- A clean result is not a guarantee of security. For apps that handle payments, health data or other sensitive data, get a professional review as well.

## Roadmap

- `dependency-guard`: catch made-up, typo-squatted and unnecessary packages added by AI agents
- `deploy-ready`: environment variables, health checks, migrations and rollback before release
- More stacks: Clerk, Auth0, Convex, PocketBase, Appwrite

## Contributing

New checks, fewer false positives and new stacks are all welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
