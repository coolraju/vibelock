---
name: ship-safe
description: Pre-launch security check for apps built with AI or "vibe coding" (Cursor, Lovable, Bolt, Replit, v0, Claude Code). Finds leaked API keys, open Supabase/Firebase databases, missing auth and permission checks, exposed .env and source map files, and other common launch mistakes, then explains fixes in plain language. Use when the user says "is my app safe", "security check", "before I launch", "review my app for security", "did I leak any keys", or asks to audit a project they own.
---

# Ship Safe

A security check to run before an AI-built app goes live. It targets the mistakes that cause most real breaches in these apps: secrets in browser code, databases open to anyone, and missing permission checks.

Audience: often non-experts. Explain every finding in plain words, say why it matters, and give a fix they can paste.

## Scope and ethics

- Only review code and systems the user owns or is allowed to test.
- Work on the source code. Do not attack, probe or load-test live systems. Suggest safe checks the owner can run on their own deployment.
- Never print a full secret. Show only the first 4 characters and the file and line, for example `sk_l…` in `src/lib/stripe.ts:12`.

## Workflow

### 1. Understand the app
Find out, from the files or by asking one short question:
- Front-end framework (Next.js, Vite/React, Vue, Svelte, plain HTML)
- Back end and database (Supabase, Firebase, Postgres, MongoDB, serverless functions)
- Auth provider (Supabase Auth, Firebase Auth, Clerk, Auth0, custom)
- Where it is deployed (Vercel, Netlify, Replit, a VPS)
- Which data is sensitive: personal details, payments, private messages, files

### 2. Run the quick scanner
If a shell is available, run the bundled scanner from the project root:

```bash
python3 <skill-dir>/scripts/quick_scan.py <project-path>
```

Add `--json` for machine-readable output. It uses only the Python standard library.

The scanner finds likely problems using patterns. Treat every result as a lead to confirm, not a final verdict. If no shell is available, do the same checks by reading the files.

### 3. Review by hand, area by area
The scanner cannot understand logic. Read the reference file for each area that applies:

| Area | Reference | Always check? |
|---|---|---|
| Secrets and API keys | `references/secrets.md` | Yes |
| Database access rules (Supabase RLS, Firebase rules) | `references/database-access.md` | If a hosted database is used |
| Login and permission checks | `references/auth.md` | If users log in |
| Web basics: input, XSS, SQL injection, CORS, rate limits, headers | `references/web-basics.md` | Yes |
| Build and deploy: .env, source maps, debug mode, packaging | `references/build-and-deploy.md` | Yes |

Spend the most time on the two causes of the largest breaches:
1. **Data anyone can read or write:** database rules, row-level security, storage buckets.
2. **Permission checks only in the UI:** an API that returns any user's data when given their ID.

### 4. Confirm each finding
Before reporting, check that the finding is real:
- Is the file really sent to the browser, or is it server-only code?
- Is a key that looks secret actually designed to be public (Supabase anon key, Firebase web config, Stripe publishable key)? Those are fine **only if** database rules and RLS are correct.
- Is the problem already handled somewhere else, such as middleware or a database policy?

Drop anything you cannot confirm, or list it under "Needs checking" with the reason.

### 5. Report
Use `references/report-template.md`. Order findings by severity:

- **Critical:** anyone on the internet can read or change private data, or a secret key is exposed. Fix before launch.
- **High:** an attacker can likely do this with a little effort, for example a missing permission check on one route.
- **Medium:** weakens security or makes attacks easier, for example no rate limit on login.
- **Low:** good practice, low immediate risk.

Each finding needs: what it is, where (file and line), why it matters in one sentence, and the fix as code or exact steps.

### 6. Fix, if the user wants
Offer to apply the fixes. After fixing:
- Re-run the scanner.
- Remind the user that **a leaked key must be rotated** (revoked and replaced) at the provider. Deleting it from the code does not help if it was ever committed or deployed, because it remains in git history and old builds.

## Rules

- Lead with the 1–3 things that matter most. Do not bury a critical issue under many low ones.
- Plain language first, technical detail second.
- Give fixes that fit the user's stack, not generic advice.
- If the app looks safe, say so, and list what you checked and what you could not check (for example, settings in a hosting dashboard you cannot see).
- End with a short "before you launch" checklist of anything the user must do outside the code: rotate keys, turn on RLS in the dashboard, set environment variables on the host.
