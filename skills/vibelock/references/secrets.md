# Secrets and API keys

## The rule

Anything in front-end code is public. Bundlers copy it into JavaScript that every visitor downloads. A secret key in a React component, or in a `NEXT_PUBLIC_` or `VITE_` variable, is published.

## Public by design (fine in the browser)

These are meant for the browser. They are safe **only if** database rules, RLS and API restrictions are set up:

| Key | Looks like | Condition for being safe |
|---|---|---|
| Supabase anon / publishable key | JWT with `"role":"anon"`, or `sb_publishable_…` | RLS enabled on every table |
| Firebase web config `apiKey` | `AIza…` inside `firebaseConfig` | Firestore, Realtime Database and Storage rules locked down |
| Stripe publishable key | `pk_live_…` / `pk_test_…` | Always fine |
| Google Maps browser key | `AIza…` | Restricted by HTTP referrer in Google Cloud |

## Never in the browser

| Key | Looks like |
|---|---|
| Supabase service role / secret key | JWT with `"role":"service_role"`, or `sb_secret_…` |
| Stripe secret or restricted key | `sk_live_…`, `rk_live_…` |
| OpenAI key | `sk-…`, `sk-proj-…` |
| Anthropic key | `sk-ant-…` |
| AWS access key | `AKIA…` plus a secret |
| GitHub token | `ghp_…`, `github_pat_…` |
| Database connection string | `postgres://user:password@…`, `mongodb+srv://user:password@…` |
| Private keys | `-----BEGIN … PRIVATE KEY-----` |
| Webhook signing secrets, JWT signing secrets | `whsec_…`, `JWT_SECRET=…` |

## Where to look

- Front-end source: `src/`, `app/`, `pages/`, `components/`, `public/`, `client/`
- Environment variables with public prefixes: `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `EXPO_PUBLIC_*`, `PUBLIC_*` (SvelteKit). A secret with one of these prefixes is exposed.
- Committed `.env` files and whether `.env` is in `.gitignore`
- Built output: `dist/`, `build/`, `.next/static/`
- Git history: `git log -p -S "sk_live_"` (use the key prefix you are looking for)

## Fix pattern: move the call to the server

Vulnerable (React, calls OpenAI from the browser):

```tsx
const openai = new OpenAI({
  apiKey: import.meta.env.VITE_OPENAI_KEY,
  dangerouslyAllowBrowser: true,
});
```

Fixed: the browser calls your own API route, and the key stays on the server.

```ts
// app/api/chat/route.ts (Next.js, runs on the server)
import OpenAI from "openai";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY }); // no NEXT_PUBLIC_ prefix

export async function POST(req: Request) {
  const user = await getUser(req);               // require login
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { message } = await req.json();
  // add a per-user rate limit here (see web-basics.md)
  const out = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: String(message).slice(0, 4000) }],
  });
  return Response.json({ reply: out.choices[0].message.content });
}
```

A proxy without login and a rate limit only moves the problem: anyone can then spend your credits through your API instead.

## After a leak

1. **Rotate the key** at the provider now. Removing it from the code is not enough.
2. Check the provider's usage and billing for misuse.
3. Remove it from git history if the repo is or was public (`git filter-repo`, or BFG), but rotating comes first.
4. Turn on secret scanning in GitHub (Settings → Code security).
