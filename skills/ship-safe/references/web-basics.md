# Web basics

## Input validation
- Validate every request body on the server with a schema (Zod, Valibot, Pydantic, Go struct validation).
- Limit sizes: text length, upload size, number of items.
- Uploads: check type and size, store outside the web root or in private storage, and never trust the file name.

## SQL injection

Vulnerable:
```ts
await db.query(`SELECT * FROM users WHERE email = '${email}'`);
```
```python
cur.execute(f"SELECT * FROM users WHERE email = '{email}'")
```

Fixed (parameters):
```ts
await db.query("SELECT * FROM users WHERE email = $1", [email]);
```
```python
cur.execute("SELECT * FROM users WHERE email = %s", (email,))
```

Also check raw-query escape hatches in ORMs, such as Prisma's `$queryRawUnsafe` and Sequelize's `literal`.

## Cross-site scripting (XSS)
- Red flags: `dangerouslySetInnerHTML`, `innerHTML =`, `v-html`, `{@html …}`, and building HTML strings from user input.
- If you must render HTML (for example Markdown), sanitize it with DOMPurify first.
- Links supplied by users: allow only `http:` and `https:`, which blocks `javascript:` URLs.

## CORS
- `Access-Control-Allow-Origin: *` is fine for truly public, read-only data.
- Never combine `*` or a reflected `Origin` with `Access-Control-Allow-Credentials: true`.
- List your real front-end domains explicitly.

## Rate limiting

This matters most for:
- Login, sign-up, password reset and one-time codes (to stop brute force)
- Any endpoint that costs money: AI calls, email or SMS sending, image generation
- Public forms (to stop spam)

Options: Upstash Ratelimit, Vercel or Cloudflare rules, `express-rate-limit`, or a per-user quota stored in the database. An AI endpoint without a per-user limit lets one person spend your whole API budget.

## Security headers

Recommended baseline:
- `Content-Security-Policy`: start strict, then loosen as needed
- `Strict-Transport-Security: max-age=63072000; includeSubDomains`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `X-Frame-Options: DENY`, or the CSP `frame-ancestors 'none'`

## Error messages
- Do not send stack traces, SQL errors or internal paths to users in production.
- Log the details on the server and return a generic message.

## Webhooks
- Verify the signature (Stripe `constructEvent`, GitHub `X-Hub-Signature-256`) before trusting the body.
- Process each event only once, using its event ID.

## Server-side request forgery (SSRF)
- If the server fetches a URL that the user supplies (link previews, "import from URL"), block private and internal addresses such as `127.0.0.1`, `10.*`, `169.254.169.254` and `localhost`.
