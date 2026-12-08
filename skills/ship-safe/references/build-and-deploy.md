# Build and deploy

Many leaks are packaging mistakes, not logic bugs.

## Check

### Environment files
- `.env`, `.env.local` and `.env.production` are listed in `.gitignore`.
- No `.env` file is committed. Check with `git ls-files | grep -i '\.env'`.
- Only `.env.example` is committed, and it contains placeholder values.
- Secrets are set in the hosting dashboard (Vercel, Netlify, Railway and so on), not in the repo.

### Source maps
- Production builds do not publish source maps unless that is intended. Source maps expose your original source code, including comments and sometimes secrets.
- Next.js: `productionBrowserSourceMaps` is not `true`.
- Vite: `build.sourcemap` is not `true` (use `'hidden'` if maps are needed for error tracking, and upload them to the tracker privately).
- No `*.map` files in `public/`, and no maps in published npm packages. Check with `npm pack --dry-run`.

### Debug mode
- Django: `DEBUG = False` in production.
- Flask: no `app.run(debug=True)` in production code.
- Express: `NODE_ENV=production`, and no stack traces in responses.
- No test, seed or admin routes left enabled, such as `/api/seed`, `/api/reset` or `/admin` without login.

### Packaging
- npm packages: use a `files` allowlist in `package.json`, or a `.npmignore`, and review `npm pack --dry-run`.
- Docker: a `.dockerignore` excludes `.env`, `.git` and `node_modules`. No secrets in `ENV` or `ARG` lines, because they stay in the image layers.
- Static hosting: the published folder contains only build output, not the whole project.

### Dependencies
- Run `npm audit`, `pnpm audit`, `pip-audit` or `govulncheck`.
- Look out for packages the AI may have made up or misspelled. Confirm each new dependency exists, is maintained and has real usage.
- A lockfile is committed.

### Hosting
- HTTPS everywhere, with HTTP redirected.
- Preview deployments (for example Vercel previews) that use production secrets or the production database should be protected.
- Database backups are turned on.

## Fix examples

`.gitignore`:
```
.env
.env.*
!.env.example
*.map
```

`vite.config.ts`:
```ts
export default defineConfig({ build: { sourcemap: false } });
```

`next.config.js`:
```js
module.exports = { productionBrowserSourceMaps: false };
```
