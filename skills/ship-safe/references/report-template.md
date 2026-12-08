# Report template

Use this structure. Keep it short and lead with what matters most.

```markdown
# Ship Safe report: <app name>

**Verdict:** 🔴 Not ready to launch / 🟡 Launch after fixing High issues / 🟢 Looks good

**Stack:** <framework> · <database> · <auth> · <host>

## Fix these first
1. <one line: the most important problem and its consequence>
2. ...

## Findings

### 🔴 Critical: <short title>
- **Where:** `path/to/file.ts:12`
- **What:** <plain-language description>
- **Why it matters:** <one sentence about real-world impact>
- **Fix:**
  ```<lang>
  <code or exact steps>
  ```

### 🟠 High: ...
### 🟡 Medium: ...
### ⚪ Low: ...

## Needs checking
- <things you could not confirm from the code, such as dashboard settings, and how the owner can check them>

## What was checked
- Secrets · Database rules · Login and permissions · Input and XSS · CORS and rate limits · Build and deploy

## Before you launch
- [ ] Rotate any key that was exposed: <list>
- [ ] Enable RLS / deploy the database rules in the dashboard
- [ ] Set environment variables on the host
- [ ] Re-run the scanner
```

Rules:
- Never paste a full secret. Mask everything after the first 4 characters.
- If there are more than 10 Low findings, group them into one line.
- If nothing serious was found, say so plainly and still list what was and wasn't checked.
