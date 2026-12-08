# Database access rules

With Supabase and Firebase, the browser talks **directly** to the database. The public key is in every visitor's browser, so the only protection is the database's own rules. If the rules are missing or too loose, anyone can read or change every row, without using your app at all.

## Supabase: row-level security (RLS)

### Check
- Every table in the `public` schema has `ALTER TABLE … ENABLE ROW LEVEL SECURITY;`
- Every table with RLS has policies. RLS with no policies blocks all access, which is safe but often "fixed" badly.
- Policies compare ownership with `auth.uid()`, not with a value sent from the client.
- No policy is `USING (true)` for anything except data meant to be public.
- `UPDATE` policies have `WITH CHECK`, so users cannot change `user_id` or `role` to someone else's.
- Storage buckets: private buckets for private files, with policies on `storage.objects`.
- Views and `SECURITY DEFINER` functions do not bypass RLS by mistake. In Postgres 15+, create views `WITH (security_invoker = true)`.

Where to look: `supabase/migrations/*.sql`, SQL files, or ask the user to run the Supabase dashboard's Security Advisor and share the result.

### Vulnerable

```sql
create table profiles (
  id uuid primary key references auth.users,
  email text,
  phone text
);
-- no RLS: anyone with the anon key can select every email and phone number
```

```sql
create policy "anyone can update" on profiles for update using (true);
```

### Fixed

```sql
alter table profiles enable row level security;

create policy "read own profile" on profiles
  for select using (auth.uid() = id);

create policy "update own profile" on profiles
  for update using (auth.uid() = id)
  with check (auth.uid() = id);
```

Fields users must not change themselves, such as `role`, `plan` or `credits`, belong in a separate table that only the server (service role) can write, or must be protected by a trigger.

### Safe owner self-test
Using the **anon key only** and no login, try to `select` from each table with the Supabase JS client or the REST endpoint. Any table that returns private rows is open. Do this only on your own project.

## Firebase: security rules

### Check
- `firestore.rules`, `database.rules.json` and `storage.rules` exist in the repo.
- No `allow read, write: if true;`
- No rule that only checks `request.auth != null` for private data. That lets **any** logged-in user read **every** user's data.
- No test-mode rules with a date: `if request.time < timestamp.date(…)`.
- Writes validate the data shape and stop users from changing fields such as `role`.

### Vulnerable

```
match /users/{userId} {
  allow read, write: if request.auth != null;   // any signed-in user can read every user
}
```

### Fixed

```
match /users/{userId} {
  allow read: if request.auth != null && request.auth.uid == userId;
  allow create, update: if request.auth != null && request.auth.uid == userId
    && !request.resource.data.diff(resource == null ? {} : resource.data)
         .affectedKeys().hasAny(['role', 'plan']);
}
```

Realtime Database: `".read": true` or `".write": true` at the root is critical.

## Other databases

- MongoDB Atlas and other hosted databases: network access should not be `0.0.0.0/0` together with a weak or leaked password.
- The database should never be reachable straight from the browser with a full-access connection string.
