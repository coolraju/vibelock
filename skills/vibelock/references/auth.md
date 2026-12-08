# Login and permission checks

Two different questions:
- **Authentication:** who is this? (login)
- **Authorization:** is this person allowed to do this to this record? (permissions)

AI-built apps often get the first right and the second wrong.

## Check

1. **Every API route that reads or changes private data checks login on the server.** Hiding a button in the UI is not protection.
2. **Ownership is checked.** Loading `/api/orders/123` must confirm that order 123 belongs to the logged-in user. If it doesn't, anyone can change the number and read other people's orders. This is called IDOR (insecure direct object reference).
3. **The user ID comes from the session, never from the request body or URL.** `const userId = req.body.userId` is a red flag.
4. **Admin routes check the role on the server**, and the role is stored where users cannot edit it.
5. **Next.js middleware is not the only check.** Check again inside the route handler or server action, because middleware can be misconfigured or bypassed.
6. **Server actions and API routes are public endpoints.** Anyone can call them directly, without going through your UI.
7. **Password reset and email change flows** use single-use tokens that expire, and changing an email requires confirmation.
8. **Sessions:** cookies are `HttpOnly`, `Secure` and `SameSite=Lax` or `Strict`. Tokens are not stored in `localStorage` when you can avoid it.
9. **Paid features** are checked on the server, not only with a flag in the browser.

## Vulnerable

```ts
// app/api/invoices/[id]/route.ts
export async function GET(req: Request, { params }) {
  const invoice = await db.invoice.findUnique({ where: { id: params.id } });
  return Response.json(invoice); // no login check, no ownership check
}
```

```ts
export async function POST(req: Request) {
  const { userId, plan } = await req.json();   // trusts the client
  await db.user.update({ where: { id: userId }, data: { plan } });
}
```

## Fixed

```ts
export async function GET(req: Request, { params }) {
  const user = await getSessionUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const invoice = await db.invoice.findFirst({
    where: { id: params.id, ownerId: user.id },   // ownership in the query itself
  });
  if (!invoice) return new Response("Not found", { status: 404 });
  return Response.json(invoice);
}
```

Plan changes should happen only in a payment-provider webhook that verifies its signature, never from a request the user sends.

## How to review quickly

List every route, server action and serverless function. For each one, write:

| Route | Method | Login checked? | Ownership or role checked? | ID taken from session? |
|---|---|---|---|---|

Any "no" on a route that handles private data is High or Critical.
