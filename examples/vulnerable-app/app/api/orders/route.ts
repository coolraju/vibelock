// DEMO ONLY: deliberately insecure.
import { db } from "@/lib/db";

export async function POST(req: Request) {
  // BAD: trusts the user ID sent by the client, and never checks login
  const { userId, status } = await req.json();

  // BAD: SQL built with string interpolation (SQL injection)
  const rows = await db.query(
    `SELECT * FROM orders WHERE user_id = '${userId}' AND status = '${status}'`
  );
  return Response.json(rows);
}
