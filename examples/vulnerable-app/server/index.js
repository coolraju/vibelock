// DEMO ONLY: deliberately insecure. The password below is fake.
const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");

const app = express();

// BAD: any website can make logged-in requests to this API
app.use(cors({ origin: "*", credentials: true }));

// BAD: database password hard-coded in source
const pool = new Pool({
  connectionString: "postgres://admin:demo-password-123@db.example.com:5432/app",
});

app.get("/api/users", async (req, res) => {
  // BAD: SQL built with concatenation
  const result = await pool.query("SELECT * FROM users WHERE email = '" + req.query.email + "'");
  res.json(result.rows);
});

app.listen(3000);
