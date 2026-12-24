// Deliberately vulnerable Express routes for Phase 3 testing
import express from "express";

const app = express();
app.use(express.json());

// Auth / IDOR flaw: deletes record by req.params.id with no auth or owner check
app.delete("/api/projects/:id", async (req, res) => {
  await db.project.delete({ where: { id: req.params.id } });
  res.json({ ok: true });
});

// Client trust flaw: trusts price and isAdmin directly from req.body
app.post("/api/checkout", async (req, res) => {
  const { price, isAdmin } = req.body;
  res.json({ charged: price, admin: isAdmin });
});

// Unverified payment webhook flaw: missing signature check
app.post("/api/stripe/webhook", async (req, res) => {
  const event = req.body;
  if (event.type === "checkout.session.completed") {
    await grantProAccess(event.data.object.customer);
  }
  res.json({ received: true });
});

// SQL injection flaw
app.get("/api/users", async (req, res) => {
  const rows = await db.query(`SELECT * FROM users WHERE email = '${req.query.email}'`);
  res.json(rows);
});

// Missing rate limit on login & paid AI chat routes
app.post("/api/login", async (req, res) => {
  res.json({ token: "demo" });
});

app.post("/api/chat", async (req, res) => {
  const reply = await openai.chat.completions.create({ model: "gpt-4o", messages: [] });
  res.json(reply);
});

// Unsafe dynamic code exec
export function unsafeCalc(expr: string) {
  return eval(expr);
}
