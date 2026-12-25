// Fixed Express routes (tricky safe cases)
import express from "express";

const app = express();
app.use(express.json());

// Safe: scopes deletion by authenticated user ID
app.delete("/api/projects/:id", async (req, res) => {
  if (!req.user) return res.status(401).end();
  await db.project.delete({ where: { id: req.params.id, userId: req.user.id } });
  res.json({ ok: true });
});

// Safe: looks up price server-side from productId and assigns role server-side
app.post("/api/checkout", async (req, res) => {
  const { productId } = req.body;
  const product = await db.product.findUnique({ where: { id: productId } });
  res.json({ charged: product.priceCents, role: "user" });
});

// Safe: verifies Stripe webhook signature before handling event
app.post("/api/stripe/webhook", async (req, res) => {
  const sig = req.headers["stripe-signature"];
  const event = stripe.webhooks.constructEvent(req.rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET);
  if (event.type === "checkout.session.completed") {
    await grantProAccess(event.data.object.customer);
  }
  res.json({ received: true });
});

// Safe: parameterized SQL query + authentication check
app.get("/api/users", async (req, res) => {
  if (!req.user?.isAdmin) return res.status(403).json({ error: "Forbidden" });
  const rows = await db.query("SELECT * FROM users WHERE email = $1", [req.query.email]);
  res.json(rows);
});

// Safe: attaches rate-limit middleware
app.post("/api/login", async (req, res) => {
  await loginRateLimiter.consume(req.ip);
  res.json({ token: "demo" });
});

app.post("/api/chat", async (req, res) => {
  await aiRateLimit.check(req.ip);
  const reply = await openai.chat.completions.create({ model: "gpt-4o", messages: [] });
  res.json(reply);
});

// Safe: JSON.parse instead of eval
export function safeParse(raw: string) {
  return JSON.parse(raw);
}
