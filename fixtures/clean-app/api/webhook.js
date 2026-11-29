// FIXTURE LIMPA: webhook com verificação de assinatura (constructEvent)
// e resposta 400 para qualquer POST forjado.
import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

export default async function handler(req, res) {
  const sig = req.headers["stripe-signature"];
  let event;
  try {
    event = stripe.webhooks.constructEvent(
      req.rawBody,
      sig,
      process.env.STRIPE_WEBHOOK_SECRET,
    );
  } catch {
    return res.status(400).send("invalid signature");
  }
  if (event.type === "payment_intent.succeeded") {
    await markOrderPaid(event.data.object.metadata.orderId);
  }
  res.status(200).json({ received: true });
}

async function markOrderPaid(id) {
  console.log("pedido pago:", id);
}
