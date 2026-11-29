// FIXTURE VULNERÁVEL: webhook de pagamento SEM verificação de assinatura.
// Qualquer um pode forjar um POST e marcar o pedido como pago.
export default async function handler(req, res) {
  const event = req.body; // webhook cru, sem constructEvent/assinatura
  if (event && event.type === "payment_intent.succeeded") {
    await markOrderPaid(event.data.object.metadata.orderId);
  }
  res.status(200).json({ received: true });
}

async function markOrderPaid(id) {
  console.log("pedido pago:", id);
}
