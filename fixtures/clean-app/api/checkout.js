// FIXTURE LIMPA: o cliente manda só o identificador do produto;
// o preço é resolvido na tabela do SERVIDOR.
const PRICES = { basic: 1990, pro: 4990 };

export default async function handler(req, res) {
  const productId = req.body.productId;
  const amount = PRICES[productId];
  if (amount === undefined) return res.status(400).json({ error: "produto inválido" });
  await charge({ amount, currency: "brl" });
  res.status(200).json({ ok: true });
}

async function charge(x) {
  console.log("cobrança:", x);
}
