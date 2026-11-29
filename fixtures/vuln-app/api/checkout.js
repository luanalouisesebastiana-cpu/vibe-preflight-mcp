// FIXTURE VULNERÁVEL: preço e papel vêm do corpo da requisição (cliente decide).
export default async function handler(req, res) {
  const amount = req.body.amount; // cliente pode mandar 0.01
  const role = req.body.role; // cliente pode mandar "admin"
  await charge({ amount, role });
  res.status(200).json({ ok: true });
}

async function charge(x) {
  console.log("cobrança:", x);
}
