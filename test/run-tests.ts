/**
 * Test suite for vibe-preflight-mcp v0.1.
 * Runs the tool implementations directly against the fixtures, spins up two
 * local HTTP servers (vulnerable / hardened) for probe_exposure, and checks
 * the generate_report gate. Prints PASS/FAIL per assertion; exit 1 on failure.
 */
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkDbPolicies } from "../src/tools/checkDbPolicies.js";
import { probeExposure } from "../src/tools/probeExposure.js";
import { scanRedFlags } from "../src/tools/scanRedFlags.js";
import { scanSecrets } from "../src/tools/scanSecrets.js";
import { generateReport } from "../src/report/generateReport.js";
import type { Finding } from "../src/types.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(here, "..", "..");
const VULN = path.join(projectRoot, "fixtures", "vuln-app");
const CLEAN = path.join(projectRoot, "fixtures", "clean-app");

let failures = 0;
let total = 0;
function assert(name: string, cond: boolean, detail = ""): void {
  total++;
  if (cond) {
    console.log(`PASS  ${name}`);
  } else {
    failures++;
    console.log(`FAIL  ${name}${detail ? " — " + detail : ""}`);
  }
}

const FAKE_SECRETS = [
  "sk_live_FAKE_test_123",
  "service_role_FAKE_test_key_123",
  "service_role_FAKE_secret_value_456",
  "FAKE_admin_senha_789",
  "FAKEPASS",
];

async function main(): Promise<void> {
  // ---------- (a) fixtures: secrets / red flags / db policies ----------
  const vulnSecrets = await scanSecrets(VULN);
  const vulnFlags = await scanRedFlags(VULN);
  const vulnDb = await checkDbPolicies(VULN);

  assert(
    "vuln scan_secrets: encontra check #2",
    vulnSecrets.findings.some((f) => f.check_id === 2),
  );
  assert(
    "vuln scan_secrets: pelo menos 1 Crítica",
    vulnSecrets.findings.some((f) => f.severity === "Critica"),
    JSON.stringify(vulnSecrets.findings.map((f) => f.severity)),
  );
  assert(
    "vuln scan_red_flags: sinal do check #5 (preço/papel/premium no cliente)",
    vulnFlags.findings.some((f) => f.check_id === 5 && f.confidence === "sinal"),
  );
  assert(
    "vuln scan_red_flags: sinal do check #6 (webhook sem assinatura)",
    vulnFlags.findings.some((f) => f.check_id === 6 && f.confidence === "sinal"),
  );
  assert(
    "vuln scan_red_flags: sinal do check #8 (XSS)",
    vulnFlags.findings.some((f) => f.check_id === 8),
  );
  assert(
    "vuln check_db_policies: check #1 com tabela sem RLS",
    vulnDb.findings.some((f) => f.check_id === 1 && /sem Row Level Security/.test(f.title)),
  );
  assert(
    "vuln check_db_policies: check #1 com USING (true)",
    vulnDb.findings.some((f) => f.check_id === 1 && /USING \(true\)/.test(f.title)),
  );
  assert(
    "vuln check_db_policies: check #1 com regra Firebase aberta",
    vulnDb.findings.some((f) => f.check_id === 1 && /Firebase/.test(f.title)),
  );

  const vulnSerialized = JSON.stringify([vulnSecrets, vulnFlags, vulnDb]);
  for (const fake of FAKE_SECRETS) {
    assert(`redação: valor "${fake}" NÃO aparece em nenhuma saída`, !vulnSerialized.includes(fake));
  }

  const cleanSecrets = await scanSecrets(CLEAN);
  const cleanFlags = await scanRedFlags(CLEAN);
  const cleanDb = await checkDbPolicies(CLEAN);
  const cleanAll: Finding[] = [
    ...cleanSecrets.findings,
    ...cleanFlags.findings,
    ...cleanDb.findings,
  ];
  assert(
    "clean: zero achados Crítica/Alta nas 3 tools de diretório",
    cleanAll.every((f) => f.severity !== "Critica" && f.severity !== "Alta"),
    JSON.stringify(cleanAll.filter((f) => f.severity === "Critica" || f.severity === "Alta")),
  );
  assert(
    "clean scan_secrets: chave pk_ classificada como Baixa (pública por design)",
    cleanSecrets.findings.some((f) => f.severity === "Baixa"),
  );
  assert(
    "clean check_db_policies: zero achados (RLS + policy por dono)",
    cleanDb.findings.length === 0,
    JSON.stringify(cleanDb.findings),
  );
  assert(
    "clean scan_red_flags: webhook com constructEvent NÃO gera sinal #6",
    !cleanFlags.findings.some((f) => f.check_id === 6),
  );

  // ---------- (b) probe_exposure against local servers ----------
  const vulnServer = http.createServer((req, res) => {
    if (req.url === "/.env") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("SUPABASE_SERVICE_ROLE_KEY=fake\nDATABASE_URL=postgres://x:y@h/db\n");
    } else if (req.url === "/") {
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<html><body>app</body></html>");
    } else {
      res.writeHead(404);
      res.end("not found");
    }
  });
  await new Promise<void>((r) => vulnServer.listen(0, "127.0.0.1", r));
  const vulnPort = (vulnServer.address() as { port: number }).port;
  try {
    const probe = await probeExposure(`http://127.0.0.1:${vulnPort}`);
    assert(
      "probe (servidor vulnerável): .env exposto vira achado Crítica #11",
      probe.findings.some(
        (f) => f.check_id === 11 && f.severity === "Critica" && /\.env/.test(f.title),
      ),
      JSON.stringify(probe.findings),
    );
    assert(
      "probe (servidor vulnerável): headers ausentes viram achados #11",
      probe.findings.some((f) => f.check_id === 11 && /Header/.test(f.title)),
    );
  } finally {
    await new Promise<void>((r) => vulnServer.close(() => r()));
  }

  const hardenedServer = http.createServer((req, res) => {
    if (req.url === "/") {
      res.writeHead(200, {
        "content-type": "text/html",
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=63072000",
        "x-content-type-options": "nosniff",
      });
      res.end("<html><body>app</body></html>");
    } else {
      res.writeHead(404);
      res.end("not found");
    }
  });
  await new Promise<void>((r) => hardenedServer.listen(0, "127.0.0.1", r));
  const hardPort = (hardenedServer.address() as { port: number }).port;
  try {
    const probe = await probeExposure(`http://127.0.0.1:${hardPort}`);
    assert(
      "probe (servidor endurecido): zero achados",
      probe.findings.length === 0,
      JSON.stringify(probe.findings),
    );
  } finally {
    await new Promise<void>((r) => hardenedServer.close(() => r()));
  }

  // ---------- (c) generate_report gate ----------
  const critFinding: Finding = {
    check_id: 2,
    title: "Chave service_role presente no código",
    severity: "Critica",
    confidence: "provado",
    evidence: "padrão service_role detectado — valor redigido",
    file: "src/client.js",
    line: 10,
  };
  const reportCrit = generateReport({ project: "app-teste", findings: [critFinding] });
  assert("report: Crítica provada => NÃO PUBLICAR", reportCrit.includes("NÃO PUBLICAR"));
  assert(
    "report: contém a tabela do modelo (| # | Erro | Tipo | Resultado | Evidência |)",
    reportCrit.includes("| # | Erro | Tipo | Resultado | Evidência |"),
  );

  const altaFinding: Finding = {
    check_id: 7,
    title: "Sem rate limiting no endpoint de IA",
    severity: "Alta",
    confidence: "sinal",
    evidence: "rota POST sem limite",
  };
  const reportAlta = generateReport({ project: "app-teste", findings: [altaFinding] });
  assert(
    "report: 1 Alta => PUBLICAR COM RISCO ACEITO",
    reportAlta.includes("PUBLICAR COM RISCO ACEITO"),
  );

  const reportClean = generateReport({ project: "app-teste", findings: [] });
  assert(
    "report: sem achados => PUBLICAR (sem RISCO)",
    reportClean.includes("## Veredito do portão: PUBLICAR") &&
      !reportClean.includes("RISCO ACEITO") &&
      !reportClean.includes("NÃO PUBLICAR"),
  );

  const reportSpec = generateReport({
    project: "app-teste",
    findings: [],
    judged: [{ check_id: 19, title: "Sem spec de 1 página", resultado: "FALHOU", evidence: "spec não fornecida" }],
  });
  assert(
    "report: item julgado #19 FALHOU => NÃO PUBLICAR",
    reportSpec.includes("NÃO PUBLICAR"),
  );

  console.log(`\n${total - failures}/${total} assertions passed`);
  if (failures > 0) process.exit(1);
}

main().catch((err) => {
  console.error("test run crashed:", err);
  process.exit(1);
});
