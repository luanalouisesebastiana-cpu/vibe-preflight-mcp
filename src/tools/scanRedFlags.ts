import path from "node:path";
import type { Finding, ToolOutput } from "../types.js";
import { isDirectory, readLines, readText, redact, rel, walkFiles } from "../util.js";

/**
 * scan_red_flags — TypeScript port of scan-red-flags.sh (vibecode-security-audit).
 * Static signals for preflight checks #3, #5, #6, #8 (plus .env hygiene, #2).
 * Every hit is confidence "sinal": suspicion, not proof — the dynamic test in
 * the skill decides. Evidence lines are passed through redact() so a secret
 * value can never leak through a quoted line.
 */

const CODE_EXTS = new Set([
  ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
  ".html", ".vue", ".svelte", ".py", ".rb", ".php",
]);

interface LineRule {
  check_id: number;
  severity: Finding["severity"];
  title: string;
  re: RegExp;
}

const LINE_RULES: LineRule[] = [
  {
    check_id: 5,
    severity: "Alta",
    title: "Papel/plano lido do corpo da requisição (decisão vinda do cliente)",
    re: /\b(?:req\.)?body\.(?:role|is_admin|isAdmin|plan|plano|premium)\b/,
  },
  {
    check_id: 5,
    severity: "Alta",
    title: "Preço/total lido do corpo da requisição (valor decidido pelo cliente)",
    re: /\b(?:req\.)?body\.(?:price|preco|amount|total|valor)\b/,
  },
  {
    check_id: 5,
    severity: "Alta",
    title: "Plano/premium decidido no navegador (localStorage/sessionStorage)",
    re: /(?:localStorage|sessionStorage)\.(?:setItem|getItem)\([^)]*(?:premium|plan|pro|assinante)/,
  },
  {
    check_id: 8,
    severity: "Alta",
    title: "HTML cru com dado do usuário (risco de XSS)",
    re: /dangerouslySetInnerHTML|\.innerHTML\s*=|v-html|insertAdjacentHTML/,
  },
  {
    check_id: 3,
    severity: "Media",
    title: "Cliente Supabase/Firebase no código — conferir auth e RLS (checks #1/#3)",
    re: /createClient\(|SUPABASE_URL|firebaseConfig|firestore\(\)/,
  },
];

const WEBHOOK_RE = /webhook/i;
// Markers are searched in CODE ONLY: comments are stripped first, because a
// comment like "sem constructEvent" must not count as verification present.
const WEBHOOK_VERIFY_RE =
  /constructEvent|verifySignature|verifyWebhook|createHmac|timingSafeEqual|x-signature|stripe-signature/i;

function stripComments(content: string): string {
  return content
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/(^|[^:"'])\/\/[^\n]*/g, "$1 ");
}

function clip(line: string): string {
  const clean = redact(line.trim());
  return clean.length > 160 ? clean.slice(0, 157) + "..." : clean;
}

export async function scanRedFlags(target: string): Promise<ToolOutput> {
  if (!(await isDirectory(target))) {
    return { findings: [], summary: `scan_red_flags: alvo não é um diretório: ${target}` };
  }

  const findings: Finding[] = [];

  const allFiles = await walkFiles(target, () => true);
  for (const file of allFiles) {
    const name = path.basename(file);
    if (name.startsWith(".env") && name !== ".env.example") {
      findings.push({
        check_id: 2,
        title: "Arquivo .env presente no projeto — conferir .gitignore e nunca commitar",
        severity: "Media",
        confidence: "sinal",
        evidence: "arquivo .env presente (conteúdo não lido nesta tool)",
        file: rel(target, file),
      });
    }
  }

  const codeFiles = await walkFiles(target, (_relPath, name) =>
    CODE_EXTS.has(path.extname(name).toLowerCase()),
  );

  let webhookVerifiedFiles = 0;
  for (const file of codeFiles) {
    const lines = await readLines(file);
    lines.forEach((line, i) => {
      for (const rule of LINE_RULES) {
        if (rule.re.test(line)) {
          findings.push({
            check_id: rule.check_id,
            title: rule.title,
            severity: rule.severity,
            confidence: "sinal",
            evidence: clip(line),
            file: rel(target, file),
            line: i + 1,
          });
        }
      }
    });

    const content = await readText(file);
    if (WEBHOOK_RE.test(content)) {
      if (WEBHOOK_VERIFY_RE.test(stripComments(content))) {
        webhookVerifiedFiles++;
      } else {
        const firstWebhookLine = lines.findIndex((l) => WEBHOOK_RE.test(l));
        findings.push({
          check_id: 6,
          title: "Handler de webhook sem marcador de verificação de assinatura",
          severity: "Alta",
          confidence: "sinal",
          evidence:
            "arquivo trata webhook mas não contém constructEvent/verifySignature/createHmac/x-signature — " +
            "confirmar com o teste dinâmico (webhook forjado)",
          file: rel(target, file),
          line: firstWebhookLine >= 0 ? firstWebhookLine + 1 : undefined,
        });
      }
    }
  }

  const byCheck = new Map<number, number>();
  for (const f of findings) byCheck.set(f.check_id, (byCheck.get(f.check_id) ?? 0) + 1);
  const parts = [...byCheck.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([c, n]) => `#${c}: ${n}`)
    .join(", ");
  return {
    findings,
    summary:
      `scan_red_flags em ${target}: ${findings.length} sinal(is) (${parts || "nenhum"}). ` +
      (webhookVerifiedFiles > 0
        ? `${webhookVerifiedFiles} arquivo(s) de webhook COM verificação de assinatura (sinal bom). `
        : "") +
      `Sinal é suspeita, não prova: cada achado pede o teste dinâmico correspondente da skill.`,
  };
}
