import { promises as fs } from "node:fs";
import path from "node:path";
import type { Finding, Severity, ToolOutput } from "../types.js";
import { isDirectory, readLines, rel, runCmd, walkFiles } from "../util.js";

/**
 * scan_secrets — preflight check #2 (secret / service-role key in the browser
 * bundle or committed to git).
 *
 * Strategy: use gitleaks when the binary is on PATH (parse its JSON report);
 * otherwise fall back to a built-in regex scan over source/config files AND
 * the git history (`git log -p`) when a .git directory exists.
 *
 * Classification: anon / publishable / pk_ keys are public-by-design
 * (severity Baixa, informational). Everything else is Critica/Alta.
 * Values are NEVER copied into findings — only pattern kind + variable name.
 */

const CHECK_ID = 2;

const SCAN_EXTS = new Set([
  ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
  ".json", ".yml", ".yaml", ".toml",
  ".html", ".vue", ".svelte",
  ".py", ".rb", ".php", ".sh",
]);

function keepFile(relPath: string, name: string): boolean {
  if (name === ".env.example") return false;
  if (name.startsWith(".env")) return true;
  if (name.endsWith(".map") || name.endsWith(".lock")) return false;
  return SCAN_EXTS.has(path.extname(name).toLowerCase());
}

interface TokenPattern {
  id: string;
  re: RegExp;
  severity: Severity;
  title: string;
  kind: string;
}

const TOKEN_PATTERNS: TokenPattern[] = [
  { id: "stripe-live", re: /\bsk_live_[A-Za-z0-9]+/, severity: "Critica", title: "Chave secreta Stripe live (sk_live_) no código", kind: "sk_live_" },
  { id: "stripe-test", re: /\bsk_test_[A-Za-z0-9]+/, severity: "Alta", title: "Chave Stripe de teste (sk_test_) no código", kind: "sk_test_" },
  { id: "aws-akid", re: /\bAKIA[0-9A-Z]{16}/, severity: "Critica", title: "Access key AWS (AKIA…) no código", kind: "AKIA" },
  { id: "private-key", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/, severity: "Critica", title: "Chave privada (bloco PEM) no código", kind: "PRIVATE KEY" },
  { id: "openai-style", re: /\bsk-[A-Za-z0-9]{16,}/, severity: "Alta", title: "Chave estilo OpenAI (sk-…) no código", kind: "sk-" },
  { id: "db-url-password", re: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^:\s/]+:[^@\s]+@/i, severity: "Alta", title: "URL de banco com senha embutida", kind: "DATABASE_URL" },
];

const PUBLIC_NAME_RE = /(ANON|PUBLISHABLE|PUBLIC)/i;
const SECRET_NAME_RE = /(SECRET|SENHA|PASSWORD|PASSWD|API_KEY|APIKEY|TOKEN|PRIVATE)/i;
const ASSIGN_RE =
  /\b([A-Za-z0-9_]*(?:SECRET|SENHA|PASSWORD|PASSWD|API_KEY|APIKEY|TOKEN|PRIVATE_KEY|ANON_KEY|PUBLISHABLE)[A-Za-z0-9_]*)\s*[:=]\s*["']?([^\s"']{8,})/;
const PUBLIC_PREFIXED_SECRET_RE =
  /\b((?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Za-z0-9_]*(?:SECRET|SERVICE|PRIVATE|SENHA|PASSWORD)[A-Za-z0-9_]*)\s*[:=]/;
const PLACEHOLDER_RE = /^(process\.env|import\.meta\.env|\$\{|<|changeme|x{4,})/i;

function scanLineForSecrets(
  rawLine: string,
): Array<{ severity: Severity; title: string; evidence: string }> {
  const hits: Array<{ severity: Severity; title: string; evidence: string }> = [];
  // A comment merely MENTIONING service_role (e.g. "the service_role lives
  // only on the server") is documentation, not a key. Token-shaped patterns
  // (sk_live_, AKIA, PEM, DB URLs) still run on the raw line; the bare
  // service_role heuristic runs on comment-stripped code.
  const codeLine = rawLine.replace(/^\s*(?:\/\/|#|--|\*).*/, "");
  const line = rawLine;

  if (/service_role/i.test(codeLine)) {
    hits.push({
      severity: "Critica",
      title: "Chave service_role presente no código (bypassa todo o RLS)",
      evidence: "padrão service_role detectado — valor redigido",
    });
  }

  const pubPrefixed = line.match(PUBLIC_PREFIXED_SECRET_RE);
  if (pubPrefixed) {
    hits.push({
      severity: "Critica",
      title: "Segredo com prefixo público (NEXT_PUBLIC_/VITE_) — vai embutido no bundle do cliente",
      evidence: `variável ${pubPrefixed[1]} — valor redigido`,
    });
  }

  for (const p of TOKEN_PATTERNS) {
    if (p.re.test(line)) {
      hits.push({
        severity: p.severity,
        title: p.title,
        evidence: `token ${p.kind} embutido no código — valor redigido`,
      });
    }
  }

  const assign = line.match(ASSIGN_RE);
  if (assign) {
    const [, name, value] = assign;
    if (!PLACEHOLDER_RE.test(value)) {
      if (PUBLIC_NAME_RE.test(name) || /^pk_(?:live|test)_/.test(value)) {
        hits.push({
          severity: "Baixa",
          title: "Chave pública por design (anon/publishable) — ok no cliente, desde que o RLS proteja os dados",
          evidence: `variável ${name} — valor redigido`,
        });
      } else if (SECRET_NAME_RE.test(name)) {
        const sev: Severity = /SERVICE|PRIVATE/.test(name) ? "Critica" : "Alta";
        hits.push({
          severity: sev,
          title: `Segredo atribuído em código (${name})`,
          evidence: `variável ${name} com valor literal — valor redigido`,
        });
      }
    }
  }

  if (/\bpk_(?:live|test)_[A-Za-z0-9]+/.test(line) && !assign) {
    hits.push({
      severity: "Baixa",
      title: "Chave pública por design (pk_) — ok no cliente",
      evidence: "token pk_ detectado — valor redigido",
    });
  }

  return hits;
}

function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    const key = `${f.check_id}|${f.title}|${f.file ?? ""}|${f.line ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

async function scanWithGitleaks(target: string): Promise<Finding[] | null> {
  const which = await runCmd("which", ["gitleaks"]);
  if (which.code !== 0) return null;

  const reportPath = path.join(
    "/tmp",
    `vibe-preflight-gitleaks-${process.pid}.json`,
  );
  try {
    await runCmd(
      "gitleaks",
      [
        "detect",
        "--source", target,
        "--report-format", "json",
        "--report-path", reportPath,
        "--no-banner",
      ],
      { timeout: 120_000, maxBuffer: 64 * 1024 * 1024 },
    );
    const raw = await fs.readFile(reportPath, "utf8").catch(() => "");
    if (!raw.trim()) return [];
    const entries = JSON.parse(raw) as Array<{
      RuleID?: string;
      File?: string;
      StartLine?: number;
    }>;
    // NOTE: gitleaks entries carry Secret/Match fields — deliberately never read.
    return entries.map((e) => {
      const rule = e.RuleID ?? "secret";
      const sev: Severity = /private-key|aws|service-role/i.test(rule)
        ? "Critica"
        : "Alta";
      return {
        check_id: CHECK_ID,
        title: `Segredo detectado pelo gitleaks (${rule})`,
        severity: sev,
        confidence: "provado" as const,
        evidence: `regra gitleaks ${rule} — valor redigido`,
        file: e.File,
        line: e.StartLine,
      };
    });
  } catch {
    return null; // any failure → built-in fallback
  } finally {
    await fs.unlink(reportPath).catch(() => undefined);
  }
}

async function scanGitHistory(target: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const { stdout, code } = await runCmd(
    "git",
    ["-C", target, "log", "-p", "--all", "-U0", "--no-color"],
    { timeout: 60_000, maxBuffer: 32 * 1024 * 1024 },
  );
  if (code !== 0 || !stdout) return findings;

  let commit = "";
  let currentFile = "";
  const seen = new Set<string>();
  for (const line of stdout.split("\n")) {
    const cm = line.match(/^commit ([0-9a-f]{40})/);
    if (cm) {
      commit = cm[1].slice(0, 7);
      continue;
    }
    const fm = line.match(/^\+\+\+ b\/(.*)$/);
    if (fm) {
      currentFile = fm[1];
      continue;
    }
    if (!line.startsWith("+") || line.startsWith("+++")) continue;
    for (const hit of scanLineForSecrets(line.slice(1))) {
      if (hit.severity === "Baixa") continue; // public keys in history are not the issue
      const key = `${hit.title}|${currentFile}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        check_id: CHECK_ID,
        title: hit.title,
        severity: hit.severity,
        confidence: "provado",
        evidence: `${hit.evidence} — presente no histórico git (commit ${commit})`,
        file: currentFile || undefined,
      });
    }
  }
  return findings;
}

async function scanWithBuiltin(target: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const files = await walkFiles(target, keepFile);
  for (const file of files) {
    const lines = await readLines(file);
    lines.forEach((line, i) => {
      for (const hit of scanLineForSecrets(line)) {
        findings.push({
          check_id: CHECK_ID,
          title: hit.title,
          severity: hit.severity,
          confidence: "provado",
          evidence: hit.evidence,
          file: rel(target, file),
          line: i + 1,
        });
      }
    });
  }
  return findings;
}

export async function scanSecrets(target: string): Promise<ToolOutput> {
  if (!(await isDirectory(target))) {
    return { findings: [], summary: `scan_secrets: alvo não é um diretório: ${target}` };
  }

  const viaGitleaks = await scanWithGitleaks(target);
  if (viaGitleaks !== null) {
    const findings = dedupe(viaGitleaks);
    return {
      findings,
      summary: `scan_secrets (via gitleaks) em ${target}: ${findings.length} achado(s). Valores sempre redigidos.`,
    };
  }

  const fileFindings = await scanWithBuiltin(target);
  let historyFindings: Finding[] = [];
  let historyNote = "sem .git — histórico não verificado";
  try {
    if (await isDirectory(path.join(target, ".git"))) {
      historyFindings = await scanGitHistory(target);
      historyNote = "histórico git verificado";
    }
  } catch {
    /* history scan is best-effort */
  }

  const findings = dedupe([...fileFindings, ...historyFindings]);
  const crit = findings.filter((f) => f.severity === "Critica").length;
  const alta = findings.filter((f) => f.severity === "Alta").length;
  return {
    findings,
    summary:
      `scan_secrets (fallback embutido; gitleaks não encontrado no PATH) em ${target}: ` +
      `${findings.length} achado(s) — ${crit} Crítica, ${alta} Alta; ${historyNote}. ` +
      `Chaves anon/publishable são públicas por design (Baixa). Valores sempre redigidos.`,
  };
}
