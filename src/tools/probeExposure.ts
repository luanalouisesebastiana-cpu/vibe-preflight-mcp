import type { Finding, ToolOutput } from "../types.js";

/**
 * probe_exposure — preflight check #11 (public-by-default publishing).
 * GET-only probes against the GIVEN ORIGIN only (never follows redirects to
 * other hosts), 5s timeout per request:
 *  - /.env and /.git/HEAD, /.git/config exposure
 *  - /debug route answering
 *  - security headers on the base page (CSP, HSTS, X-Content-Type-Options)
 *  - source-map references in the base HTML
 */

const CHECK_ID = 11;
const TIMEOUT_MS = 5_000;

interface ProbeResult {
  status: number;
  headers: Headers;
  body: string;
}

async function get(url: string): Promise<ProbeResult | null> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      redirect: "manual",
      headers: { "user-agent": "vibe-preflight-mcp/0.1 (preflight probe)" },
    });
    const body = (await res.text()).slice(0, 200_000);
    return { status: res.status, headers: res.headers, body };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function probeExposure(rawUrl: string): Promise<ToolOutput> {
  let origin: string;
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("protocol");
    origin = u.origin;
  } catch {
    return { findings: [], summary: `probe_exposure: URL inválida: ${rawUrl}` };
  }

  const findings: Finding[] = [];
  const protectedNotes: string[] = [];
  const failed: string[] = [];

  // --- base page: headers + source maps ---
  const base = await get(origin + "/");
  if (base === null) {
    failed.push("página base não respondeu");
  } else if (base.status >= 200 && base.status < 400) {
    const headerChecks: Array<{ name: string; severity: Finding["severity"]; label: string }> = [
      { name: "content-security-policy", severity: "Media", label: "Content-Security-Policy" },
      { name: "strict-transport-security", severity: "Baixa", label: "Strict-Transport-Security" },
      { name: "x-content-type-options", severity: "Baixa", label: "X-Content-Type-Options" },
    ];
    for (const h of headerChecks) {
      if (!base.headers.get(h.name)) {
        findings.push({
          check_id: CHECK_ID,
          title: `Header de segurança ausente: ${h.label}`,
          severity: h.severity,
          confidence: "provado",
          evidence: `resposta de ${origin}/ sem o header ${h.name}`,
        });
      } else {
        protectedNotes.push(`header ${h.label} presente`);
      }
    }
    if (/sourceMappingURL|\.js\.map\b/.test(base.body)) {
      findings.push({
        check_id: CHECK_ID,
        title: "Source map referenciado no HTML público",
        severity: "Media",
        confidence: "sinal",
        evidence: "HTML da página base referencia .map/sourceMappingURL — código-fonte legível em produção",
      });
    }
  }

  // --- /.env ---
  const env = await get(origin + "/.env");
  if (env === null) {
    failed.push("/.env não respondeu");
  } else if (env.status === 200 && /^[A-Z][A-Z0-9_]*\s*=/m.test(env.body)) {
    findings.push({
      check_id: CHECK_ID,
      title: "Arquivo .env exposto publicamente",
      severity: "Critica",
      confidence: "provado",
      evidence: `GET /.env respondeu 200 com conteúdo em formato KEY=valor (valores não reproduzidos)`,
    });
  } else if (env.status === 200) {
    findings.push({
      check_id: CHECK_ID,
      title: "Rota /.env responde 200 (conteúdo não confirmado como .env)",
      severity: "Media",
      confidence: "sinal",
      evidence: "GET /.env respondeu 200 sem formato KEY=valor reconhecível",
    });
  } else {
    protectedNotes.push(`/.env protegido (HTTP ${env.status})`);
  }

  // --- /.git ---
  const gitHead = await get(origin + "/.git/HEAD");
  if (gitHead !== null && gitHead.status === 200 && gitHead.body.trim().startsWith("ref:")) {
    findings.push({
      check_id: CHECK_ID,
      title: "Repositório .git exposto publicamente (/.git/HEAD)",
      severity: "Critica",
      confidence: "provado",
      evidence: "GET /.git/HEAD respondeu 200 com 'ref:' — histórico e código-fonte baixáveis",
    });
  } else if (gitHead !== null) {
    protectedNotes.push(`/.git/HEAD protegido (HTTP ${gitHead.status})`);
  } else {
    failed.push("/.git/HEAD não respondeu");
  }

  const gitConfig = await get(origin + "/.git/config");
  if (gitConfig !== null && gitConfig.status === 200 && gitConfig.body.includes("[core]")) {
    findings.push({
      check_id: CHECK_ID,
      title: "Repositório .git exposto publicamente (/.git/config)",
      severity: "Critica",
      confidence: "provado",
      evidence: "GET /.git/config respondeu 200 com seção [core]",
    });
  }

  // --- /debug ---
  const debug = await get(origin + "/debug");
  if (debug !== null && debug.status === 200) {
    findings.push({
      check_id: CHECK_ID,
      title: "Rota /debug acessível publicamente",
      severity: "Media",
      confidence: "sinal",
      evidence: "GET /debug respondeu 200 — conferir se é superfície de debug esquecida em produção",
    });
  } else if (debug !== null) {
    protectedNotes.push(`/debug protegido (HTTP ${debug.status})`);
  }

  const summary =
    `probe_exposure em ${origin}: ${findings.length} achado(s). ` +
    (protectedNotes.length ? `Protegido: ${protectedNotes.join("; ")}. ` : "") +
    (failed.length ? `Sem resposta: ${failed.join("; ")}. ` : "") +
    `Somente GET, somente nesta origem.`;

  return { findings, summary };
}
