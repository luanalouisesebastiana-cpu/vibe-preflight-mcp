import type { Finding } from "../types.js";

/**
 * generate_report — merges tool findings + agent-judged items into the
 * vibe-code-preflight skill's report model and computes the launch gate.
 *
 * Gate rules (skill "Portão de publicação" + MCP spec):
 *  - NÃO PUBLICAR: any Critica finding with confidence "provado", OR any
 *    FALHOU on checks #12 (agent with prod credentials), #18 (backup reachable
 *    by the agent) or #19 (no spec), OR more than 2 Alta findings.
 *  - PUBLICAR COM RISCO ACEITO: 1-2 Alta findings (or Critica only as "sinal"),
 *    to be accepted in writing by the owner, with deadline.
 *  - PUBLICAR: everything else approved or N/A justified.
 * The MCP computes this from evidence; the final word stays with the skill/owner.
 */

export interface JudgedItem {
  check_id: number;
  title?: string;
  tipo?: string;
  resultado: "FALHOU" | "PASSOU" | "N/A";
  evidence?: string;
}

export interface ReportInput {
  project: string;
  findings: Finding[];
  judged?: JudgedItem[];
}

const TIPO_BY_CHECK: Record<number, string> = {
  1: "AUTO+SEMI", 2: "AUTO", 3: "SEMI", 4: "SEMI", 5: "SEMI",
  6: "AUTO+SEMI", 7: "SEMI", 8: "AUTO", 9: "JULG", 10: "AUTO",
  11: "AUTO", 12: "JULG", 13: "AUTO", 14: "AUTO", 15: "SEMI",
  16: "SEMI", 17: "AUTO+SEMI", 18: "JULG", 19: "JULG", 20: "SEMI",
  21: "JULG", 22: "SEMI", 23: "SEMI", 24: "AUTO", 25: "AUTO+SEMI",
  26: "JULG", 27: "JULG", 28: "SEMI",
};

const GATE_CHECKS = new Set([12, 18, 19]);

function escCell(s: string): string {
  return s.replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
}

export function computeGate(input: ReportInput): { verdict: string; reasons: string[] } {
  const reasons: string[] = [];
  const findings = input.findings ?? [];
  const judged = input.judged ?? [];

  const critProvado = findings.filter(
    (f) => f.severity === "Critica" && f.confidence === "provado",
  );
  if (critProvado.length > 0) {
    reasons.push(
      `${critProvado.length} achado(s) Crítica provado(s): ` +
        critProvado.map((f) => `#${f.check_id} ${f.title}`).join("; "),
    );
  }

  const gateFromFindings = findings.filter((f) => GATE_CHECKS.has(f.check_id));
  const gateFromJudged = judged.filter(
    (j) => GATE_CHECKS.has(j.check_id) && j.resultado === "FALHOU",
  );
  if (gateFromFindings.length > 0 || gateFromJudged.length > 0) {
    const ids = [
      ...new Set([
        ...gateFromFindings.map((f) => f.check_id),
        ...gateFromJudged.map((j) => j.check_id),
      ]),
    ];
    reasons.push(
      `falha em item de portão estrutural (${ids.map((i) => `#${i}`).join(", ")}: ` +
        `credencial de produção do agente, backup alcançável ou spec inexistente)`,
    );
  }

  const altaCount = findings.filter((f) => f.severity === "Alta").length;
  const critSinalCount = findings.filter(
    (f) => f.severity === "Critica" && f.confidence === "sinal",
  ).length;
  const riskCount = altaCount + critSinalCount;
  if (riskCount > 2) {
    reasons.push(`${riskCount} achados Alta (ou Crítica-sinal) — acima do limite de 2 para risco aceito`);
  }

  if (critProvado.length > 0 || gateFromFindings.length > 0 || gateFromJudged.length > 0 || riskCount > 2) {
    return { verdict: "NÃO PUBLICAR", reasons };
  }
  if (riskCount >= 1) {
    return {
      verdict: "PUBLICAR COM RISCO ACEITO",
      reasons: [
        `${riskCount} achado(s) Alta/Crítica-sinal pendente(s) — exige aceite por escrito do dono, com prazo e responsável`,
      ],
    };
  }
  return { verdict: "PUBLICAR", reasons: ["nenhum item Crítico/Alta pendente"] };
}

export function generateReport(input: ReportInput): string {
  const findings = input.findings ?? [];
  const judged = input.judged ?? [];
  const date = new Date().toISOString().slice(0, 10);

  const byCheck = new Map<number, Finding[]>();
  for (const f of findings) {
    const arr = byCheck.get(f.check_id) ?? [];
    arr.push(f);
    byCheck.set(f.check_id, arr);
  }
  const judgedByCheck = new Map<number, JudgedItem>();
  for (const j of judged) judgedByCheck.set(j.check_id, j);

  const checkIds = [...new Set([...byCheck.keys(), ...judgedByCheck.keys()])].sort(
    (a, b) => a - b,
  );

  const rows: string[] = [];
  for (const id of checkIds) {
    const fs = byCheck.get(id) ?? [];
    const j = judgedByCheck.get(id);
    const title = fs[0]?.title ?? j?.title ?? `Check #${id}`;
    const tipo = j?.tipo ?? TIPO_BY_CHECK[id] ?? "—";
    let resultado: string;
    if (fs.length > 0) resultado = "FALHOU";
    else if (j) resultado = j.resultado;
    else resultado = "—";
    const evidenceParts: string[] = fs.map((f) => {
      const loc = f.file ? ` (${f.file}${f.line ? ":" + f.line : ""})` : "";
      return `${f.severity}/${f.confidence}: ${f.evidence}${loc}`;
    });
    if (j?.evidence) evidenceParts.push(j.evidence);
    if (fs.length > 3) {
      rows.push(
        `| ${id} | ${escCell(title)} | ${tipo} | ${resultado} | ${escCell(evidenceParts.slice(0, 3).join("; ") + `; +${fs.length - 3} achado(s)`)} |`,
      );
    } else {
      rows.push(
        `| ${id} | ${escCell(title)} | ${tipo} | ${resultado} | ${escCell(evidenceParts.join("; ") || "—")} |`,
      );
    }
  }

  const { verdict, reasons } = computeGate(input);

  return [
    `# Preflight — ${input.project} — ${date}`,
    ``,
    `Gerado por vibe-preflight-mcp v0.1 (evidência automática) + itens julgados pela skill.`,
    ``,
    `| # | Erro | Tipo | Resultado | Evidência |`,
    `|---|------|------|-----------|-----------|`,
    ...(rows.length ? rows : [`| — | (nenhum achado) | — | PASSOU | — |`]),
    ``,
    `## Veredito do portão: ${verdict}`,
    ``,
    `Motivos: ${reasons.join("; ")}.`,
    ``,
    `## Reteste: pendente — corrigir no servidor/processo e retestar os itens FALHOU.`,
    ``,
  ].join("\n");
}
