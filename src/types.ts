/**
 * Shared types for vibe-preflight-mcp.
 *
 * A Finding is one piece of structured evidence about one of the 28
 * vibe-code-preflight checks. HARD RULE (house standard, from
 * scan-red-flags.sh): a finding NEVER contains a secret value — only the
 * variable/pattern name, file and line.
 */
export type Severity = "Critica" | "Alta" | "Media" | "Baixa";
export type Confidence = "provado" | "sinal";

export interface Finding {
  /** Preflight error number, 1-28. */
  check_id: number;
  title: string;
  severity: Severity;
  /** "provado" = statically/actively demonstrated; "sinal" = suspicion to confirm dynamically. */
  confidence: Confidence;
  /** Short evidence string. Secret values are ALWAYS redacted before landing here. */
  evidence: string;
  /** Path relative to the scanned target, when applicable. */
  file?: string;
  line?: number;
}

export interface ToolOutput {
  findings: Finding[];
  summary: string;
}
