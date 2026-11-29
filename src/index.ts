#!/usr/bin/env node
/**
 * vibe-preflight-mcp v0.1 — MCP server (stdio) for the vibe-code-preflight skill.
 *
 * Tools: scan_secrets, scan_red_flags, check_db_policies, probe_exposure,
 * generate_report. The MCP MEASURES (structured, redacted evidence); the
 * skill JUDGES. No telemetry, no network except probe_exposure's declared
 * target, read-only against every target.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { checkDbPolicies } from "./tools/checkDbPolicies.js";
import { probeExposure } from "./tools/probeExposure.js";
import { scanRedFlags } from "./tools/scanRedFlags.js";
import { scanSecrets } from "./tools/scanSecrets.js";
import { generateReport } from "./report/generateReport.js";
import type { ToolOutput } from "./types.js";

function jsonResult(output: ToolOutput) {
  return {
    content: [
      { type: "text" as const, text: JSON.stringify(output, null, 2) },
    ],
  };
}

const findingSchema = z.object({
  check_id: z.number().int().min(1).max(28),
  title: z.string(),
  severity: z.enum(["Critica", "Alta", "Media", "Baixa"]),
  confidence: z.enum(["provado", "sinal"]),
  evidence: z.string(),
  file: z.string().optional(),
  line: z.number().int().positive().optional(),
});

const judgedSchema = z.object({
  check_id: z.number().int().min(1).max(28),
  title: z.string().optional(),
  tipo: z.string().optional(),
  resultado: z.enum(["FALHOU", "PASSOU", "N/A"]),
  evidence: z.string().optional(),
});

const server = new McpServer({ name: "vibe-preflight-mcp", version: "0.1.0" });

server.tool(
  "scan_secrets",
  "Preflight check #2: scan a project directory for secrets (service_role, Stripe/OpenAI/AWS keys, DB URLs with passwords, private keys, generic SECRET/TOKEN assignments) in source files and git history. Uses gitleaks when available, otherwise a built-in regex scan. Public-by-design keys (anon/publishable/pk_) are reported as Baixa. Secret VALUES are never returned — only variable/pattern name, file and line.",
  { target: z.string().describe("Absolute or relative path to the project directory") },
  async ({ target }) => jsonResult(await scanSecrets(target)),
);

server.tool(
  "scan_red_flags",
  "Preflight checks #3/#5/#6/#8 as static signals (port of scan-red-flags.sh): role/plan/price read from the request body, premium decided in localStorage, webhook handlers without signature-verification markers, raw-HTML XSS sinks, Supabase/Firebase client usage, .env files present. Every finding is confidence 'sinal'.",
  { target: z.string().describe("Absolute or relative path to the project directory") },
  async ({ target }) => jsonResult(await scanRedFlags(target)),
);

server.tool(
  "check_db_policies",
  "Preflight check #1 (static): analyse SQL migrations and Firebase rules in a project directory — tables created without ENABLE ROW LEVEL SECURITY, policies with USING(true)/WITH CHECK(true), Firestore rules with 'allow ...: if true'. Returns an empty findings list with an explanatory summary when no DB artifacts exist.",
  { target: z.string().describe("Absolute or relative path to the project directory") },
  async ({ target }) => jsonResult(await checkDbPolicies(target)),
);

server.tool(
  "probe_exposure",
  "Preflight check #11: GET-only probes against the given URL's origin (5s timeouts, no cross-host redirects): /.env, /.git/HEAD, /.git/config, /debug, plus security headers (CSP/HSTS/X-Content-Type-Options) and source-map references on the base page.",
  { url: z.string().url().describe("Base URL of the deployed app, e.g. https://app.example.com") },
  async ({ url }) => jsonResult(await probeExposure(url)),
);

server.tool(
  "generate_report",
  "Merge findings from the other tools (plus optional agent-judged items) into the vibe-code-preflight markdown report with the launch-gate verdict computed by the skill's rules (NÃO PUBLICAR / PUBLICAR COM RISCO ACEITO / PUBLICAR). Returns the markdown as text.",
  {
    project: z.string().describe("Project/app name for the report header"),
    findings: z.array(findingSchema).describe("Findings returned by the other tools"),
    judged: z
      .array(judgedSchema)
      .optional()
      .describe("Optional judged items (checks that need the spec/human judgment)"),
  },
  async ({ project, findings, judged }) => ({
    content: [
      {
        type: "text" as const,
        text: generateReport({ project, findings, judged }),
      },
    ],
  }),
);

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  // stderr is safe for logs; stdout is the protocol channel.
  console.error("vibe-preflight-mcp v0.1.0 listening on stdio");
}

main().catch((err) => {
  console.error("fatal:", err);
  process.exit(1);
});
