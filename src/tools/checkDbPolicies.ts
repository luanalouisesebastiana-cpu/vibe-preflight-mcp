import path from "node:path";
import type { Finding, ToolOutput } from "../types.js";
import { isDirectory, lineOfIndex, readText, rel, walkFiles } from "../util.js";

/**
 * check_db_policies — preflight check #1 (database access control), STATIC
 * analysis only (the live Supabase Advisor / pg_tables query is v0.2):
 *  - SQL/migrations: CREATE TABLE without a matching ENABLE ROW LEVEL
 *    SECURITY for that table -> Critica (provado estaticamente)
 *  - Policies with USING (true) / WITH CHECK (true) -> Critica
 *  - Firebase rules (firestore.rules / *.rules) with `allow ...: if true`
 *    -> Critica
 */

const CHECK_ID = 1;

const CREATE_TABLE_RE =
  /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:["'`]?[\w]+["'`]?\.)?["'`]?([\w]+)["'`]?/gi;
const ENABLE_RLS_RE =
  /alter\s+table\s+(?:only\s+)?(?:["'`]?[\w]+["'`]?\.)?["'`]?([\w]+)["'`]?[^;]*?enable\s+row\s+level\s+security/gi;
const USING_TRUE_RE = /using\s*\(\s*true\s*\)/gi;
const WITH_CHECK_TRUE_RE = /with\s+check\s*\(\s*true\s*\)/gi;
const FIREBASE_OPEN_RE = /allow\s+[\w\s,]+:\s*if\s+true\b|allow\s+[^;\n]*?:\s*if\s+true\b/;

function isDbArtifact(_relPath: string, name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower.endsWith(".sql") ||
    lower.endsWith(".rules") ||
    lower === "firestore.rules"
  );
}

export async function checkDbPolicies(target: string): Promise<ToolOutput> {
  if (!(await isDirectory(target))) {
    return { findings: [], summary: `check_db_policies: alvo não é um diretório: ${target}` };
  }

  const artifacts = await walkFiles(target, isDbArtifact);
  if (artifacts.length === 0) {
    return {
      findings: [],
      summary:
        `check_db_policies em ${target}: nenhum artefato de banco (SQL/migrations/Firebase rules) ` +
        `encontrado — nada a verificar estaticamente. A checagem viva (Supabase Advisor/pg_tables) é da v0.2.`,
    };
  }

  const findings: Finding[] = [];

  for (const file of artifacts) {
    const content = await readText(file);
    const relFile = rel(target, file);
    const lower = path.basename(file).toLowerCase();

    if (lower.endsWith(".sql")) {
      const rlsEnabled = new Set<string>();
      for (const m of content.matchAll(ENABLE_RLS_RE)) {
        rlsEnabled.add(m[1].toLowerCase());
      }

      for (const m of content.matchAll(CREATE_TABLE_RE)) {
        const table = m[1].toLowerCase();
        if (!rlsEnabled.has(table)) {
          findings.push({
            check_id: CHECK_ID,
            title: `Tabela "${table}" sem Row Level Security`,
            severity: "Critica",
            confidence: "provado",
            evidence: `CREATE TABLE ${table} sem ALTER TABLE ... ENABLE ROW LEVEL SECURITY correspondente neste projeto`,
            file: relFile,
            line: lineOfIndex(content, m.index ?? 0),
          });
        }
      }

      for (const m of content.matchAll(USING_TRUE_RE)) {
        findings.push({
          check_id: CHECK_ID,
          title: "Policy permissiva com USING (true) — qualquer um lê tudo",
          severity: "Critica",
          confidence: "provado",
          evidence: "policy com USING (true) encontrada na migration",
          file: relFile,
          line: lineOfIndex(content, m.index ?? 0),
        });
      }
      for (const m of content.matchAll(WITH_CHECK_TRUE_RE)) {
        findings.push({
          check_id: CHECK_ID,
          title: "Policy permissiva com WITH CHECK (true) — qualquer um escreve tudo",
          severity: "Critica",
          confidence: "provado",
          evidence: "policy com WITH CHECK (true) encontrada na migration",
          file: relFile,
          line: lineOfIndex(content, m.index ?? 0),
        });
      }
    }

    if (lower.endsWith(".rules")) {
      const lines = content.split(/\r?\n/);
      lines.forEach((line, i) => {
        if (FIREBASE_OPEN_RE.test(line)) {
          findings.push({
            check_id: CHECK_ID,
            title: "Regra do Firebase/Firestore aberta (allow ...: if true)",
            severity: "Critica",
            confidence: "provado",
            evidence: "regra permite acesso sem autenticação (if true)",
            file: relFile,
            line: i + 1,
          });
        }
      });
    }
  }

  return {
    findings,
    summary:
      `check_db_policies (estático) em ${target}: ${artifacts.length} artefato(s) de banco, ` +
      `${findings.length} achado(s) Crítica. Existir policy não basta — a correção da policy ` +
      `se testa com a segunda conta (skill, check #1/#4).`,
  };
}
