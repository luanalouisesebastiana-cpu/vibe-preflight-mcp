import { execFile } from "node:child_process";
import { promises as fs } from "node:fs";
import path from "node:path";

export const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".next",
  ".nuxt",
  "coverage",
  "vendor",
  ".turbo",
]);

const MAX_FILE_BYTES = 1_000_000;

/**
 * Recursively list files under root (absolute paths, sorted).
 * `keep(relPath, fileName)` decides which files are returned.
 * Never descends into node_modules/.git/dist etc.
 */
export async function walkFiles(
  root: string,
  keep: (relPath: string, fileName: string) => boolean,
): Promise<string[]> {
  const out: string[] = [];
  async function rec(dir: string): Promise<void> {
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) await rec(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const relPath = path.relative(root, full).split(path.sep).join("/");
      if (!keep(relPath, entry.name)) continue;
      try {
        const st = await fs.stat(full);
        if (st.size > MAX_FILE_BYTES) continue;
      } catch {
        continue;
      }
      out.push(full);
    }
  }
  await rec(root);
  return out.sort();
}

export async function readText(file: string): Promise<string> {
  try {
    return await fs.readFile(file, "utf8");
  } catch {
    return "";
  }
}

export async function readLines(file: string): Promise<string[]> {
  const content = await readText(file);
  return content.split(/\r?\n/);
}

export function rel(root: string, file: string): string {
  return path.relative(root, file).split(path.sep).join("/");
}

export function lineOfIndex(content: string, index: number): number {
  return content.slice(0, index).split("\n").length;
}

export async function isDirectory(p: string): Promise<boolean> {
  try {
    return (await fs.stat(p)).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Redaction — the house rule from scan-red-flags.sh: a secret VALUE never
 * appears in output; only the variable name and location do. Applied to any
 * evidence string that may quote source code.
 */
export function redact(text: string): string {
  return text
    .replace(
      /((?:KEY|SECRET|SENHA|PASSWORD|PASSWD|TOKEN|CREDENTIAL)[A-Za-z0-9_]*\s*[:=]\s*)[^\s"']+/gi,
      "$1[REDACTED]",
    )
    .replace(/([:=]\s*["'])[^"']{4,}(["'])/g, "$1[REDACTED]$2")
    .replace(/\bsk_(?:live|test)_[A-Za-z0-9]+/g, "[REDACTED]")
    .replace(/\bsk-[A-Za-z0-9_-]{8,}/g, "[REDACTED]")
    .replace(/\bAKIA[0-9A-Z]{8,}/g, "[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)*/g, "[REDACTED]")
    .replace(
      /((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^:\s/]+:)[^@\s]+@/gi,
      "$1[REDACTED]@",
    );
}

/** Run a command without a shell; never throws — returns exit code and stdout. */
export function runCmd(
  cmd: string,
  args: string[],
  opts: { cwd?: string; timeout?: number; maxBuffer?: number } = {},
): Promise<{ stdout: string; code: number }> {
  return new Promise((resolve) => {
    execFile(
      cmd,
      args,
      {
        cwd: opts.cwd,
        timeout: opts.timeout ?? 20_000,
        maxBuffer: opts.maxBuffer ?? 16 * 1024 * 1024,
      },
      (err, stdout) => {
        let code = 0;
        if (err) {
          const c = (err as { code?: unknown }).code;
          code = typeof c === "number" ? c : 1;
        }
        resolve({ stdout: stdout?.toString() ?? "", code });
      },
    );
  });
}
