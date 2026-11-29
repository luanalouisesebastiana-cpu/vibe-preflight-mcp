![Vibe-Preflight MCP — o preflight de vibe coding como servidor MCP](assets/banner.png)

# vibe-preflight-mcp

![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)
![Tipo](https://img.shields.io/badge/tipo-Servidor%20MCP-blue.svg)
![Versão](https://img.shields.io/badge/vers%C3%A3o-0.1.0-orange.svg)
![Tools](https://img.shields.io/badge/tools-5-red.svg)
![Testes](https://img.shields.io/badge/testes-25%2F25%20PASS-brightgreen.svg)

> **Servidor MCP que executa o preflight de apps de vibe coding.**
> Ele roda as checagens automáticas dos erros mais comuns de quem desenvolve com IA —
> segredo vazado, RLS desligada, webhook sem assinatura, `.env` exposto — e devolve
> **evidência estruturada** para o seu agente julgar e aplicar o portão de lançamento
> da skill [**vibe-code-preflight**](https://github.com/luanalouisesebastiana-cpu/vibe-code-preflight).

---

## Para que serve

Apps feitos com Lovable, Bolt, Cursor, Replit e afins repetem os mesmos erros: ~45% do
código gerado por IA reprova em segurança (Veracode) e 91% dos apps vibe coding publicados
tinham ao menos uma vulnerabilidade num estudo com 200 apps. A skill
[vibe-code-preflight](https://github.com/luanalouisesebastiana-cpu/vibe-code-preflight)
mapeou esses **28 erros** e sabe julgá-los — mas julgar exige **medir** primeiro.

Este MCP é a mão que mede:

- Para **agentes** (Claude Code, Cursor, Muse e qualquer cliente MCP) auditarem um
  projeto ou uma URL com ferramentas de verdade, não com achismo.
- Para **quem desenvolve com IA** rodar o mesmo preflight antes de cada publicação.
- Com uma regra inegociável: **segredo nunca aparece na saída** — só nome da variável,
  arquivo e linha, sempre redigido.

**Princípio da dupla:** o MCP mede, a skill julga. O MCP entrega achados com severidade e
confiança (`provado` × `sinal`); o veredito do portão é calculado no relatório — e a
decisão final é sempre do método, não da ferramenta.

## As 5 ferramentas (v0.1)

| Tool | Erro(s) | O que faz |
|------|---------|-----------|
| `scan_secrets` | #2 | Procura segredos no código **e no histórico git** (gitleaks se instalado; senão, motor próprio de regex). Classifica chave pública por design (`anon`, `pk_`) × chave secreta. Valor sempre redigido. |
| `scan_red_flags` | #3, #5, #6, #8 | Sinais clássicos de vibe coding: papel/plano vindo do cliente, premium em `localStorage`, webhook sem verificação de assinatura, HTML cru com dado do usuário, `.env` presente. |
| `check_db_policies` | #1 | Análise estática do banco: tabela criada **sem RLS**, policy com `USING (true)`, regra do Firebase `allow ... if true` (Supabase/Postgres + Firestore). |
| `probe_exposure` | #11 | Sondas **GET** na URL do app: `/.env`, `/.git/HEAD`, `/.git/config`, `/debug`, headers de segurança e source maps. Só a origem informada, timeout curto. |
| `generate_report` | todos | Junta os achados e gera o **relatório no modelo da skill**, com o veredito do portão calculado: Crítica provada (ou #12/#18/#19 julgados reprovados) = **NÃO PUBLICAR**; 1–2 Altas = **RISCO ACEITO**; 3+ Altas = **NÃO PUBLICAR**; limpo = **PUBLICAR**. |

Toda tool retorna JSON no formato:

```json
{
  "findings": [
    {
      "check_id": 1,
      "title": "Tabela sem RLS habilitado",
      "severity": "Critica",
      "confidence": "provado",
      "evidence": "CREATE TABLE orders sem 'enable row level security'",
      "file": "supabase/migrations/001_init.sql",
      "line": 3
    }
  ],
  "summary": "1 achado (1 Critica)"
}
```

## Instalação — passo a passo

### 1. Baixe e compile

```bash
git clone https://github.com/luanalouisesebastiana-cpu/vibe-preflight-mcp.git
cd vibe-preflight-mcp
npm install
npm run build
```

Requisitos: Node.js 18+ e npm. O gitleaks é **opcional** — se estiver no PATH, o
`scan_secrets` usa ele; senão, usa o motor próprio (cada execução declara qual motor rodou).

### 2. Conecte no seu agente

**Claude Code:**

```bash
claude mcp add vibe-preflight -- node /caminho/para/vibe-preflight-mcp/dist/index.js
```

**Cursor / outros clientes MCP** (arquivo de configuração MCP):

```json
{
  "mcpServers": {
    "vibe-preflight": {
      "command": "node",
      "args": ["/caminho/para/vibe-preflight-mcp/dist/index.js"]
    }
  }
}
```

### 3. Confira a conexão

Peça ao agente: **"quais tools do vibe-preflight você tem?"** — ele deve listar as 5:
`scan_secrets`, `scan_red_flags`, `check_db_policies`, `probe_exposure`, `generate_report`.

## Como usar

Em linguagem natural, o agente chama as tools na ordem do preflight:

```text
"roda o preflight neste projeto com o vibe-preflight-mcp"
"escaneia segredos e RLS deste repo e gera o relatório"
"esse deploy tá expondo .env? usa o probe_exposure em https://meuapp.exemplo.com"
```

Exemplo de fluxo completo:

```text
scan_secrets      → 2 achados (#2: service_role no cliente, sk_live_ no .env)
scan_red_flags    → 3 sinais  (#5 preço do cliente, #6 webhook, #11 premium local)
check_db_policies → 1 achado  (#1: orders sem RLS)
probe_exposure    → 0 achados (deploy protegido)
generate_report   → relatório + veredito: NÃO PUBLICAR (Críticas #1 e #2 provadas)
```

## Testes — a prova

O repositório traz **fixtures gêmeas**: `fixtures/vuln-app/` (um app vulnerável de
propósito, com segredos 100% falsos) e `fixtures/clean-app/` (o mesmo app corrigido).

```bash
npm test
```

**25 asserções** cobrem: achar tudo no app ruim, **zero** Crítica/Alta no app limpo,
nenhum valor de segredo vazando em nenhuma saída, `probe_exposure` contra um servidor
local vulnerável × um endurecido, e as 4 saídas do portão no `generate_report`.
Resultado atual: **25/25 PASS**. Há ainda o smoke test do protocolo MCP real via stdio:

```bash
node scripts/smoke.mjs   # initialize → tools/list → tools/call
```

## Segurança do próprio MCP

- **Só leitura.** Nenhuma tool escreve no alvo; as sondas são GET, sem seguir para outras
  origens, com timeout de 5s.
- **Segredo redigido** em toda saída — inclusive nos logs de teste.
- **Sem telemetria**, sem rede além do alvo declarado (e localhost nos testes).
- Alvo sempre explícito: sem `target`, sem execução.

## Estrutura do repositório

```text
vibe-preflight-mcp/
├── README.md
├── package.json
├── src/
│   ├── index.ts            ← servidor MCP (stdio, SDK oficial)
│   ├── types.ts            ← o Finding compartilhado
│   ├── util.ts             ← walk, redact(), execução de comandos
│   ├── tools/
│   │   ├── scanSecrets.ts
│   │   ├── scanRedFlags.ts
│   │   ├── checkDbPolicies.ts
│   │   └── probeExposure.ts
│   └── report/generateReport.ts
├── test/run-tests.ts       ← 25 asserções
├── fixtures/
│   ├── vuln-app/           ← app vulnerável de propósito (segredos falsos)
│   └── clean-app/          ← o gêmeo corrigido
├── scripts/smoke.mjs       ← smoke test do protocolo
├── assets/banner.png
└── LICENSE                 ← MIT
```

## Roadmap

- **v0.2** — `probe_endpoints` com a **matriz de duas contas** (anti-BOLA/IDOR testado de
  verdade) e `check_webhook` com webhook forjado em staging.
- **v0.3** — `check_dependencies` (pacote alucinado/CVE), `check_quality` (duplicação,
  complexidade, paginação) e `check_frontend` (SEO/acessibilidade).
- **v0.4** — `audit_agent_surface`: inventário das credenciais ao alcance de agentes no
  projeto — o erro pós-Replit/PocketOS que scanner nenhum cobre hoje.

O desenho completo está no [MCP-DESIGN.md da skill](https://github.com/luanalouisesebastiana-cpu/vibe-code-preflight/blob/main/MCP-DESIGN.md).

## Família

- [**vibe-code-preflight**](https://github.com/luanalouisesebastiana-cpu/vibe-code-preflight) — a skill: os 28 erros, o método e o portão (o cérebro desta ferramenta)
- [**vibecode-security-audit**](https://github.com/luanalouisesebastiana-cpu/vibecode-security-audit) — os 14 testes dinâmicos de segurança em apps de IA
- [**saas-security-kit**](https://github.com/luanalouisesebastiana-cpu/saas-security-kit) — segurança de SaaS por fase: construindo, pré-lançamento, produção

## Limites honestos

A v0.1 é **estática + sondas leves**: ela prova exposição e sinaliza suspeita; BOLA,
webhook e os itens de julgamento são executados pela skill com contas de teste (e pelas
tools da v0.2). `check_db_policies` lê migrations e rules no código — não conecta no seu
banco. Achado é evidência, não veredito: quem decide é o portão.

## Licença

MIT — veja [LICENSE](LICENSE). Use, copie, adapte. Se melhorar, compartilhe.
