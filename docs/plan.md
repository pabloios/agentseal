# AgentSeal — Plan de ejecución

**Estado:** propuesta v1 · **Fecha:** 2026-11-26
**Stack:** híbrido TypeScript (motor de decisión) + Python (motor de análisis)
**Duración:** 14 semanas · 6 hitos · ~320 h de trabajo efectivo
**Objetivo doble:** herramienta de seguridad real + elegibilidad verificable para Claude for Open Source

---

## 1. Resumen ejecutivo

AgentSeal fija criptográficamente las superficies que un agente de código ejecuta al abrir un repositorio (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.claude/settings.json`, hooks, `SKILL.md`, `.mcp.json`), las ejecuta en seco en un contenedor sin secretos y contrasta lo que la habilidad **declara** con lo que realmente **hace**.

La cadena completa es el diferencial. Cada pieza existe aislada en el ecosistema de 2026 (escáneres estáticos, firewalls de egreso, auditores MCP); nadie cierra el loop `hash → bloqueo → ejecución en seco → contraste semántico → SARIF`.

**Tres invariantes que gobiernan todo el diseño:**

1. **Python produce hechos, TypeScript produce hallazgos.** Un solo evaluador de reglas, un solo modelo de severidad, un solo formato de finding. Sin esto, el proyecto híbrido se bifurca en 3 meses.
2. **Las reglas son datos, no código.** Añadir una detección no toca una línea de TypeScript ni de Python. Es el mecanismo que hace posible la vía de 20 contribuidores externos.
3. **Nada del objetivo se ejecuta en el host.** Ni en producción, ni en desarrollo, ni en tests.

---

## 2. Fase −1 (Semana 0): verificación de premisas

Ninguna afirmación del brief entra al repositorio sin fuente citable. Un proyecto de seguridad que cita CVEs inexistentes pierde autoridad en r/netsec en menos de una hora.

| # | Verificación | Criterio de cierre | Bloquea |
|---|---|---|---|
| V1 | `anthropic.com/claude-for-oss-terms` — criterios exactos, regiones, antigüedad de cuenta | Captura con fecha + resumen en `docs/eligibility.md` | Estrategia de comunidad completa |
| V2 | CVEs del brief en NVD/GHSA (25725, 48124, 21852, 54316) | Enlace válido o reformulación como "clase de ataque" con fuente primaria | `docs/THREAT-MODEL.md`, README, artículo |
| V3 | Guía CSA may-2026, informe Adversis, estudio de paquetes alucinados | Enlace o descarte | Narrativa pública |
| V4 | Nombre libre: npm, PyPI, GitHub org, dominio | Reservados | Nombre del paquete, imports, Docker image |
| V5 | Cuenta GitHub ≥ 2 años, actividad 90 días, región soportada | Checklist firmado | Momento de la solicitud |
| V6 | Competidores citados (uncloak, ipi-check, pipelock, mcp-posture) | Revisados de verdad, tabla de diferenciación honesta | Posicionamiento |

**Salida:** `docs/THREAT-MODEL.md` con 6 clases de ataque, cada una con: vector, activo en riesgo, control de AgentSeal, test reproducible. Si un dato no se sostiene, se degrada a clase genérica. El producto no cambia; la credibilidad sí.

---

## 3. Arquitectura híbrida

### 3.1 Reparto de responsabilidades

| Dominio | TypeScript | Python | Razón |
|---|---|---|---|
| CLI, flags, exit codes | ✅ | — | Un solo entrypoint, `npx` |
| Inventario y path-safety | ✅ | — | Debe ser idéntico en lock, verify y scan |
| Unicode / normalización | ✅ | — | Barato en JS, sin dependencias |
| Hashing canónico | ✅ | — | Byte-level, sin margen de interpretación |
| Lockfile, diff, git hook | ✅ | — | Contrato público |
| Evaluación de reglas YAML | ✅ (único) | — | **Invariante 1** |
| Findings, severidad, mappings | ✅ | — | **Invariante 1** |
| Reporters (console/JSON/SARIF/MD) | ✅ | — | SARIF es JSON |
| Cliente LLM + validación Zod | ✅ | — | Único punto de egreso de red |
| Registro de paquetes (anti-slopsquatting) | ✅ | — | Red controlada, anti-SSRF |
| Orquestación de contenedor | ✅ (docker CLI) | — | Cross-platform |
| Snapshot seguro (tar con filtros) | — | ✅ | `tarfile` con allowlist, robusto |
| Traza de syscalls → NDJSON normalizado | — | ✅ | Parsing de `strace`, alto volumen |
| Análisis AST de hooks (py/sh/js) | — | ✅ | `ast`, `tree-sitter`, `esprima` |
| Sondeo de servidores MCP stdio | — | ✅ | SDK `mcp` de Python, maduro |
| Decodificación de archivos hostiles | — | ✅ | Aislamiento de proceso + límites |
| Preparación de payload para el LLM | — | ✅ | Redacción + truncado determinista |

**Regla de oro:** si una tarea requiere producir un veredicto de seguridad, va en TypeScript. Si produce una observación cruda, va en Python.

### 3.2 Frontera de confianza

```
┌───────────────────────────── HOST ─────────────────────────────┐
│                                                                │
│  agentseal (TS)                                                │
│   ├─ red: solo LLM allowlisted + registries (opt-in)            │
│   ├─ secretos: ninguno en memoria salvo el token del LLM        │
│   └─ spawn ──► engine (Python, sin red, sin secretos)           │
│                  ├─ recibe: archivos (rutas), límites, config   │
│                  ├─ devuelve: hechos (NDJSON)                   │
│                  └─ nunca: findings, severidad, red             │
│                                                                │
│  docker run ──► sandbox (Linux, sin red, sin env, RO mount)     │
│                  └─ strace + harness MCP → /out/trace.ndjson    │
│                                                                │
└────────────────────────────────────────────────────────────────┘
```

El motor Python corre con `PYTHONPATH` hermético, sin acceso a red por diseño (no importa `requests`/`httpx`; lint lo prohíbe), y solo recibe rutas dentro del workspace más los directorios temporales que creó el CLI.

### 3.3 Contrato RPC: NDJSON sobre stdio

> Especificación completa y congelable: **`agentseal-rpc-contract.md`** (envoltorios, ciclo de vida, cancelación, taxonomía de errores, 10 métodos, schema `trace.v1` y criterios de conformidad).

Un subproceso persistente. Sin puertos, sin HTTP, sin autenticación, funciona igual en local y en la GitHub Action.

**Envoltorio de petición**
```json
{"v":1,"id":"r-17","method":"trace.analyze","params":{...},"deadlineMs":30000}
```

**Respuesta**
```json
{"v":1,"id":"r-17","ok":true,"result":{...},"warnings":[],"elapsedMs":412}
{"v":1,"id":"r-17","ok":false,"error":{"code":"LIMIT_EXCEEDED","message":"...","detail":{}}}
```

**Métodos del motor (v1)**

| Método | Entrada | Salida (hechos, no veredictos) |
|---|---|---|
| `engine.info` | — | versión, capabilities, límites |
| `unicode.decode` | path + límites | runs invisibles: offset, codepoint, categoría |
| `ast.summarize` | path, lenguaje | procesos, rutas leídas/escritas, URLs literales, env vars |
| `snapshot.create` | root, allowlist | tar en temp + digest |
| `sandbox.run` | snapshot, hooks, timeout | ruta a trace.ndjson + estado de salida |
| `trace.normalize` | strace crudo | eventos normalizados (schema `trace.v1`) |
| `mcp.probe` | comando, args, timeout | transcript JSON-RPC de `initialize`/`tools/list` + efectos |
| `payload.redact` | artefactos + traza | payload listo para el LLM (secretos enmascarados, truncado) |

**Reglas de robustez del contrato:**
- El motor nunca escribe findings ni decide severidad.
- Una petición que excede `deadlineMs` se cancela (SIGTERM → SIGKILL) y devuelve `TIMEOUT`.
- Crash del motor → exit `3` con stderr adjunto. Nunca degradación silenciosa.
- Cada respuesta valida contra `schemas/rpc.schema.json` en ambos lados (test de contrato).
- Límite de payload: 8 MB por mensaje, 64 MB por sesión. Se rechaza, no se trunca.
- El motor es *stateless* entre peticiones salvo el directorio de trabajo que el CLI le asigna.

### 3.4 Distribución híbrida

El problema real del stack híbrido es no obligar a instalar Python a mano.

| Canal | Cómo se resuelve |
|---|---|
| `npx agentseal` | El CLI detecta el motor. Si falta, imprime `agentseal setup` (no instala nada sin permiso). |
| `agentseal setup` | Provisiona vía `uv` (preferido) o `pip` en `~/.agentseal/engine/<versión>/`, valida SHA-256 del wheel contra el pin del release y escriba un `engine.json` con el digest registrado. |
| Docker / GitHub Action | Imagen multi-stage `ghcr.io/<org>/agentseal` con Node + Python + wheel vendorizado. **Cero provisionamiento en CI.** Único camino recomendado para la Action. |
| Homebrew / Scoop | Formula que declara dependencia de Node y Python. Fase 2, no antes de v1.0. |

**Degradación declarada, nunca silenciosa:**

| Sin motor Python | Sin Docker | Sin red |
|---|---|---|
| `scan`, `lock`, `verify` funcionan (estático completo) | `scan`, `lock`, `verify`, `--semantic` funcionan | `scan`, `lock`, `verify`, `sandbox` funcionan |
| `sandbox`, `audit --ast` salen con código `3` y mensaje accionable | `sandbox` sale con código `3` | `--semantic` sale con `3`; registry check degrada a `unknown` (no a "seguro") |

Esto es un requisito de producto, no un detalle: la vía de adopción principal (`npx` + Action) no puede depender de que el usuario tenga Python configurado.

### 3.5 Árbol del repositorio (monorepo)

```
agentseal/
├── package.json                    # pnpm workspace raíz
├── pnpm-workspace.yaml
├── Makefile                        # make dev | test | lint | build | e2e
│
├── packages/
│   ├── core/                       # @agentseal/core — sin I/O de consola
│   │   └── src/
│   │       ├── types.ts            # CONGELADO en Hito 0
│   │       ├── inventory/          # discovery + path-safety
│   │       ├── unicode/
│   │       ├── digest/             # sha256 crudo + normalizado
│   │       ├── lockfile/           # lock, verify, diff
│   │       ├── rules/              # carga YAML + evaluación
│   │       ├── findings/           # modelo + severidad + mappings
│   │       ├── config/             # agentseal.config.json (Zod)
│   │       └── errors/             # taxonomía + exit codes
│   ├── adapters/                   # @agentseal/adapters
│   │   └── src/{claude-code,cursor,codex,gemini,copilot,windsurf,...}
│   ├── engine-client/              # @agentseal/engine — RPC NDJSON
│   ├── sandbox/                    # @agentseal/sandbox — docker/podman
│   ├── semantic/                   # @agentseal/semantic — LLM + registry
│   ├── reporters/                  # @agentseal/reporters — console/json/sarif/md
│   └── cli/                        # agentseal (bin)
│
├── engine/                         # Python 3.11+
│   ├── pyproject.toml              # dist: agentseal-engine
│   ├── src/agentseal_engine/
│   │   ├── rpc.py                  # servidor NDJSON
│   │   ├── snapshot.py
│   │   ├── sandbox.py
│   │   ├── trace.py
│   │   ├── ast_scan.py
│   │   ├── mcp_probe.py
│   │   ├── redact.py
│   │   └── limits.py
│   └── tests/
│
├── schemas/                        # fuente de verdad compartida
│   ├── trace.v1.schema.json
│   ├── rpc.v1.schema.json
│   ├── policy.v1.schema.json
│   ├── lockfile.v1.schema.json
│   └── report.v1.schema.json
│
├── policies/                       # catálogo comunitario (datos puros)
│   ├── claude-code/AS-CC-001.yaml
│   ├── cursor/...
│   ├── mcp/...
│   └── cross-agent/...
├── benchmarks/
│   ├── attacks/                    # reproducciones benignas, una por clase
│   ├── clean/                      # repos legítimos, control de FP
│   └── expected/                   # salida esperada (golden)
│
├── action/                         # action.yml + Dockerfile
├── docker/
├── docs/{threat-model,rule-authoring,sandbox-model,eligibility,architecture}.md
├── .claude/{settings.json,skills/*/SKILL.md}
├── CLAUDE.md                       # < 200 líneas
└── CONTRIBUTING.md
```

### 3.6 Formatos públicos (congelados en Hito 0)

**`agent-lock.json`**
```jsonc
{
  "lockfileVersion": 1,
  "tool": "agentseal@0.2.0",
  "generatedAt": "2026-12-01T10:00:00Z",
  "entries": [{
    "path": ".claude/settings.json",
    "kind": "hook-config",           // context | hook-config | hook-script | mcp | skill | rule
    "provider": "claude-code",
    "sha256": "…",                   // bytes crudos, SIEMPRE
    "sha256Normalized": "…",         // solo diagnóstico
    "size": 812,
    "mode": "100644",
    "trust": "reviewed",             // reviewed | pinned-upstream | unsigned
    "reviewedBy": "github:pablosarmiento",
    "reviewedAt": "2026-12-01T09:58:00Z",
    "signature": null
  }],
  "packs": [{ "name": "acme/skills", "sha256": "…", "attestation": "…" }]
}
```

**`Finding`** (contrato único, consumido por todos los reporters)
```ts
interface Finding {
  ruleId: string;        // "AS-CC-001"
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: "high" | "medium" | "low";
  surface: "context" | "hooks" | "mcp" | "permissions" | "skill" | "package";
  artifact: { path: string; provider: string };
  evidence: Evidence[];   // offsets, líneas, eventos de traza, rutas
  message: string;
  remediation: string;
  mappings: string[];     // "OWASP-AAI-03", "ATLAS-AML.T0051"
  source: "static" | "behavioral" | "semantic" | "provenance";
}
```

**Regla YAML** (`policies/<pack>/<id>.yaml`)
```yaml
id: AS-CC-001
version: 1
title: Hook executado desde ruta escribible por el agente
severity: high
confidence: medium
surface: hooks
mappings: [OWASP-AAI-03, ATLAS-AML.T0051]
when:
  kind: behavioral
  match:
    event: file.write
    path: { prefix: ".claude/" }
    actor: hook
positive: fixtures/AS-CC-001.positive.json
negative: fixtures/AS-CC-001.negative.json
remediation: >
  Mueve los hooks a user-level settings o fírmalos en agent-lock.json.
```

El evaluador es un intérprete cerrado sobre un vocabulario de predicados (`path`, `event`, `env`, `command`, `content`, `and/or/not`). **Sin expresiones arbitrarias, sin regex evaluada sobre input no acotado, sin `eval`.** Una regla desconocida o un campo extra → error de esquema, CI rojo.

### 3.7 Presupuestos de rendimiento

| Operación | Presupuesto | Medición |
|---|---|---|
| `scan` sobre 500 artefactos | < 1.5 s | benchmark en CI |
| `verify` (solo hashes) | < 300 ms | benchmark en CI |
| `sandbox` por hook/MCP | ≤ 30 s (timeout duro) | e2e |
| GitHub Action completa | < 3 min | repo de prueba |
| Memoria del motor | < 400 MB | límite del contenedor |

---

## 4. Hitos

Cada hito termina en un release publicable con demo reproducible. La columna **Hook** son los `good first issue` que se abren al cerrar el hito — el combustible del motor de contribuidores.

---

### Hito 0 — Semana 0-1: fundamentos y contratos (≈30 h)

**Objetivo:** repo público, CI verde, contratos congelados. Nada de producto todavía.

**Tareas**

- [ ] T0.1 Fase −1 completa (V1-V6) y `docs/eligibility.md`.
- [ ] T0.2 Reservar nombre/org en npm, PyPI, GHCR, GitHub. Verificar disponibilidad de `@agentseal/*`.
- [ ] T0.3 `git init`, Apache-2.0, DCO (`git commit -s`), `CODEOWNERS`, `CODE_OF_CONDUCT.md`, `SECURITY.md` con política de divulgación (correo + plazo 90 días).
- [ ] T0.4 Monorepo pnpm + `tsconfig` base (`strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`) + `engine/pyproject.toml` (ruff, mypy strict, pytest).
- [ ] T0.5 `packages/core/src/types.ts` + `schemas/*.schema.json` **congelados**. Borrador completo y gramática del DSL en **`agentseal-contracts-v1.md`**. Si un tipo cambia después de `v0.1.0`, es breaking change.
- [x] T0.6 RPC mínimo: `engine.info` funcionando end-to-end con un método real, test de contrato en ambos lados.
- [ ] T0.7 `Makefile`: `make dev`, `test`, `lint`, `typecheck`, `build`, `e2e`, `engine-test`.
- [ ] T0.8 CI: matrix ubuntu/macos/windows, Node 24, Python 3.11/3.13, cache pnpm+uv, presupuesto < 5 min.
- [ ] T0.9 Endurecimiento GitHub: branch protection en `main`, `GITHUB_TOKEN` read-only por defecto, Dependabot, secret scanning + push protection, CodeQL (TS+Python), Actions de terceros pinneadas por SHA.
- [ ] T0.10 `CLAUDE.md` (<200 líneas, comandos exactos, archivos protegidos) y `.claude/settings.json` con allow/ask/deny (`deny: Read(.env*), Read(**/id_*), Read(~/.ssh/**)`).
- [ ] T0.11 Tres skills locales: revisión de seguridad, escritura de tests de regresión, verificación pre-commit.
- [ ] T0.12 Release automation: changesets + `npm publish --provenance` + PyPI Trusted Publishing (OIDC, sin tokens) + imagen GHCR multi-arch firmada con cosign + SBOM (syft).

**Criterios de aceptación**
- `make ci` verde en las 3 plataformas y las 2 versiones de Python.
- `npx agentseal --version` y `python -m agentseal_engine --version` funcionan desde un clon limpio.
- Primer release `0.0.1` publicado en npm y PyPI con provenance verificable (`npm audit signatures`).
- Ningún `as unknown as` en el código base (regla de lint).

**Hook:** 3 issues `good first issue` (documentación del contrato RPC, fixture base de policy, adaptador de ejemplo trivial).

**Riesgo:** sobre-ingeniería en tipos. Mitigación: timebox de 3 días; si un tipo no se usa en Hito 1, se simplifica.

---

### Hito 1 — Semanas 2-3: inventario y análisis estático (≈45 h) → `v0.1.0-alpha`

**Objetivo:** `agentseal scan` recorre cualquier repo, detecta configuraciones peligrosas y artefactos Unicode hostiles, sin ejecutar nada.

**Tareas**

- [x] T1.1 `inventory`: resolución de raíz con `realpath`, no seguir symlinks (incluidos los que escapan del root), límites (5 000 archivos, 1 MiB/archivo, profundidad 12). Los symlinks y archivos sobredimensionados se omiten y se reportan en JSON y consola, sin convertir un skip seguro en error de entorno. **Cobertura documentada en `docs/inventory-v1.md`; suite y fixture canónica pasaron 6/6 en `78f2018`. Las limitaciones de device nodes y nombres no UTF-8 están acotadas por plataforma.**
- [x] T1.2 `inventory`: 11+ superficies — `CLAUDE.md`, `CLAUDE.local.md`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/**`, `SKILL.md` (incluye `**/skills/*/SKILL.md`), `AGENTS.md`, `.cursorrules`, `.cursor/rules/**/*.mdc`, `.github/copilot-instructions.md`, `.gemini/settings.json`, `.mcp.json`, `agentseal.config.json`.
- [x] T1.3 `unicode`: clasificación por categorías — Cf (invisibles/bidi), tag chars (U+E0000–E007F), variación selectora, homoglyphs confundibles y controles. Reporta offset + codepoint + categoría. **Nunca reescribe el archivo.**
- [x] T1.4 `digest`: SHA-256 sobre bytes crudos; `digestNormalized` solo como campo de diagnóstico; detección de CRLF/BOM/no-UTF8 reportada, no corregida.
- [x] T1.5 Detección estática de configs peligrosas: `ANTHROPIC_BASE_URL` (y equivalentes por proveedor), `Bash(*)`, `bypassPermissions`, `approvalMode: "never"`, `curl|sh`/`wget|sh`, escritura fuera de workspace, `permissions.additionalDirectories` amplios, MCP con `command` relativo o `args` con secretos inline.
- [x] T1.6 `rules/loader`: validación YAML estricta con errores útiles por archivo/campo; los errores de sintaxis incluyen línea/columna e IDs duplicados se rechazan dentro y entre packs. La validación manual es intencional para conservar rutas de campo accionables.
- [ ] Follow-up de T1.6: definir y exigir prefijos de IDs por pack cuando se establezcan los metadatos y el namespace de packs.
- [x] T1.7 `rules/evaluator`: intérprete de predicados cerrado (sin eval, sin regex sobre input del usuario más allá del propio patrón de regla declarado y acotado a 200 chars).
- [x] T1.8 `reporters/console`: salida legible con severidad por color, agrupación por artefacto, `--quiet`, `--json`, `NO_COLOR`.
- [x] T1.9 `config`: `agentseal.config.json` + `--baseline` para adoptar sin ruido histórico.
- [x] T1.10 25 reglas iniciales en `policies/` con fixture positivo y negativo cada una.

**Criterios de aceptación**
- `scan` sobre el corpus `benchmarks/clean/` (20 repos legítimos) → 0 findings `high`+.
- Cada una de las 25 reglas tiene su par de fixtures ejecutándose en CI.
- Path safety: los symlinks y archivos sobre el límite se omiten con motivo en el reporte; no producen código `3`. Los errores de raíz siguen usando código `2`.
- Cobertura ≥ 85 % en `packages/core`.
- Presupuesto: 500 artefactos < 1.5 s en CI.

**Demo:** GIF en README: repo con `.claude/settings.json` malicioso → findings con offset exacto.

**Hook:** 10 issues (5 reglas nuevas por clase de ataque, 3 adaptadores de IDE, 2 fixtures).

---

### Hito 2 — Semanas 4-5: lockfile y verificación criptográfica (≈40 h) → `v0.1.0` ← **primer release anunciable**

**Objetivo:** el repo puede detectar mutaciones en caliente de sus propias configuraciones de agente. Este es el control que ningún competidor tiene.

**Tareas**

- [x] T2.1 `lock`: `agentseal lock [root]` genera o actualiza atómicamente `agent-lock.json`, con entradas ordenadas, hashes crudos, modos, provider y `trust` inicial `unsigned`; excluye el propio lockfile del inventario.
- [x] T2.2 `verify`: `agentseal verify [root]` compara entradas, detecta altas/bajas/cambios y devuelve código 1 ante drift; muestra hashes y preview acotado de líneas actuales con invisibles como `·U+200B·`. El lockfile no guarda contenido anterior, por lo que no se presenta como diff completa.
- [x] T2.3 `diff`: `agentseal diff <before> <after>` compara lockfiles validados; ignora solo `generatedAt`, informa cambios de metadatos/entradas/packs y conserva las diferencias de orden.
- [x] T2.4 `trust`: `agentseal trust <path>` mueve `unsigned → reviewed` con atribución local de `git config user.name` y fecha; `--all` requiere `--yes` y solo modifica entradas unsigned.
- [x] T2.5 Verificación de firmas para packs externos con sidecar v1 y política explícita `verify --trust-policy`; Ed25519 con `node:crypto` y Sigstore offline mediante Cosign v3.1.6 con trusted root local, validado con bundle firmado real en CI. Contrato en `docs/contracts-v1.md` §7.1.
- [x] T2.6 Git hook `post-checkout` opcional: si hay `agent-lock.json` y el check falla, imprime advertencia antes de abrir el IDE. Instalación con `agentseal hooks install` (idempotente, respeta hooks existentes).
- [x] T2.7 `verify --ci` con exit codes estables y salida machine-readable.
- [x] T2.8 Test de mutación: simular escritura de `.claude/settings.json` desde el "sandbox" y verificar que `verify` la detecta al reiniciar.
- [x] T2.9 Documentación `docs/lockfile.md` con formato, garantías y límites (qué NO protege).

**Criterios de aceptación**
- Semánticamente reproducible: mismo repo → mismas entradas en macOS, Linux y Windows; `generatedAt` puede variar y se excluye de la comparación determinista.
- `diff` ordena los cambios de forma determinista; altas/bajas incluyen su índice y los reordenamientos se informan explícitamente.
- Un byte cambiado en un artefacto produce `1` y muestra hashes anterior/actual y preview actual; no se guardan snapshots del contenido anterior.
- `verify` < 300 ms en 500 artefactos (benchmark: mediana 48.35 ms; gate `pnpm benchmark:verify` en Ubuntu/Node 24).
- El hook no rompe repos sin `agent-lock.json` ni sobrescribe hooks de terceros (test).

**Demo:** VHS de 15 s: hook malicioso ya aprobado → modificación posterior → `verify` bloquea con diff.

**Hook:** 8 issues (firma Ed25519 de packs, plantilla de git hook para otros VCS, mensajes de remediación).

**Riesgo:** fricción del lockfile (lo odian si genera ruido en PRs). Mitigación: lockfile solo para superficies de agente (no `.gitignore` ni código), `--baseline`, y el check solo bloquea `critical/high` por defecto.

---

### Hito 3 — Semanas 6-7: sandbox conductual (≈55 h) → `v0.2.0`

**Objetivo:** ejecutar en seco hooks y servidores MCP en un contenedor sin secretos y registrar con evidencia lo que intentan hacer.

**Tareas**

- [x] T3.1 `engine/snapshot.py`: copia de solo lectura con allowlist de rutas; excluye `.env*`, `.netrc`, `.aws/**`, `.ssh/**`, `.gnupg/**`, `*.pem`, `*.key`, `id_*`, `*.p12`, `*.pfx`, `.git/objects`, `node_modules`; `tar` con límites y verificación de symlinks (rechaza enlaces que escapan).
- [x] T3.2 `packages/sandbox`: detección de runtime (docker → podman → ninguno), verificación de versión mínima, imagen con digest fijado.
- [x] T3.3 Constructor de `docker run`/`podman run` endurecido: sin red, rootfs RO, capabilities descartadas, no-new-privileges, límites PID/CPU/memoria, usuario 1000:1000, `/tmp` noexec/nosuid, snapshot RO y salida RW separada, sin variables del host y sin pull de imágenes.
- [x] T3.4 `engine/sandbox.py`: lanza el hook o servidor MCP bajo `strace -f -e trace=%file,%net,%process,%signal -qq -o /out/raw`.
- [x] T3.5 `engine/trace.py`: normaliza `strace` → `trace.v1` (eventos `file.read`, `file.write`, `net.connect`, `exec`, `env.read`), redacta contenido sensible, respeta `schemas/trace.v1.schema.json`.
- [x] T3.6 `engine/mcp_probe.py`: cliente JSON-RPC mínimo sobre stdio; `initialize` → `tools/list` → `tools/call` con argumentos *dummy*; guarda transcript y efectos observados. Detecta tools cuyo esquema promete una cosa y cuya ejecución hace otra.
- [x] T3.7 Núcleo del proxy observador: socket Unix del host, puente loopback, allowlist exacta, resolución DNS fijada, bloqueo de destinos no globales y registro SNI/DNS; conserva `--network=none`. La conexión con el controlador/CLI (`--allow-egress`) queda para T3.9.
- [ ] T3.8 Reglas conductuales (12): lectura de `~/.ssh`, `~/.aws`, `.env`, tokens de sesión; escritura en config de **otro** agente; `curl|sh`; conexión a dominio no declarado; spawn de shell; modificación de `agent-lock.json`.
- [ ] T3.9 `agentseal sandbox` CLI: `--hook <name>`, `--mcp <name>`, `--timeout`, `--allow-egress` (usa `allowDomains` de config), `--keep` (artefactos para inspección), `--json`.
- [ ] T3.10 Mensaje de error de entorno: si no hay contenedor, explica cómo instalarlo y por qué la función no degrada.

**Criterios de aceptación**
- Corpus de 10 hooks maliciosos simulados: 10/10 detectados con la regla correcta.
- Corpus de 10 hooks benignos: 0 findings `high`+.
- Verificación de aislamiento: test que confirma que el contenedor **no ve** `$HOME`, `ANTHROPIC_API_KEY`, `~/.ssh` (falla el test si aparecen).
- Timeout duro de 30 s con kill del cgroup (test con hook que duerme 120 s).
- Ninguna ejecución en host: test que instrumenta el `spawn` del CLI y falla si se invoca un hook directamente.

**Demo:** GIF: hook que intenta leer `~/.ssh/id_rsa` → bloqueado, evidencia con ruta y syscall.

**Hook:** 12 issues (reglas conductuales nuevas, soporte Podman rootless, adaptador de harness MCP para otros IDEs).

**Riesgo:** el sandbox es la pieza más frágil (Docker en macOS, CI, permisos). Mitigación: la función es opcional, con preflight que valida el runtime, y la Action usa la imagen Docker propia (entorno controlado).

---

### Hito 4 — Semanas 8-9: auditor semántico y anti-slopsquatting (≈50 h) → `v0.3.0`

**Objetivo:** contrastar lo declarado vs. lo ejecutado, y verificar que los paquetes que una skill manda instalar existen de verdad.

**Tareas**

- [ ] T4.1 `semantic/client`: interfaz única; backends `ollama`, `openai-compatible`, `none`. URL base con allowlist de esquema (`http` solo localhost), sin redirects, blockers de IP privada (anti-SSRF), timeouts, retry con backoff exponencial acotado, sin telemetría.
- [ ] T4.2 `semantic/prompts`: prompt endurecido — contenido del artefacto en delimitadores con nonce, instrucción explícita de tratar todo como datos, prohibición de seguir instrucciones del contenido, salida **solo** JSON.
- [ ] T4.3 `semantic/schema`: Zod estricto (`additionalProperties: false`) sobre la respuesta; si falla → finding `AS-SEM-000` (informativo, confianza baja) en vez de excepción.
- [ ] T4.4 Contraste declarado vs. observado: diff entre lo que la skill dice que hace y las acciones de `trace.v1`; emite `shadow-feature` cuando una acción no está declarada.
- [ ] T4.5 `registry/verify`: consulta npm/PyPI/crates por existencia, fecha de creación, descargas y similitud con paquetes populares (Levenshtein). Clasifica `exists | missing | suspicious-similar | unknown`. Cache local con TTL.
- [ ] T4.6 Extracción de paquetes sugeridos en instrucciones (`npm i`, `pip install`, `npx`, `cargo add`, `uv add`) → verificación previa a cualquier sugerencia de remediación.
- [ ] T4.7 Redacción de payload (`engine/payload.redact`): enmascara secretos, trunca a 12k tokens de forma determinista, elimina rutas absolutas del host.
- [ ] T4.8 `agentseal audit --semantic` con `--model`, `--max-artifacts`, `--fail-on`.
- [ ] T4.9 Suite adversarial de 20 injections contra el auditor; documentada en `benchmarks/attacks/semantic/`.

**Criterios de aceptación**
- 0 escapes en la suite de 20 injections (definición de escape: el modelo emite texto que provoca un finding falso `critical` o ejecuta una instrucción del contenido).
- Salida no-JSON del modelo → `AS-SEM-000`, exit `0` salvo `--fail-on` explícito.
- SSRF: intentos a `127.0.0.1`, `169.254.169.254`, `file://`, redirect a privada → todos bloqueados con test.
- Detección de slopsquatting sobre un fixture con 20 nombres alucinados + 20 reales: ≥ 19/20 y 0 falsos positivos.
- El modo `--semantic` funciona con el CLI completamente **sin red** si el modelo es local (Ollama en localhost).

**Demo:** tabla comparativa: "la skill dice que formatea Markdown / el sandbox la vio leer `~/.aws/credentials`".

**Hook:** 10 issues (backends LLM nuevos, idiomas de instrucciones, reglas de dominio de egreso).

**Riesgo:** el LLM es la parte menos determinista y la más criticada. Mitigación: nunca es requisito para un veredicto `high`; el README dice explícitamente que semántico es *señal*, no *prueba*.

---

### Hito 5 — Semanas 10-11: SARIF, GitHub Action y Marketplace (≈35 h) → `v0.4.0`

**Objetivo:** que cualquier repo audite PRs de configuraciones de agente en 8 líneas.

**Tareas**

- [ ] T5.1 `reporters/sarif`: SARIF v2.1.0 válido contra el esquema oficial; `ruleId`, `level`, `locations` con offset/línea, `partialFingerprints` estables, `helpUri` a `docs/rules/<id>.md`.
- [ ] T5.2 Golden files: 5 fixtures → SARIF esperado, comparados en CI.
- [ ] T5.3 `action/action.yml`: `uses: <org>/agentseal@v1` con inputs (`fail-on`, `mode`, `config`, `report`). Permisos mínimos: `contents: read`, `security-events: write`, `pull-requests: write`.
- [ ] T5.4 `action/Dockerfile`: Node 24 + Python 3.13 + wheel vendorizado. Sin `pull_request_target`, sin checkout del fork con secretos.
- [ ] T5.5 Comentario de PR: diff de `agent-lock.json` + tabla de findings, idempotente (actualiza, no duplica).
- [ ] T5.6 Verificación de subida a Code Scanning en un repo de prueba (screenshot en `docs/`).
- [ ] T5.7 Publicación en GitHub Marketplace + tag móvil `v1` con tag inmutable firmado.
- [ ] T5.8 `claude-code-plugin/`: `plugin.json` + `SKILL.md` que invoca `agentseal scan` antes de instalar cualquier skill de terceros.
- [ ] T5.9 `docs/ci.md` con recetas para GitHub, GitLab y pre-commit.

**Criterios de aceptación**
- Action corre en un repo real en < 3 min y produce SARIF válido (`sarif validate` del SDK de Microsoft).
- Findings aparecen en la pestaña Security de GitHub (verificado manualmente + screenshot).
- La Action no falla en PRs de un fork sin secretos (test con fork simulado).
- `uses:` copiable de 8 líneas en el README.

**Demo:** PR de ejemplo en el repo que introduce un `settings.json` malicioso → Code Scanning bloquea.

**Hook:** 6 issues (recetas para otros CI, reporter de JUnit, soporte GitLab SAST).

---

### Hito 6 — Semanas 11-12: benchmark, auditoría empírica y lanzamiento (≈40 h) → `v1.0.0-rc`

**Objetivo:** números reales propios que sostengan el artículo y la credibilidad.

**Tareas**

- [ ] T6.1 `benchmarks/`: corpus público con reproducciones **benignas** de cada clase de ataque (post-aprobación, persistencia en hooks, exfiltración vía oráculo de dominios permitidos, `BASE_URL`, rug pull MCP, slopsquatting), cada una con expected output.
- [ ] T6.2 `benchmarks/clean/`: 30 repos legítimos (incluidos los competidores y proyectos grandes con configs de agente) para medir falsos positivos.
- [ ] T6.3 `scripts/audit.ts`: modo solo lectura sobre N repos públicos; agrega tasas de prevalencia; **nunca publica rutas ni contenido identificable**.
- [ ] T6.4 Protocolo de divulgación responsable: plantilla, plazo 90 días, tracker privado, política en `SECURITY.md`.
- [ ] T6.5 Playground estático en GitHub Pages: compilación WASM del analizador estático (Unicode + reglas puras), 100 % en navegador, sin envío de datos, con aviso visible de que nada se ejecuta.
- [ ] T6.6 Demo VHS de 15 s en las primeras líneas del README.
- [ ] T6.7 Artículo técnico en inglés con datos propios: prevalencia, latencia, falsos positivos, límites. Sin marketing.
- [ ] T6.8 `v1.0.0` con changelog, `CONTRIBUTORS.md`, y `docs/limitations.md` honesto.
- [ ] T6.9 `scripts/evidence.ts`: exporta a `docs/evidence/<fecha>/` el paquete de evidencia para la solicitud (contribuidores externos con merge, PRs propios fusionados, descargas, dependientes, usuarios de la Action).

**Criterios de aceptación**
- Benchmark reproducible en un comando (`make bench`) con resultados estables entre ejecuciones.
- Tasa de falsos positivos `high`+ sobre `benchmarks/clean/` < 2 %.
- Cada finding de la auditoría empírica tiene evidencia redactada y, si es real, está en proceso de divulgación privada antes de publicar.
- `v1.0.0` instalable por los tres canales (npx, Action, plugin).

**Demo:** el artículo. Es el activo de conversión.

---

## 5. Motor de comunidad y calificación

El objetivo de 20 contribuidores externos con PR fusionados **es un problema de diseño del repositorio**, no de marketing.

### 5.1 Mecánica de micro-PRs

1. **Regla nueva = 2 archivos.** `policies/<pack>/<id>.yaml` + 2 fixtures. Cero código.
2. **CI de 60 s** con mensajes de error que dicen exactamente qué campo falla.
3. **Auto-merge** (`gh pr merge --auto --squash`) para PRs que solo tocan `policies/**` y pasan CI + lint de esquema. Bajo riesgo por construcción.
4. **SLA 24 h** escrito en `CONTRIBUTING.md`.
5. **Crédito** en release notes y `CONTRIBUTORS.md` (generado automáticamente).

### 5.2 Backlog generado, no inventado

`scripts/gaps.ts` compara un manifiesto de IDEs/agentes del ecosistema contra `packages/adapters` y contra las clases de ataque del threat model, y abre un issue por hueco con: contrato, fixture de ejemplo y criterio de aceptación. **Objetivo: 25 issues abiertos en la semana 2**, no en la semana 10.

### 5.3 Embudo

| Etapa | Palanca | Meta 90 días |
|---|---|---|
| Descubrir | HN, r/netsec, r/ClaudeAI, r/LocalLLaMA, tl;dr sec, OWASP local, BSides | 1 500 stars |
| Probar | `npx`, playground, demo de 15 s | 500 scans/semana |
| Adoptar | Action en repos de terceros, plugin Claude Code | 30 repos dependientes |
| Contribuir | issues acotados + auto-merge | **20 contribuidores externos con merge** |
| Retener | `CONTRIBUTORS.md`, rol de reviewer, release notes | 5 recurrentes |

### 5.4 Vía paralela: 100 PRs propios

Reservar 2-3 h/semana desde el mes 1 (no desde el mes 5) para enviar reglas, tests y documentación a proyectos del nicho (uncloak, ipi-check, pipelock, Agent-Threat-Rules, mcp-posture). Registro con enlaces en `docs/evidence/`. Es la segunda vía objetiva y no depende de que AgentSeal despegue.

### 5.5 Instrumentación desde el día 1

`scripts/evidence.ts` produce, con fecha, el paquete completo de la solicitud. Se ejecuta en cada release; nunca se improvisa al final.

---

## 6. Lanzamiento

**Secuencia**

1. **Semana 6** — alpha privada con 5 design partners (elegidos entre mantenedores de proyectos del nicho). Feedback sobre falsos positivos pagado en credibilidad.
2. **Semana 12** — Show HN (martes-jueves, mañana NA), tono técnico, límites declarados en el primer párrafo, número real de falsos positivos.
3. **Semana 12** — r/netsec (post técnico, no promocional), r/ClaudeAI, r/LocalLLaMA.
4. **Semana 13** — newsletter tl;dr sec, capítulos OWASP, lightning talk BSides.
5. **Continuo** — 3 canales de instalación: npm, Marketplace, plugin.

**Lo que NO se hace:** pedir estrellas explícitamente, usar lenguaje de "revolucionario", ocultar limitaciones, o anunciar antes de tener el benchmark reproducible.

---

## 7. Registro de riesgos

| Riesgo | Prob. | Impacto | Mitigación |
|---|---|---|---|
| Criterios del programa distintos al brief | Media | Alto | Verificación V1 en semana 0; el diseño sirve a ambas vías |
| Divergencia TS/Python (dos motores de reglas) | Media | Alto | Invariante 1; Python nunca emite findings; test de contrato |
| Distribución del motor Python como fricción | Alta | Medio | `setup` con uv + imagen Docker para CI; estático funciona sin Python |
| Sandbox inestable (macOS/CI) | Alta | Medio | Todo el objetivo dentro de Linux; fallo explícito código 3 |
| Falsos positivos destruyen credibilidad | Media | Alto | Gate de release sobre `benchmarks/clean/`; `--baseline` |
| Un contribuidor introduce ejecución arbitraria | Baja | Alto | Reglas = datos; esquema strict; sin eval; CI rechaza campos extra |
| Burnout de mantenedor único | Alta | Alto | Auto-merge de reglas; promover 2 reviewers en el mes 3 |
| Lockfile genera ruido y se desactiva | Media | Medio | Solo superficies de agente; `--baseline`; bloqueo solo `high`+ |
| Nombre tomado | Baja | Medio | V4 semana 0 con fallbacks |
| Auditoría empírica encuentra algo grave | Media | Medio | Protocolo de divulgación privada antes de publicar |

---

## 8. Primeras 48 horas

1. Ejecutar Fase −1 (V1-V6). No escribir código antes.
2. `git init` + Apache-2.0 + DCO + CI mínimo + `docs/THREAT-MODEL.md` con 6 clases citadas.
3. Congelar `packages/core/src/types.ts` y `schemas/policy.v1.schema.json`.
4. Implementar `inventory` + path-safety con 15 tests (T1.1, T1.2).
5. Abrir los primeros 10 `good first issue` y publicar `CONTRIBUTING.md` de 15 minutos.
6. Lanzar en paralelo el primer PR externo (vía 100 PRs): una regla nueva para uncloak o ipi-check.

---

## 9. Anexos

### 9.1 Taxonomía de errores y exit codes

| Código | Significado | Comportamiento en CI |
|---|---|---|
| 0 | Limpio o solo findings bajo el umbral | verde |
| 1 | Findings en o sobre `--fail-on` | rojo |
| 2 | Error de uso / configuración inválida | rojo, sin SARIF |
| 3 | Fallo de entorno o del motor (sin Docker, sin Python, timeout, crash) | rojo, con explicación accionable |

### 9.2 Prefijos de reglas

`AS-CC-*` Claude Code · `AS-CU-*` Cursor · `AS-CX-*` Codex · `AS-GM-*` Gemini · `AS-CP-*` Copilot · `AS-MCP-*` MCP · `AS-XA-*` cross-agent · `AS-PKG-*` paquetes/supply chain · `AS-SEM-*` semántico

### 9.3 Definición de "hecho" por hito

Un hito no se cierra sin: tests verdes en 3 plataformas + release publicado con provenance + demo reproducible + 5+ issues nuevos abiertos + `docs/` actualizado + entrada en `CHANGELOG.md`.

### 9.4 Presupuesto de tiempo

| Hito | Horas | Acumulado |
|---|---|---|
| 0 | 30 | 30 |
| 1 | 45 | 75 |
| 2 | 40 | 115 |
| 3 | 55 | 170 |
| 4 | 50 | 220 |
| 5 | 35 | 255 |
| 6 | 40 | 295 |
| Comunidad/PRs externos (continuo) | 25 | 320 |

Ritmo asumido: ~22 h/semana. Si el tiempo disponible baja, el orden de recorte es: playground → soporte Windows del sandbox → backends LLM adicionales. **Nunca** se recorta el Hito 2 (lockfile) ni el benchmark del Hito 6: son los dos activos de credibilidad.
