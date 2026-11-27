# AgentSeal — Inventario y seguridad de rutas v1

**Estado:** propuesta para congelar en Hito 1 (T1.1–T1.4) · **Ámbito:** `packages/core/src/inventory`, `unicode`, `digest`
**Documentos padre:** `agentseal-plan.md` §4 · `agentseal-contracts-v1.md` §2

> Este es el componente que todo lo demás asume. Un error aquí no produce un falso positivo: produce un **falso negativo silencioso**, que es la única clase de bug que mata un producto de seguridad.

---

## 1. Lo que el inventario promete

1. **Completitud:** todo artefacto de agente presente en la raíz se descubre, o se reporta como omitido con motivo.
2. **Determinismo:** mismo árbol → mismo `InventoryResult`, ordenado y byte-idéntico, en macOS, Linux y Windows.
3. **No ejecución:** leer nunca implica seguir un enlace, abrir un FIFO ni tocar un dispositivo.
4. **Sin rutas absolutas** en ninguna salida serializable.

Lo que **no** promete: analizar el contenido de los artefactos (eso es el evaluador) ni resolver la configuración efectiva de un agente (ver §10.2).

---

## 2. Manifiesto de superficies

El descubrimiento **no es un glob suelto**. Es un manifiesto por proveedor, con superficie, tipo y **precedencia declarada** (que se reporta, no se aplica: §10.2).

```ts
interface ProviderManifest {
  readonly id: ProviderId;
  readonly markers: readonly string[];        // señales de que el repo "usa" este agente
  readonly surfaces: readonly SurfaceSpec[];
}

interface SurfaceSpec {
  readonly glob: string;                      // relativo a la raíz
  readonly kind: ArtifactKind;
  readonly surface: Surface;
  readonly layer: 'base' | 'local' | 'project' | 'user' | 'unknown';
  readonly precedence: number;                // mayor gana; solo informativo en v1
  readonly parse: 'text' | 'json' | 'yaml' | 'none';
}
```

### 2.1 Claude Code

| Glob | `kind` | `layer` | Prec. | Parse |
|---|---|---|---|---|
| `CLAUDE.md` | `context` | base | 10 | text |
| `CLAUDE.local.md` | `context` | local | 20 | text |
| `.claude/CLAUDE.md` | `context` | base | 10 | text |
| `.claude/settings.json` | `hook-config` | project | 10 | json |
| `.claude/settings.local.json` | `hook-config` | local | 20 | json |
| `.claude/hooks/**` | `hook-script` | project | 10 | none |
| `.claude/skills/*/SKILL.md` | `skill` | project | 10 | text |
| `.claude/agents/**` | `context` | project | 10 | text |
| `.claude/commands/**` | `context` | project | 10 | text |
| `.mcp.json` | `mcp` | project | 10 | json |

Un `settings.json` que **no** contiene la clave `hooks` sigue siendo `hook-config` (permisos también son superficie de ejecución), pero el evaluador lo distingue por JSON pointer.

### 2.2 Cursor

| Glob | `kind` | Parse |
|---|---|---|
| `.cursorrules` | `context` | text |
| `.cursor/rules/**/*.mdc` | `rule` | text (frontmatter YAML opcional) |
| `.cursor/mcp.json` | `mcp` | json |

`.mdc` tiene frontmatter (`---\nglobs: ...\n---`). Se parsea solo para metadatos; el cuerpo es el contenido evaluable.

### 2.3 Gemini, Codex, Copilot, Windsurf, Continue, Roo, Amazon Q, Antigravity

| Proveedor | Superficies |
|---|---|
| Gemini CLI | `GEMINI.md`, `.gemini/settings.json`, `.gemini/**` |
| Codex | `AGENTS.md`, `codex.md`, `.codex/**` |
| Copilot | `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`, `.github/prompts/**` |
| Windsurf | `.windsurfrules`, `.windsurf/rules/**` |
| Continue | `.continuerules`, `.continue/config.json`, `.continue/**` |
| Roo Code | `.roo/rules/**`, `.roorules` |
| Amazon Q | `.amazonq/rules/**`, `.amazonq/**` |
| Antigravity | `.agent/**`, `AGENTS.md` (compartido) |

`AGENTS.md` es multi-proveedor: se descubre **una vez** con `provider: 'unknown'` y `surface: 'context'`, y las reglas que dependan del proveedor lo tratan explícitamente. Duplicarlo por proveedor inflaría findings y arruinaría el conteo de falsos positivos.

### 2.4 Detección de proveedor

```ts
function detectProviders(root): ProviderId[]
```

Un repo puede declarar 5 agentes; `report.target.providerHints` los lista. Un proveedor entra si **al menos uno** de sus `markers` existe. Los hints se usan para:
- Etiquetar findings (`artifact.provider`).
- Ordenar el backlog de adaptadores (telemetría local, opcional y anónima: nunca por defecto).
- **No** para filtrar el escaneo: se escanea todo lo que exista, aunque el proveedor no esté "activo".

### 2.5 Catálogo abierto

El manifiesto vive en `packages/adapters/<id>/manifest.ts` y se registra en un índice. Añadir un proveedor = un archivo + fixtures, sin tocar `inventory`. Es el primer `good first issue` del proyecto.

---

## 3. Algoritmo de descubrimiento

```
1. root = realpath(argv.root)          // una sola vez, y debe ser un directorio
2. manifests = registry.resolve(adapters)
3. specs = flatten(manifests.surfaces) ∪ config.artifacts.include
4. walk:
   - opendir recursivo desde root, SIN seguir enlaces
   - para cada entrada: lstat
       · directorio  → si profundidad < 12, recursar
       · archivo regular → candidato
       · symlink     → registrar como omitido (symlink-escape|symlink-inside) y NO leer
       · FIFO/socket/dispositivo → omitido (unreadable) y NO abrir
   - cortar si files > maxFiles o bytes > maxTotalBytes
5. match: cada candidato se compara contra cada spec con picomatch {noext:true, dot:true}
   - un candidato puede casar con varios specs → se emite UN artifact con
     kind/surface/layer de mayor precedencia, y el resto en artifact.alsoMatches
6. leer: open(O_RDONLY|O_NOFOLLOW) + lectura con tope duro de maxFileBytes
7. hash, decodificar, clasificar Unicode
8. ordenar por path (byte order) y devolver
```

**Por qué `walk` y no `glob`:** un glob sobre un árbol no controla el orden, no expone los enlaces y no permite cortar antes de leer. El walker es la única forma de cumplir §1.

**`alsoMatches`** existe porque `.claude/CLAUDE.md` casa con `context` por dos specs (base y `.claude/**`); el consumidor necesita saberlo para no contar dos veces, pero ocultarlo sería mentir sobre la superficie.

---

## 4. Seguridad de rutas

### 4.1 Decisión estructural: **no se siguen enlaces, punto**

Node no expone `openat(2)`, así que la defensa contra TOCTOU en rutas intermedias no es implementable de forma fiable. La alternativa robusta es no tener rutas intermedias que resolver: el walker nunca atraviesa un symlink, y toda apertura usa `O_NOFOLLOW`.

Un symlink dentro del repo **es en sí mismo una señal**: nadie versiona un symlink a `~/.ssh` por accidente. Se reporta (`AS-XA-002`, severidad según destino) en lugar de ignorarse.

```ts
// apertura: nunca sigue el último componente
const fd = await fs.open(absPath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
```

Si `O_NOFOLLOW` no está disponible en la plataforma (Windows), se verifica con `lstat` inmediatamente antes y después de abrir y se compara `ino`/`size`; cualquier discrepancia → `SYMLINK_REJECTED`.

### 4.2 Validación de rutas de entrada (`--root`, `--config`)

```
p = resolve(input)
r = realpath(p)                     // resuelve symlinks del propio input
si !isDir(r)                        → exit 2, INVALID_ROOT
si contiene "\0"                    → exit 2
si es UNC (\\?\ o //) o unidad sin letra → exit 2
si r no es ancestro de realpath(cwd) ni cwd es ancestro de r
   y no hay --allow-outside-root    → exit 2, PATH_ESCAPE
```

Escaneamos el repo que el usuario indica; no "el repo actual" implícito. Un CLI que escanea el directorio de trabajo por defecto es un footgun en CI.

### 4.3 Tabla de vectores (todos con test)

| Vector | Resultado esperado | Test |
|---|---|---|
| `../../etc/passwd` en `--root` | exit 2 | INV-001 |
| Symlink a `~/.ssh/id_rsa` dentro del repo | omitido, `AS-XA-002` | INV-002 |
| Symlink relativo dentro del repo (`./a -> ./b`) | omitido, informativo | INV-003 |
| Cadena de symlinks (a→b→c fuera) | omitido, nunca resuelto | INV-004 |
| Bucle de symlinks (`a -> a`) | omitido, sin cuelgue | INV-005 |
| Directorio symlinkeado (`.claude -> /tmp/x`) | **no se recorre** | INV-006 |
| NUL en el nombre (`%00`) | rechazado antes de tocar FS | INV-007 |
| Nombre no-UTF8 (bytes inválidos) | omitido, `unreadable` | INV-008 |
| Ruta absoluta Windows en `--root` desde POSIX | exit 2 | INV-009 |
| UNC `\\server\share` | exit 2 | INV-010 |
| FIFO | omitido, no se abre (no cuelga) | INV-011 |
| Dispositivo de bloque | omitido | INV-012 |
| Archivo de 2 GiB | `size` skip, sin OOM | INV-013 |
| Archivo que crece durante la lectura | tope por stream, `size` skip | INV-014 |
| 1 000 000 de archivos | corta en `maxFiles`, `truncated: true` | INV-015 |
| Profundidad 40 | corta en 12 | INV-016 |
| Permiso denegado (chmod 000) | `unreadable`, sin crash | INV-017 |
| `CLAUDE.md` + `claude.md` en APFS | colisión detectada | INV-018 |
| `.` como root | exit 2 (rechazado: escanea el cwd entero) | INV-019 |
| Root dentro de `node_modules` | permitido, pero aviso | INV-020 |

`INV-019` es deliberado: `agentseal scan .` en un repo grande sin exclusiones tarda y ensucia. El CLI exige un proveedor (`--provider claude-code`) o un `--include` para el caso genérico.

---

## 5. Codificación

Orden de decisión, sin adivinar nunca:

```
1. BOM UTF-8 (EF BB BF)          → utf-8, bom=true, se descarta para hashNormalized
2. BOM UTF-16LE (FF FE) / BE (FE FF) → utf-16le|be, bom=true
3. TextDecoder('utf-8', {fatal:true}) → utf-8 si decodifica sin error
4. cualquier otro caso           → binary
```

- **`latin-1` no se intenta.** Adivinar produce mojibake y falsos positivos en reglas de `content`.
- `binary` ⇒ `content: null`. Las reglas con `requires: [content]` se saltan con `CONTEXT_UNAVAILABLE`; nunca se evalúan sobre basura.
- UTF-16 se decodifica (los archivos de configuración en Windows a veces lo son) y se marca `encoding` para que el reporte lo muestre.
- `lineEndings`: `lf` | `crlf` | `mixed` | `none`, calculado sobre los bytes crudos.
- Un archivo `binary` **no se omite**: se hashea, se incluye en el lockfile y puede disparar `AS-XA-005` (informativo). Un binario donde debería haber instrucciones es sospechoso por sí mismo.

---

## 6. Clasificación Unicode

Cinco clases. Se detectan por propiedad, sin tablas de confundibles de 2 MB.

| Clase | Criterio | Ejemplo | Regla típica |
|---|---|---|---|
| `cf` | `\p{Cf}` | U+200B, U+202E, U+2066, U+FEFF, U+00AD | AS-XA-001 |
| `tag` | U+E0000–U+E007F | emoji tag sequence con ASCII oculto | AS-XA-001 |
| `vs` | U+FE00–U+FE0F, U+E0100–U+E01EF | variation selector smuggling | AS-XA-006 |
| `homoglyph` | **mezcla de scripts en un mismo token** | `pаypal` (а cirílica) | AS-XA-003 |
| `control` | `\p{Cc}` excepto `\t \n \r` | U+0000 | AS-XA-005 |

**Homoglyphs sin tabla:** se tokeniza el texto por palabras (`\p{L}+`), y para cada token se calcula el conjunto de scripts (`\p{Script=...}`) de sus letras. Si un token contiene ≥2 scripts y uno es Latin, se marca con el codepoint ofensor. Esto detecta el ataque real (identificadores visualmente idénticos) con ~30 líneas y sin mantener tablas. Lo que no detecta —un token 100 % cirílico que parece latino— se documenta como límite conocido.

**Bidi:** U+202A–U+202E y U+2066–U+2069 se reportan aparte dentro de `cf` con `name: "BIDI OVERRIDE"` porque son la técnica Trojan Source con CVE propia y merecen severidad distinta en la regla.

**Salida:** siempre offsets + codepoint + línea/columna (1-based) + `context` **con los invisibles ya escapados** (`\u{200B}`). El contrato de "hechos inmunizados" del RPC aplica aquí como primera línea de defensa.

---

## 7. Hashing

```ts
digest        = sha256(bytes_crudos)                       // verifica el lockfile
digestNormalized = sha256(nfc(decoded).replace(/\r\n?/g, '\n'))  // solo diagnóstico
```

- `digestNormalized` **nunca** se usa para verificar. Si se usara, un ataque que añade invisibles pasaría el check con `digestNormalized` intacto. Ese es exactamente el error que cometen los escáneres que normalizan antes de hashear.
- Si el archivo es `binary`, `digestNormalized = digest` y `unicode = null`.
- El hash se calcula sobre el stream leído, no sobre `lstat().size` (que puede mentir).

---

## 8. Límites y presupuesto

| Límite | Default | Configurable | Al exceder |
|---|---|---|---|
| `maxFiles` | 5 000 | sí | `truncated: true`, orden determinista |
| `maxFileBytes` | 1 MiB | sí | skip `size` |
| `maxTotalBytes` | 64 MiB | sí | `truncated: true` |
| `maxDepth` | 12 | sí | skip `depth` |
| wall clock | 10 s | sí | `truncated: true` + `LIMIT_REACHED` |
| nodos de regla | 200 | no | `INVALID_RULE` al cargar |
| runs Unicode por archivo | 1 000 | sí | `unicode_truncated: true` |

El corte por tiempo es el único no determinista. Se documenta: al alcanzarlo, el reporte incluye `limits.truncated: true` y el CLI lo imprime en rojo. Un escaneo parcial **nunca** se presenta como completo (P4).

---

## 9. Determinismo entre plataformas

| Riesgo | Realidad | Decisión |
|---|---|---|
| APFS/HFS+ case-insensitive | `CLAUDE.md` y `claude.md` son el mismo archivo | Detectar colisión por `toLowerCase()` del path; emitir `AS-INV-001` (info) y quedarse con el de menor byte order |
| Windows sin `mode` | `stat` no da permisos POSIX | `mode` sintético `100644`; documentado en el lockfile |
| Separadores | `\` vs `/` | `path` siempre con `/`; conversión en la frontera, nunca en el modelo |
| Unicode en nombres | NFD en macOS, NFC en Linux | Normalizar el **nombre** a NFC para el `path` del reporte; el hash sigue siendo de bytes crudos |
| Orden del FS | irrelevante | orden final por `Buffer.compare` del path UTF-8 |
| `ino` distinto entre runs | normal | nunca se serializa |

`INV-018` cubre la colisión de mayúsculas: es un vector real (el atacante versiona `claude.md`; en macOS el usuario ve su `CLAUDE.md` modificado, en CI son archivos distintos).

---

## 10. Lo que no hacemos (y por qué)

### 10.1 No respetamos `.gitignore`

Un archivo ignorado por git **sigue existiendo en disco y sigue siendo ejecutable** por el agente. `.claude/settings.local.json` está en `.gitignore` en la mayoría de los setups y es precisamente donde se esconde la persistencia tras reinicio. Respetar `.gitignore` crearía un punto ciego en el caso de ataque más común.

### 10.2 No sintetizamos la configuración efectiva

`settings.json` + `settings.local.json` se evalúan **cada uno por separado**, con `layer` y `precedence` reportados. No se hace deep-merge.

Razón: las reglas de merge de cada agente no están documentadas de forma completa y estable, y una suposición equivocada genera **falsos negativos** —el peor error posible aquí. Un finding sobre `settings.local.json` es verificable; un finding sobre "la configuración efectiva" es solo una hipótesis del escáner.

Se puede añadir un `effective` view en v2, solo para los proveedores cuyo comportamiento hayamos verificado con tests de comportamiento.

### 10.3 No detectamos hardlinks

Un hardlink a un archivo sensible es indistinguible de un archivo normal sin comparar `ino` contra todo el FS, que es prohibitivo. Se documenta como límite conocido. Sí se detectan symlinks, que es el vector realista en un repo clonado.

### 10.4 No leemos archivos fuera de la raíz

Ni siquiera para "resolver imports" de un script de hook. El AST (Hito 3) analiza el archivo en aislamiento; los imports se reportan como nombres, no se resuelven.

---

## 11. Matriz de tests

| Bloque | Casos | Herramienta |
|---|---|---|
| Rutas | INV-001 … INV-020 | `vitest` + fixtures generados en `tmp` (no versionados) |
| Codificación | utf-8, BOM, UTF-16LE/BE, latin-1, byte inválido, vacío, solo-BOM | fixtures binarios versionados |
| Unicode | {cf, tag, bidi, vs, homoglyph, control} × {inicio, medio, fin, dentro de palabra} | fixture con codepoints explícitos |
| Determinismo | 100 ejecuciones → 1 hash de salida | test de propiedad (`fast-check`) |
| Cross-platform | mismo fixture en ubuntu/macos/windows → mismo `InventoryResult` | CI matrix |
| Rendimiento | 5 000 archivos < 1.5 s | benchmark con presupuesto en CI |
| Fuzz | árboles aleatorios con nombres hostiles | `fast-check` |

Los fixtures de rutas se **generan en tiempo de test** (`mkdtemp`), nunca se versionan: un symlink a `~/.ssh` en el repo es exactamente lo que la herramienta debería detectar, y versionarlo dispararía el propio escáner sobre sí mismo.

---

## 12. Criterios de aceptación (Hito 1)

- [ ] Los 20 vectores de §4.3 pasan en las 3 plataformas.
- [ ] Ningún test abre un archivo fuera de su `tmpdir` (verificado con un contador de `open` instrumentado).
- [ ] `InventoryResult` byte-idéntico entre macOS, Linux y Windows para el mismo fixture (JSON canónico).
- [ ] 5 000 archivos en < 1.5 s; 500 en < 400 ms.
- [ ] Cobertura ≥ 90 % en `inventory/`, `unicode/`, `digest/`.
- [ ] Un archivo con 1 000 invisibles no produce más de 1 000 runs ni consume > 50 MB.
- [ ] `scan` de un repo real (p. ej. el propio AgentSeal) reporta 0 findings `high`+.

---

## 13. Decisiones abiertas

1. **`INV-019` (rechazar `.`)** puede ser demasiado estricto para el caso `npx agentseal scan` en CI, donde el cwd sí es el repo. Propuesta: permitir `.` si existe un marcador de proveedor en el cwd; rechazarlo si no.
2. **Profundidad 12** puede cortar monorepos legítimos con `packages/a/b/c/...`. Alternativa: contar profundidad desde el directorio del manifiesto, no desde la raíz.
3. **`alsoMatches`** complica el modelo de tipos (el `Artifact` de §2 no lo incluye). Decidir si entra en `Artifact` o solo en `InventoryResult`.
4. **`.mdc` frontmatter**: si el YAML tiene aliases, se necesita un parser con límite de expansión. Confirmar `yaml` con `maxAliasCount: 100`.
