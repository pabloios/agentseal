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
     kind/surface/layer de mayor precedencia; los matches adicionales se anotan
     en InventoryResult.notes como multi-match
6. leer: open(O_RDONLY|O_NOFOLLOW) + lectura con tope duro de maxFileBytes
7. hash, decodificar, clasificar Unicode
8. ordenar por path (byte order) y devolver
```

**Por qué `walk` y no `glob`:** un glob sobre un árbol no controla el orden, no expone los enlaces y no permite cortar antes de leer. El walker es la única forma de cumplir §1.

**`InventoryResult.notes`** registra los matches adicionales porque un archivo puede casar con más de una spec. No forma parte de `Artifact` y evita contar el mismo archivo dos veces.

---

## 4. Seguridad de rutas

### 4.1 Decisión estructural: **no se siguen enlaces, punto**

Node no expone `openat(2)`, así que la defensa contra TOCTOU en rutas intermedias no es implementable de forma fiable. La alternativa robusta es no tener rutas intermedias que resolver: el walker nunca atraviesa un symlink, y toda apertura usa `O_NOFOLLOW`.

Un symlink dentro del árbol se omite y se registra en `InventoryResult.skipped` como `symlink-inside` o `symlink-escape`. No hay una regla que lo convierta en finding: se reporta como skip. El reporte público copia solo su ruta relativa y motivo a `inventorySkips`; nunca serializa el destino crudo.

```ts
// apertura: nunca sigue el último componente
const fd = await fs.open(absPath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
```

Cuando `O_NOFOLLOW` está disponible, se usa en la apertura. Si no está disponible, se hace `lstat` antes de abrir y se comparan `dev`, `ino`, tamaño y tiempos `mtime`/`ctime` con `fstat` del descriptor antes de leer; si no se puede demostrar que es el mismo archivo (incluido `ino: 0`), se omite como `unreadable`. El test `read.test.ts` fuerza esta rama y simula que la apertura devuelve otro archivo, verificando que no se lee.

### 4.2 Validación de rutas de entrada (`--root`)

`resolveRoot(input)` normaliza la ruta, rechaza entradas vacías, NUL, UNC/red, raíz del filesystem, rutas inexistentes y archivos (error de uso, código 2), y devuelve `realpath` para un directorio válido. No restringe la raíz al cwd: una ruta absoluta o relativa fuera del cwd se permite si es un directorio. No existe un flag `--allow-outside-root`. Con raíz omitida, el CLI solo usa el cwd si detecta marcadores de proveedor.

### 4.3 Vectores con cobertura actual

| Vector | Resultado esperado | Cobertura |
|---|---|---|
| Symlink a destino fuera del root | skip `symlink-escape`, sin leer destino | `inventory.test.ts`: symlink a `/etc/passwd` |
| Symlink relativo dentro del root | skip `symlink-inside`, no seguirlo | `inventory.test.ts` |
| Cadena de symlinks cuyo último destino escapa del root | omitir cada enlace sin seguir la cadena | `inventory.test.ts` |
| Directorio symlinkeado | no recorrerlo | `inventory.test.ts` |
| FIFO o socket dentro del árbol | skip `unreadable`, no tratarlo como archivo | `inventory.test.ts` (Unix; omitido en Windows) |
| Dispositivo de caracteres | skip `unreadable`, sin abrirlo | `walk.test.ts` fuerza el tipo especial mediante `lstat`; no crea un device node privilegiado |
| Directorio sin permisos de lectura | skip `unreadable`, continuar el recorrido | `inventory.test.ts` (Unix y usuario no root) |
| Nombre con bytes que no son UTF-8 | skip `unreadable` al no poder resolver la ruta decodificada | `inventory.test.ts` (Linux; el filesystem de macOS rechaza crearlo y Windows no admite bytes crudos de nombre) |
| Bucle de symlink | terminar sin recorrerlo | `inventory.test.ts` |
| Profundidad por encima del límite configurado | skip `depth` | `inventory.test.ts` |
| Más archivos que `maxFiles` | `truncated: true` | `inventory.test.ts` |
| Archivo por encima de `maxFileBytes` | skip `size` | `inventory.test.ts` |
| Archivo sparse de 2 GiB con límite por defecto | skip `size` sin leerlo | `scan.test.ts` |
| Archivo que crece después de abrirlo y supera `maxFileBytes` | skip `size` por límite de bytes leídos | `read.test.ts` |
| Sin `O_NOFOLLOW`, el descriptor no coincide con `lstat` | skip `unreadable` antes de leer | `read.test.ts` |
| Raíz filesystem, inexistente o archivo | rechazar como error de uso | `inventory.test.ts` |
| NUL y UNC en la raíz | rechazar como error de uso | `inventory.test.ts` |

Las pruebas portables y la fixture canónica pasaron en los seis jobs de CI (Ubuntu/macOS/Windows × Node 22/24) en `78f2018`. Dos límites de prueba son deliberados: no se crea un device node real porque requiere privilegios del sistema; el caso se cubre forzando el resultado de `lstat`. Los nombres con bytes no UTF-8 solo se pueden crear y probar en Linux; macOS y Windows no ofrecen una fixture equivalente.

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
- Un archivo vacío es texto UTF-8 vacío; un archivo que solo contiene un BOM conserva `encoding` y `bom=true`, con texto vacío.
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

| Bloque | Cobertura actual | Pendiente |
|---|---|---|
| Rutas | Vectores aplicables cubiertos según §4.3; suite y fixture canónica pasan 6/6 en CI; excepciones de device node y nombre no UTF-8 documentadas | — |
| Codificación | UTF-8, BOM UTF-8, UTF-16LE/BE, archivo vacío, solo-BOM en UTF-8/LE/BE, bytes inválidos/legacy como binary, finales de línea | — |
| Unicode | Cf, bidi, tag, variation selectors, control, homoglyphs; matriz de posiciones al inicio, tras BMP/astrales y saltos LF/CRLF; fuzz determinista con 4 seeds y 32 cadenas por seed; límite de 1000 runs; heap retenido máximo de 2 743 784 bytes; aumento RSS muestreado máximo local de 15 433 728 bytes | — |
| Determinismo | Resultado idéntico en ejecuciones repetidas; árbol generado con 512 artefactos estable en 4 escaneos | — |
| Cross-platform | Fixture canónica estable en CI Ubuntu/macOS/Windows, Node 22/24 (6/6 en `fa52b9c`) | — |
| Rendimiento | Mediana de 3 recorridos: 500 archivos en 44.56 ms y 5 000 en 449.86 ms; gate CI Ubuntu/Node 24 | — |
| Cobertura | `pnpm test:coverage` exige ≥ 90 % en sentencias, ramas, funciones y líneas por cada módulo objetivo; gate CI Ubuntu/Node 24 | — |
| Fuzz | 4 seeds reproducibles, 128 artefactos cada uno, nombres portables hostiles y contenido Unicode variado; clasificador con 4 seeds, 32 cadenas por seed y muestreo del rango escalar Unicode | — |

Los fixtures de rutas se generan en tiempo de test en directorios temporales; no se versionan symlinks de prueba.

---

## 12. Criterios de aceptación (Hito 1)

- [x] Los vectores aplicables a cada plataforma pasan en CI Ubuntu/macOS/Windows × Node 22/24 (6/6 en `78f2018`). El device node se verifica con `lstat` simulado y los nombres con bytes no UTF-8 solo se prueban en Linux; ambas limitaciones están documentadas en §4.3.
- [x] Los tests de `readCapped` registran cada `open`, verifican que quede bajo su `tmpdir` y confirman que un symlink no abre su destino.
- [x] `InventoryResult` byte-idéntico para el fixture canónico en macOS, Linux y Windows; CI pasó 6/6 en `78f2018`.
- [x] 5 000 archivos en < 1.5 s; 500 en < 400 ms (benchmark local y gate CI Ubuntu/Node 24).
- [x] Cobertura ≥ 90 % en las cuatro métricas: inventario 98.31/95.09/96.42/99.38 %, Unicode 97.52/94.38/100/100 % y digest 100 %; gate `pnpm test:coverage`.
- [x] El inventario limita cada artefacto a 1 000 runs Unicode (regresión con 1 001 invisibles en `inventory.test.ts`).
- [x] Heap retenido tras GC para 1 000 invisibles < 50 000 000 bytes: máximo local 2 743 784 bytes en 5 muestras; `pnpm benchmark:unicode-memory` añade un gate CI Ubuntu/Node 24. Mide el delta de `heapUsed` con el resultado vivo, no el pico transitorio.
- [x] Pico RSS durante el escaneo de un artefacto de 1 048 575 bytes con 349 525 invisibles: aumento máximo local 15 433 728 bytes en 5 ejecuciones; `pnpm benchmark:unicode-memory-peak` impone un límite de 50 000 000 bytes en CI Ubuntu/Node 24. Es RSS del proceso completo, muestreado cada 1 ms desde el hilo supervisor; incluye memoria nativa y del runtime, y puede omitir picos más breves que el intervalo.
- [x] `scan` del propio AgentSeal reportó 0 findings `high`+ (`node packages/cli/dist/main.js scan . --json`).

---

## 13. Decisiones abiertas

1. **Raíz `.`**: se permite cuando se indica explícitamente. Si se omite la raíz, el CLI usa el cwd solo cuando detecta marcadores de proveedor.
2. **Profundidad 12** puede cortar monorepos legítimos con `packages/a/b/c/...`. Alternativa: contar profundidad desde el directorio del manifiesto, no desde la raíz.
3. **Matches múltiples**: se almacenan en `InventoryResult.notes`, no en `Artifact`.
4. **`.mdc` frontmatter**: si el YAML tiene aliases, se necesita un parser con límite de expansión. Confirmar `yaml` con `maxAliasCount: 100`.
