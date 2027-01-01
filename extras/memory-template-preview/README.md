# Memory template preview

An opt-in Rust library for small, trusted text previews. The application passes the complete template bundle **and** one JSON object per call. The result is returned as a string or a typed `Error`. There is no generator, template discovery, persistent loader, filesystem resolver, remote fetch, reflection, or callback interface. The ordinary build has no runtime dependencies.

```rust
use memory_template_preview::render;
let files = [("card", "<#include 'caption'>"), ("caption", "${book.title}")];
assert_eq!(render("card", &files, r#"{"book":{"title":"Orchards"}}"#).unwrap(), "Orchards");
```

## What the profile accepts

- UTF-8 literal text, comments, `${field}` and `${record.field}` referencing supplied JSON or an active loop variable. This is text output, not automatically escaped HTML or safe generated source.
- `<#if flag>…<#else>…</#if>` on a data reference; `<#list items as item>…</#list>` over a supplied collection. Further conditionals, loops and includes may be nested within the limits below. Scalar formatting and whitespace stripping follow the pinned Rust engine. JSON uses `serde_json::Value` without arbitrary-precision decimals; 64-bit integer values are preserved, fractional numbers follow f64 semantics. Identically named JSON keys follow `serde_json`'s last-key-wins behavior.
- `<#include 'leaf.ftl'>` refers to a literal, flat, case-sensitive **alias** from this request. Aliases are 1–96 ASCII bytes, start with an alphanumeric character and otherwise contain only `[A-Za-z0-9._-]`. No directories, `..` path components, localized fallback, dynamic targets, include options or cycles. A dot inside an alias is ordinary text.
- This is a positive AST profile, not full FreeMarker compatibility. Dynamic evaluation, methods, macros, imports, changing settings, ranges, built-ins (including the clock), expression operators and arbitrary engine objects are outside it. The header markers `<#ftl` and `[#ftl` are conservatively reserved anywhere in a template because the parser can consume a header before returning its AST. The engine decides what constitutes literal text for its supported syntax.
- All supplied templates are parsed and checked, even unused entries and dead branches. A missing entry or literal reference yields `Error::Missing`; a parser-reported syntax error yields `Error::Syntax` with location. Wrong data, rejected constructs, cycles, failed evaluation and limits have separate error variants. No partial result is returned.

## Limits and trust boundary

| Limit | Enforcement |
|---|---|
| 32 aliases; 32 KiB total name + source bytes; 64 KiB JSON text | Before constructing the engine loader or parsing JSON/templates |
| 8,192 conservative expanded element visits per template | After parsing, before execution. For each list, preflight uses the largest collection size in the supplied JSON; for a conditional it charges the larger branch. Valid small-result requests can therefore be rejected. |
| 256 KiB UTF-8 **returned output** | At the output writer; transient engine buffers can be larger. |

**Not a hostile-template sandbox.** The engine parses each source before AST checking and accumulates rendered output before calling the writer. There is no enforced wall-time, parser stack, peak-RAM or process-isolation bound. The feature is for trusted callers and trusted templates. Don't expose it as an untrusted rendering service. Its JSON data and template bundle should not contain confidential material. The caller is responsible for authorizing its input and contextual escaping of its output.

## Reproduce

```sh
cargo fetch --locked                   # needs registry access once
cargo test --locked --offline --no-default-features
cargo tree --locked --offline --no-default-features --edges normal
cargo test --locked --offline --features render
cargo run --locked --offline --features render --example preview
```

The example prints `[Folklore][Poetry]`. See [third-party provenance](third-party/freemarker/PROVENANCE.md) for the exact dependency. The verification report is kept separately. This package is an unpublished stand-alone candidate (`publish = false`), not a modification to another repository.

## Licence

The wrapper and independently authored tests are proposed for distribution under the accompanying project licence. The FreeMarker dependency retains its own Apache-2.0 licence and notices; see third-party/freemarker/. No third-party source or linked executable is included in this source-only candidate.
