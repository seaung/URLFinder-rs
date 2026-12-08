#!/usr/bin/env node
// Generate `src/extract/ast/children.rs`: the child enumeration of every
// `AstKind` node for the `oxc_ast` release that Cargo.toml pins.
//
//   node scripts/gen_ast_children.mjs <cargo registry src>/oxc_ast-<ver>/src \
//        > src/extract/ast/children.rs
//
// then run `cargo fmt`. `oxc_ast` has no child enumeration of its own (and its
// visitor is recursive), so the walker needs this table; deriving it from the
// type definitions keeps it complete when the pinned version changes.
//
// Rules
// - Children are pushed in field order. An `Option` field pushes one child
//   when present and a `Vec` one per element, so a consumer locates a field's
//   children from the node's own fields.
// - TypeScript type-level nodes push nothing (see `isLeaf`): no expression
//   lives inside them and the walker does not want their string-literal types.
//   `is_ts_type` names them, so that a consumer skips them and sees only the
//   value-bearing children (`<string>url` is `[url]`, not `[type, url]`).

import fs from 'node:fs';
import path from 'node:path';

const srcDir = process.argv[2];
if (!srcDir) {
  console.error('usage: gen_ast_children.mjs <oxc_ast src dir>');
  process.exit(2);
}

// TypeScript nodes that contain statements or expressions rather than types.
const TS_CONTAINERS = new Set([
  'TSEnumDeclaration',
  'TSEnumBody',
  'TSEnumMember',
  'TSModuleDeclaration',
  'TSModuleBlock',
  'TSExportAssignment',
  'TSImportEqualsDeclaration',
  'TSExternalModuleReference',
  'TSAsExpression',
  'TSSatisfiesExpression',
  'TSTypeAssertion',
  'TSNonNullExpression',
  'TSInstantiationExpression',
]);

function isLeaf(name) {
  if (TS_CONTAINERS.has(name)) return false;
  return /^(TS|JSDoc)/.test(name);
}

function snake(name) {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase();
}

/** Blank comments and `#[...]` attributes, strings inside them included. */
function clean(text) {
  const out = text.split('');
  const n = text.length;
  const blank = (from, to) => {
    for (let j = from; j < to; j++) {
      if (out[j] !== '\n') out[j] = ' ';
    }
  };
  let i = 0;
  const skipString = (quote) => {
    i++;
    while (i < n && text[i] !== quote) {
      if (text[i] === '\\') i++;
      i++;
    }
    i++;
  };
  while (i < n) {
    const c = text[i];
    if (c === '/' && text[i + 1] === '/') {
      const start = i;
      while (i < n && text[i] !== '\n') i++;
      blank(start, i);
    } else if (c === '/' && text[i + 1] === '*') {
      const start = i;
      i += 2;
      while (i < n && !(text[i] === '*' && text[i + 1] === '/')) i++;
      i += 2;
      blank(start, i);
    } else if (c === '#' && text[i + 1] === '[') {
      const start = i;
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        const d = text[i];
        if (d === '"' || d === "'") {
          skipString(d);
          continue;
        }
        if (d === '[' || d === '(' || d === '{') depth++;
        else if (d === ']' || d === ')' || d === '}') depth--;
        i++;
      }
      blank(start, i);
    } else if (c === '"') {
      skipString('"');
    } else {
      i++;
    }
  }
  return out.join('');
}

/** Split on commas that are not inside `<...>`, `(...)` or `[...]`. */
function splitTop(body) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === '<' || c === '(' || c === '[') depth++;
    else if (c === '>' || c === ')' || c === ']') depth--;
    else if (c === ',' && depth === 0) {
      parts.push(body.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(body.slice(start));
  return parts.map((p) => p.replace(/\s+/g, ' ').trim()).filter(Boolean);
}

/** `Option<Box<'a, T<'a>>>` -> { kind: 'option', inner: { kind: 'box', ... } } */
function parseType(text) {
  const m = /^(\w+)(?:<(.+)>)?$/.exec(text);
  if (!m) return { kind: 'other', text };
  const name = m[1];
  if (m[2] === undefined) return { kind: 'named', name };
  const inner = parseType(m[2].replace(/^'a\s*,\s*/, ''));
  if (name === 'Vec' || name === 'Option' || name === 'Box') return { kind: name.toLowerCase(), inner };
  return { kind: 'named', name };
}

function baseName(shape) {
  return shape.kind === 'named' ? shape.name : null;
}

// `Vec<'a, Statement<'a>>` -> `Statement`; scalars and unknowns -> null
function deepBase(shape) {
  while (shape.kind === 'vec' || shape.kind === 'option' || shape.kind === 'box') shape = shape.inner;
  return shape.kind === 'named' ? shape.name : null;
}

function basesOf(t) {
  return t.kind === 'struct'
    ? t.fields.map((f) => deepBase(f.type))
    : t.variants.map((v) => (v.type ? deepBase(v.type) : null));
}

const types = new Map();
for (const file of ['literal.rs', 'js.rs', 'jsx.rs', 'ts.rs']) {
  const text = clean(fs.readFileSync(path.join(srcDir, 'ast', file), 'utf8'));
  const re = /\bpub\s+(struct|enum)\s+(\w+)\s*(?:<('a)>)?\s*\{/g;
  let m;
  while ((m = re.exec(text))) {
    const kind = m[1];
    const name = m[2];
    const generic = m[3] !== undefined;
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let end = open;
    for (; end < text.length; end++) {
      if (text[end] === '{') depth++;
      else if (text[end] === '}' && --depth === 0) break;
    }
    const body = text.slice(open + 1, end);
    if (kind === 'struct') {
      const fields = [];
      for (const part of splitTop(body)) {
        const f = /^pub\s+((?:r#)?\w+)\s*:\s*(.+)$/.exec(part);
        if (!f) throw new Error(`${file}: unparsed field of ${name}: ${part}`);
        fields.push({ name: f[1], type: parseType(f[2]) });
      }
      types.set(name, { kind, name, generic, fields });
    } else {
      const variants = [];
      // `@inherit` lines carry no comma of their own.
      for (const part of splitTop(body.replace(/@inherit\s+(\w+)/g, '@inherit $1,'))) {
        const inherit = /^@inherit\s+(\w+)$/.exec(part);
        if (inherit) {
          variants.push({ inherit: inherit[1] });
          continue;
        }
        const v = /^(\w+)(?:\(\s*(.+?)\s*\))?(?:\s*=\s*\d+)?$/.exec(part);
        if (!v) throw new Error(`${file}: unparsed variant of ${name}: ${part}`);
        variants.push({ name: v[1], type: v[2] === undefined ? null : parseType(v[2]) });
      }
      types.set(name, { kind, name, generic, variants });
    }
  }
}

// Resolve `@inherit` by copying the inherited variants.
function expand(name, seen) {
  if (seen.has(name)) throw new Error(`inherit cycle at ${name}`);
  const t = types.get(name);
  if (!t) throw new Error(`unknown enum ${name}`);
  const next = new Set(seen).add(name);
  const out = [];
  for (const v of t.variants) {
    if (v.inherit) out.push(...expand(v.inherit, next));
    else out.push(v);
  }
  return out;
}
for (const t of types.values()) {
  if (t.kind === 'enum') t.variants = expand(t.name, new Set());
}

const astKinds = [];
{
  const text = fs.readFileSync(path.join(srcDir, 'generated', 'ast_kind.rs'), 'utf8');
  const re = /^\s+(\w+)\(&'a /gm;
  let m;
  while ((m = re.exec(text))) astKinds.push(m[1]);
}
const astKindSet = new Set(astKinds);
for (const n of astKinds) {
  if (!types.has(n)) throw new Error(`AstKind variant ${n} has no definition`);
}

// Fixpoint: which types reach an `AstKind` node.
const node = new Set(astKinds);
for (let changed = true; changed; ) {
  changed = false;
  for (const t of types.values()) {
    if (node.has(t.name)) continue;
    if (basesOf(t).some((b) => b !== null && node.has(b))) {
      node.add(t.name);
      changed = true;
    }
  }
}

// Helpers are only needed for node-bearing types that are reachable from the
// walked nodes and are not `AstKind` variants themselves.
const needed = new Set();
function visit(name) {
  const t = types.get(name);
  // `AstKind` has five enum variants; they need a helper like any other enum.
  if (needed.has(name) || (astKindSet.has(name) && t.kind !== 'enum')) return;
  needed.add(name);
  for (const b of basesOf(t)) {
    if (b !== null && node.has(b)) visit(b);
  }
}
for (const k of astKinds) {
  if (isLeaf(k)) continue;
  if (types.get(k).kind === 'enum') {
    // `@inherit` copies variants, so an enum that is only inherited is not
    // reached through a field: seed the `AstKind` enums themselves.
    visit(k);
    continue;
  }
  for (const b of basesOf(types.get(k))) {
    if (b !== null && node.has(b)) visit(b);
  }
}

let counter = 0;
// Statement that pushes the node `expr` (a `&'a Base<'a>` place) onto `out`.
function pushRef(base, expr, indent) {
  // `&**p` with `p: &ArenaBox<T>`: the call's deref coercion does it.
  const arg = expr.replace(/^&\*\*(?=x\d+$|&it\.)/, '');
  if (astKindSet.has(base)) return `${indent}out.push(AstKind::${base}(${arg}));\n`;
  return `${indent}push_${snake(base)}(${arg}, out);\n`;
}

// Emit the pushes for a value of type `shape`; `place` is an expression of
// type `&Shape` (a field, a bound wrapper variable, ...).
function wrap(shape, place, indent) {
  const base = baseName(shape);
  if (base !== null) return node.has(base) ? pushRef(base, place, indent) : '';
  if (shape.kind === 'other') return '';
  if (shape.kind === 'box') return wrap(shape.inner, `&**${place}`, indent);
  const v = `x${counter++}`;
  if (shape.kind === 'vec') {
    if (shape.inner.kind === 'option') {
      // `Vec<Option<T>>`: the holes hold nothing.
      const body = wrap(shape.inner.inner, v, indent + '    ');
      if (!body) return '';
      const at = place.replace(/^&it\./, 'it.');
      return `${indent}for ${v} in ${at}.iter().flatten() {\n${body}${indent}}\n`;
    }
    const body = wrap(shape.inner, v, indent + '    ');
    if (!body) return '';
    return `${indent}for ${v} in ${place} {\n${body}${indent}}\n`;
  }
  const body = wrap(shape.inner, v, indent + '    ');
  if (!body) return '';
  return `${indent}if let Some(${v}) = ${place} {\n${body}${indent}}\n`;
}

const structBody = (t, indent) => t.fields.map((f) => wrap(f.type, `&it.${f.name}`, indent)).join('');

const enumBody = (t) => {
  const arms = [];
  for (const v of t.variants) {
    if (!v.type) continue;
    const base = deepBase(v.type);
    if (base === null || !node.has(base)) continue;
    // `x` is `&ArenaBox<T>` for a boxed variant: the call coerces it.
    arms.push(`        ${t.name}::${v.name}(x) => ${pushRef(base, 'x', '').trim().replace(/;$/, '')}`);
  }
  if (arms.length !== t.variants.length) arms.push('        _ => {}');
  return `${arms.join(',\n')}\n`;
};

// Parameter list up to `it`: the caller appends `, out: ...)` or `)`.
const sig = (t) => (t.generic ? `<'a>(it: &'a ${t.name}<'a>` : `(it: &${t.name}`);

const arms = [];
let group = [];
const flush = () => {
  if (group.length) {
    arms.push(`        ${group.map((k) => `AstKind::${k}(_)`).join(' | ')} => {}`);
    group = [];
  }
};
for (const name of astKinds) {
  const t = types.get(name);
  if (t.kind === 'enum') {
    flush();
    arms.push(`        AstKind::${name}(it) => push_${snake(name)}(it, out)`);
  } else if (isLeaf(name)) {
    group.push(name);
  } else {
    const body = structBody(t, '            ');
    if (!body) group.push(name);
    else {
      flush();
      arms.push(`        AstKind::${name}(it) => {\n${body}        }`);
    }
  }
}
flush();

const out = [];
out.push(`//! Child enumeration for every \`AstKind\` node.
//!
//! Generated by \`scripts/gen_ast_children.mjs\` from the \`oxc_ast\` type
//! definitions; do not edit. Children are pushed in field order: an \`Option\`
//! field pushes one child when present, a \`Vec\` one per element. TypeScript
//! type-level nodes push nothing.

use oxc_ast::AstKind;
use oxc_ast::ast::*;

/// Push the children of \`kind\` onto \`out\`, in source order.
pub(super) fn push_children<'a>(kind: AstKind<'a>, out: &mut Vec<AstKind<'a>>) {
    match kind {
`);
out.push(arms.join(',\n'));
out.push(`,\n    }\n}\n\n/// Whether \`kind\` is a type-level node (a TypeScript or JSDoc type): no\n/// expression lives inside it, so the walker neither enters it nor gives it\n/// a value.\npub(super) fn is_ts_type(kind: AstKind<'_>) -> bool {\n    matches!(\n        kind,\n${astKinds.filter(isLeaf).map((k) => `        AstKind::${k}(_)`).join(' |\n')}\n    )\n}\n`);
for (const name of [...needed].sort()) {
  const t = types.get(name);
  out.push(
    t.kind === 'struct'
      ? `\nfn push_${snake(name)}${sig(t)}, out: &mut Vec<AstKind<'a>>) {\n${structBody(t, '    ')}}\n`
      : `\nfn push_${snake(name)}${sig(t)}, out: &mut Vec<AstKind<'a>>) {\n    match it {\n${enumBody(t)}    }\n}\n`,
  );
}
process.stdout.write(out.join(''));
