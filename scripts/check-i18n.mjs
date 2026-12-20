// Static coverage check for the Spanish → English UI dictionary.
//
// - Fails when a literal key passed to `t("…")` or `translate(lang, "…")` has
//   no English entry in any `src/lib/i18n/dict.*.ts` dictionary.
// - Fails when a `t(...)` call does not use a static string literal key (the
//   checker cannot prove coverage for dynamically built copy).
// - Fails on leftover hardcoded Spanish JSX text or UI attributes in `.tsx`.
//
// Run: node scripts/check-i18n.mjs  (or: npm run check:i18n)

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const srcDir = path.join(root, "src");
const dictDir = path.join(srcDir, "lib", "i18n");

function walk(dir) {
  return fs
    .readdirSync(dir, { withFileTypes: true })
    .flatMap((entry) =>
      entry.isDirectory() ? walk(path.join(dir, entry.name)) : [path.join(dir, entry.name)],
    );
}

const sourceFiles = walk(srcDir).filter((file) => /\.(ts|tsx)$/.test(file));
const dictFiles = sourceFiles.filter((file) =>
  /dict\.[a-z]+\.ts$/.test(path.basename(file)),
);

function parse(file) {
  const text = fs.readFileSync(file, "utf8");
  return ts.createSourceFile(
    file,
    text,
    ts.ScriptTarget.Latest,
    true,
    file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  );
}

function staticString(node) {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  return null;
}

// --- Load dictionaries -----------------------------------------------------
const dictionary = new Map();
const dictErrors = [];
for (const file of dictFiles) {
  const sf = parse(file);
  const visit = (node) => {
    if (ts.isPropertyAssignment(node)) {
      const key = ts.isStringLiteral(node.name) || ts.isIdentifier(node.name) ? node.name.text : null;
      if (key != null) {
        const value = staticString(node.initializer);
        if (value == null) {
          dictErrors.push(`${path.relative(root, file)}: non-static dictionary value for "${key}"`);
        } else if (!value.trim()) {
          dictErrors.push(`${path.relative(root, file)}: empty translation for "${key}"`);
        } else {
          const previous = dictionary.get(key);
          if (previous != null && previous !== value) {
            dictErrors.push(
              `${path.relative(root, file)}: conflicting translation for "${key}" ("${previous}" vs "${value}")`,
            );
          }
          dictionary.set(key, value);
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

// --- Collect used keys and leftovers --------------------------------------
const usedKeys = new Map();
const errors = [...dictErrors];
const warnings = [];

const spanishHint =
  /[áéíóúüñÁÉÍÓÚÑ¿¡]|\b(el|la|los|las|un|una|unos|unas|de|del|que|con|para|por|sin|se|su|sus|no|sí|más|ya|como|cada|desde|hasta|entre|sobre|cuando|donde|qué|cómo|cuál|todo|todos|toda|todas|este|esta|estos|estas|ese|esa|hay|son|está|están|puede|pueden|hace|hacer|ver|solo|también|al|lo|le|les|nos)\b/i;
const brandOnly = new Set(["BlackBox", "Flight Recorder", "Hermes Agent"]);
const uiAttributes = new Set(["title", "aria-label", "placeholder", "label", "hint", "description"]);

for (const file of sourceFiles) {
  const rel = path.relative(root, file).replace(/\\/g, "/");
  if (rel === "src/lib/i18n.tsx" || rel.startsWith("src/lib/i18n/")) continue;
  const sf = parse(file);
  const isTsx = file.endsWith(".tsx");

  const visit = (node) => {
    if (ts.isCallExpression(node)) {
      const callee = ts.isIdentifier(node.expression) ? node.expression.text : null;
      if (callee === "t" || callee === "translate") {
        const argIndex = callee === "translate" ? 1 : 0;
        const arg = node.arguments[argIndex];
        if (arg) {
          const key = staticString(arg);
          if (key == null) {
            errors.push(
              `${rel}: t()/translate() key must be a static string literal (line ${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1})`,
            );
          } else {
            if (!usedKeys.has(key)) usedKeys.set(key, `${rel}:${sf.getLineAndCharacterOfPosition(arg.getStart(sf)).line + 1}`);
          }
        }
      }
    }
    if (isTsx && ts.isJsxText(node)) {
      const text = node.text.replace(/\s+/g, " ").trim();
      if (text && /[A-Za-zÁÉÍÓÚÜÑáéíóúüñ]/.test(text) && !brandOnly.has(text)) {
        if (spanishHint.test(text)) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
          errors.push(`${rel}:${line}: hardcoded Spanish JSX text "${text}"`);
        }
      }
    }
    if (isTsx && ts.isJsxAttribute(node)) {
      const name = node.name.getText(sf);
      const init = node.initializer;
      if (init && ts.isStringLiteral(init) && uiAttributes.has(name)) {
        const text = init.text;
        if (text && spanishHint.test(text)) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
          errors.push(`${rel}:${line}: hardcoded UI attribute ${name}="${text}"`);
        }
      }
    }
    // Strong accented literals elsewhere are surfaced as warnings so real
    // leftovers (arrays, helper maps, toast strings) are easy to spot.
    if (
      (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
      !ts.isImportDeclaration(node.parent) &&
      !ts.isJsxAttribute(node.parent) &&
      !(ts.isCallExpression(node.parent) &&
        ((ts.isIdentifier(node.parent.expression) && node.parent.expression.text === "t") ||
          (ts.isIdentifier(node.parent.expression) && node.parent.expression.text === "translate")))
    ) {
      const text = node.text;
      if (/[áéíóúüñÁÉÍÓÚÑ¿¡]/.test(text) && text.length > 2) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
        warnings.push(`${rel}:${line}: accented literal outside t(): "${text}"`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

// --- Report ----------------------------------------------------------------
const missing = [];
for (const [key, where] of usedKeys) {
  if (!dictionary.has(key)) missing.push(`${where}: missing English entry for "${key}"`);
}
// Keys used only through translate(lang, …) in format.ts are collected by the
// translate() rule above; dynamic label maps still need manual coverage.
const report = [...errors, ...missing];
const uniqueWarnings = [...new Set(warnings)];

if (uniqueWarnings.length > 0) {
  console.log(`i18n warnings (${uniqueWarnings.length}):`);
  for (const warning of uniqueWarnings.slice(0, 80)) console.log(`  warn ${warning}`);
}
if (report.length > 0) {
  console.error(`i18n check FAILED (${report.length} errors):`);
  for (const error of report.slice(0, 120)) console.error(`  ${error}`);
  if (report.length > 120) console.error(`  … ${report.length - 120} more`);
  process.exit(1);
}

console.log(
  `i18n check OK: ${usedKeys.size} t() keys, ${dictionary.size} dictionary entries, ${uniqueWarnings.length} warnings`,
);
