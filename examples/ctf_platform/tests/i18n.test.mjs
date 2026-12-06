import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { labels, resolveLanguage } from "../public/js/i18n.js";
import finnish from "../public/locales/fi.js";

test("language preference falls back to a supported browser language and then English", () => {
  assert.equal(resolveLanguage("en", ["fi-FI"]), "en");
  assert.equal(resolveLanguage("FI-fi", ["en-GB"]), "fi");
  assert.equal(resolveLanguage("sv", ["sv-SE", "fi-FI", "en"]), "fi");
  assert.equal(resolveLanguage(undefined, ["sv-SE"]), "en");
  assert.equal(resolveLanguage(), "en");
});

test("Finnish formats labels, decimal values, counts, and named substitutions", async (t) => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, "location");
  Object.defineProperty(globalThis, "location", {
    configurable: true,
    value: new URL("https://example.test/?lang=fi#challenges"),
  });
  t.after(() => {
    if (previous) Object.defineProperty(globalThis, "location", previous);
    else delete globalThis.location;
  });
  const { language, locale, formatNumber, enumLabel, plural, translate } =
    await import("../public/js/i18n.js?test-fi");

  assert.equal(language, "fi");
  assert.equal(locale, "fi-FI");
  assert.equal(formatNumber(12.5), "12,5");
  assert.equal(enumLabel("status", "published"), "JULKAISTU");
  assert.equal(translate("SQUAD [{tag}] COMPLETION", { tag: "FF" }), "Joukkueen [FF] edistyminen");
  assert.equal(plural("Attached {count} file.", "Attached {count} files.", 1), "1 liite lisätty.");
  assert.equal(plural("Attached {count} file.", "Attached {count} files.", 3), "3 liitettä lisätty.");
  assert.equal(translate("Uncataloged example"), "Uncataloged example");
});

test("all static and dynamic interface keys have Finnish messages", async () => {
  const files = [
    "index.html", "app.js", "charts.js", "js/i18n.js",
    "js/ui.js", "js/utils.js", "js/integrity.js", "js/event-transfer.js", "webgpu-bg.js",
  ];
  const keys = new Set(Object.values(labels).flatMap(Object.values));
  for (const file of files) {
    const text = await readFile(new URL(`../public/${file}`, import.meta.url), "utf8");
    for (const [, key] of text.matchAll(/data-i18n(?:-[a-z-]+)?="([^"]+)"/g)) keys.add(key);
    for (const [, key] of text.matchAll(/\btranslate\("(?:((?:\\.|[^"\\])*))"/g)) {
      keys.add(JSON.parse(`"${key}"`));
    }
    for (const [, one, other] of text.matchAll(/\bplural\("([^"]+)", "([^"]+)"/g)) {
      keys.add(one);
      keys.add(other);
    }
  }
  const missing = [...keys].filter((key) => !finnish[key]);
  assert.deepEqual(missing, [], "Missing Finnish interface copy");

  for (const [source, message] of Object.entries(finnish)) {
    const placeholders = (text) => [...text.matchAll(/\{\w+\}/g)].map(([value]) => value);
    for (const value of placeholders(message)) {
      assert.ok(placeholders(source).includes(value), `Unexpected placeholder ${value} in ${source}`);
    }
  }
});
