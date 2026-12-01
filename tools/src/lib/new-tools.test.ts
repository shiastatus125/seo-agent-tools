/**
 * Tests for the four analyzers added in the 2026-11-30 expansion:
 * headings, readability, serp-preview and security-headers. Only the pure
 * helpers are exercised here — the analyzers themselves are thin wrappers
 * over these helpers plus the shared fetch layer.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  collectHeadings,
  collectSecurityHeaders,
  countSyllables,
  detectNonEnglishText,
  estimatePixelWidth,
  extractMetaDescription,
  extractTitle,
  extractVisibleText,
  readabilityStats,
  SECURITY_HEADER_NAMES,
} from "./seo-tools";

describe("collectHeadings", () => {
  it("returns headings in document order with levels and clean text", () => {
    const html = `<h1>Main <em>Topic</em></h1><p>x</p><h2>First part</h2><h3>Detail</h3><h2>Second part</h2>`;
    assert.deepEqual(collectHeadings(html), [
      { level: 1, text: "Main Topic" },
      { level: 2, text: "First part" },
      { level: 3, text: "Detail" },
      { level: 2, text: "Second part" },
    ]);
  });

  it("keeps empty headings visible so the analyzer can flag them", () => {
    assert.deepEqual(collectHeadings(`<h2></h2><h2>Text</h2>`), [
      { level: 2, text: "" },
      { level: 2, text: "Text" },
    ]);
  });

  it("still finds the real heading when scripts contain heading-like strings", () => {
    const html = `<script>var s = "<h1>fake</h1>";</script><h1>Real</h1>`;
    const found = collectHeadings(html).filter((h) => h.text === "Real");
    assert.equal(found.length, 1);
  });
});

describe("extractVisibleText", () => {
  it("drops script/style bodies and collapses whitespace", () => {
    const html = `<style>.a{color:red}</style><script>track()</script><p>Hello   <b>wide</b> world</p>`;
    assert.equal(extractVisibleText(html), "Hello wide world");
  });

  it("decodes the common entities", () => {
    assert.equal(extractVisibleText(`<p>Fish &amp; Chips &lt;3</p>`), "Fish & Chips <3");
  });
});

describe("detectNonEnglishText", () => {
  it("does not flag plain English prose or one accented loanword", () => {
    assert.equal(detectNonEnglishText("The quick brown fox jumps over the lazy dog."), false);
    assert.equal(detectNonEnglishText("We met at the café to discuss the clear public report."), false);
  });

  it("flags accented, decomposed and entity-encoded Spanish prose", () => {
    assert.equal(detectNonEnglishText("La información útil ayuda a los lectores."), true);
    assert.equal(detectNonEnglishText("La informacio\u0301n u\u0301til ayuda a los lectores."), true);
    assert.equal(detectNonEnglishText("La informaci&oacute;n &uacute;til ayuda a los lectores."), true);
  });

  it("flags meaningful non-Latin script text but not one foreign name", () => {
    assert.equal(detectNonEnglishText("นี่คือประโยคภาษาไทยที่ชัดเจนและอ่านง่าย"), true);
    assert.equal(
      detectNonEnglishText("The report cites 李雷 in one paragraph about clear writing and simple public guidance."),
      false,
    );
  });

  it("recognizes unaccented Latin-script languages by stopwords or lang metadata", () => {
    assert.equal(
      detectNonEnglishText("Halaman ini membantu pembaca memahami informasi dengan jelas dan cepat."),
      true,
    );
    assert.equal(detectNonEnglishText("Halaman ini jelas.", "id"), true);
  });
});

describe("countSyllables", () => {
  it("handles short and silent-e words", () => {
    assert.equal(countSyllables("cat"), 1);
    assert.equal(countSyllables("make"), 1);
    assert.equal(countSyllables("hello"), 2);
    assert.equal(countSyllables("beautiful"), 3);
  });

  it("returns 0 for non-words", () => {
    assert.equal(countSyllables("123"), 0);
    assert.equal(countSyllables(""), 0);
  });
});

describe("readabilityStats", () => {
  it("scores simple prose as easy to read", () => {
    const text =
      "The cat sat on the mat. The dog ran to the park. We all had fun in the sun. It was a good day for a walk.";
    const s = readabilityStats(text);
    assert.equal(s.words, 27);
    assert.equal(s.sentences, 4);
    assert.ok(s.flesch >= 90, `expected easy prose, got Flesch ${s.flesch}`);
    assert.ok(s.grade <= 4, `expected low grade, got ${s.grade}`);
  });

  it("scores dense prose lower than simple prose", () => {
    const dense =
      "The conceptualization of interdisciplinary methodological frameworks necessitates a comprehensive re-evaluation of pre-existing paradigmatic assumptions.";
    const s = readabilityStats(dense);
    assert.ok(s.flesch < 40, `expected dense prose under 40, got ${s.flesch}`);
  });

  it("marks non-English prose as English-calibrated", () => {
    const s = readabilityStats("La información útil ayuda a los lectores. El texto es claro y directo.");
    assert.equal(s.nonEnglish, true);
  });

  it("handles empty text without dividing by zero", () => {
    const s = readabilityStats("");
    assert.equal(s.words, 0);
    assert.equal(s.avgSentenceWords, 0);
  });
});

describe("extractTitle / extractMetaDescription", () => {
  const html = `<html><head><title>  My Page — Example  </title>
<meta name="viewport" content="width=device-width">
<meta content="A short summary of the page." name="description"></head></html>`;

  it("extracts and trims the title", () => {
    assert.equal(extractTitle(html), "My Page — Example");
  });

  it("extracts the description regardless of attribute order", () => {
    assert.equal(extractMetaDescription(html), "A short summary of the page.");
  });

  it("returns null when absent", () => {
    assert.equal(extractTitle("<p>no head</p>"), null);
    assert.equal(extractMetaDescription("<p>no head</p>"), null);
  });
});

describe("estimatePixelWidth", () => {
  it("counts narrow characters cheaper than wide ones", () => {
    assert.ok(estimatePixelWidth("iiii") < estimatePixelWidth("WWWW"));
    assert.ok(estimatePixelWidth("short") < estimatePixelWidth("a much longer title that will be truncated"));
  });

  it("is monotonic in length for uniform text", () => {
    assert.ok(estimatePixelWidth("aaaaaaaaaa") > estimatePixelWidth("aaaaa"));
  });
});

describe("collectSecurityHeaders", () => {
  it("reports every tracked header with its value or null", () => {
    const headers = new Headers({
      "strict-transport-security": "max-age=63072000",
      "x-content-type-options": "nosniff",
    });
    const found = collectSecurityHeaders(headers);
    assert.equal(found.length, SECURITY_HEADER_NAMES.length);
    const byName = new Map(found.map((h) => [h.name, h.value]));
    assert.equal(byName.get("strict-transport-security"), "max-age=63072000");
    assert.equal(byName.get("x-content-type-options"), "nosniff");
    assert.equal(byName.get("content-security-policy"), null);
  });
});
