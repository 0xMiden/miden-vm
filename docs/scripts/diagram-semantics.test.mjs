import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import test from "node:test";

const diagrams = {
  SDEPTH: {
    before: { stack: ["rest of stack"], helper: ["-", "-", "-", "-", "-", "-"], clk: ["-"] },
    after: { stack: ["a", "rest of stack"], helper: ["-", "-", "-", "-", "-", "-"], clk: ["-"] },
  },
  ADVPOP: {
    before: { stack: ["rest of stack"], helper: ["-", "-", "-", "-", "-", "-"], clk: ["-"] },
    after: { stack: ["a", "rest of stack"], helper: ["-", "-", "-", "-", "-", "-"], clk: ["-"] },
  },
  ADVPOPW: {
    before: {
      stack: ["-", "-", "-", "-", "rest of stack"],
      helper: ["-", "-", "-", "-", "-", "-"],
      clk: ["-"],
    },
    after: {
      stack: ["a", "b", "c", "d", "rest of stack"],
      helper: ["-", "-", "-", "-", "-", "-"],
      clk: ["-"],
    },
  },
  MLOADW: {
    before: {
      stack: ["a", "b", "c", "d", "e", "f", "rest of stack"],
      helper: ["-", "-", "-", "-", "-", "-"],
      clk: ["clk1"],
    },
    after: {
      stack: ["v0", "v1", "v2", "v3", "f", "rest of stack"],
      helper: ["-", "-", "-", "-", "-", "-"],
      clk: ["clk1+1"],
    },
  },
  MSTOREW: {
    before: {
      stack: ["a", "v0", "v1", "v2", "v3", "rest of stack"],
      helper: ["-", "-", "-", "-", "-", "-"],
      clk: ["clk1"],
    },
    after: {
      stack: ["v0", "v1", "v2", "v3", "rest of stack"],
      helper: ["-", "-", "-", "-", "-", "-"],
      clk: ["clk1+1"],
    },
  },
  MSTREAM: {
    before: {
      stack: ["a0", "a1", "a2", "a3", "b0", "b1", "b2", "b3", "-", "-", "-", "-", "e", "rest of stack"],
      helper: ["-", "-", "-", "-", "-", "-"],
      clk: null,
    },
    after: {
      stack: ["c0", "c1", "c2", "c3", "d0", "d1", "d2", "d3", "-", "-", "-", "-", "e+8", "rest of stack"],
      helper: ["-", "-", "-", "-", "-", "-"],
      clk: null,
    },
  },
};

const imageDir = new URL("../src/img/design/stack/io_ops/", import.meta.url);
const docsPath = new URL("../src/design/stack/io_ops.md", import.meta.url);

function readGroups(svg) {
  const groups = new Map();
  for (const match of svg.matchAll(/<g\b([^>]*)>([\s\S]*?)<\/g>/g)) {
    const kind = /data-kind="([^"]+)"/.exec(match[1])?.[1];
    const state = /data-state="([^"]+)"/.exec(match[1])?.[1];
    if (!kind || !state) continue;
    const labels = [...match[2].matchAll(/<text\b[^>]*>([^<]*)<\/text>/g)].map((item) => item[1]);
    assert.ok(!groups.has(`${kind}:${state}`), `duplicate ${kind}:${state} group`);
    groups.set(`${kind}:${state}`, labels);
  }
  return groups;
}

function readOperation(svg) {
  const match = /<text\b[^>]*data-role="operation"[^>]*>([^<]*)<\/text>/.exec(svg);
  assert.ok(match, "diagram must contain one operation label");
  return match[1];
}

test("stack I/O SVG labels preserve the reviewed semantics", () => {
  const docs = readFileSync(docsPath, "utf8");
  for (const [name, expected] of Object.entries(diagrams)) {
    const svgPath = fileURLToPath(new URL(`${name}.svg`, imageDir));
    assert.ok(existsSync(svgPath), `${name}.svg must exist`);
    assert.ok(!existsSync(fileURLToPath(new URL(`${name}.png`, imageDir))), `${name}.png must be replaced`);

    const svg = readFileSync(svgPath, "utf8");
    assert.equal(readOperation(svg), name);
    const groups = readGroups(svg);
    for (const state of ["before", "after"]) {
      assert.deepEqual(groups.get(`stack:${state}`), expected[state].stack, `${name} ${state} stack`);
      assert.deepEqual(groups.get(`helper:${state}`), expected[state].helper, `${name} ${state} helper registers`);
      if (expected[state].clk === null) {
        assert.equal(groups.get(`clock:${state}`), undefined, `${name} ${state} clock`);
      } else {
        assert.deepEqual(groups.get(`clock:${state}`), expected[state].clk, `${name} ${state} clock`);
      }
    }

    assert.match(docs, new RegExp(`\\[[^\\]]*\\]\\([^)]*/${name}\\.svg\\)`), `docs must reference ${name}.svg`);
    assert.doesNotMatch(docs, new RegExp(`io_ops/${name}\\.png`), `docs must not reference ${name}.png`);
  }
});
