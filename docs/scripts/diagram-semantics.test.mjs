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

// The header above each group.
const headers = { stack: "top of stack", helper: "helper registers", clock: "clk" };

// Any other element could show content that these checks do not read.
const knownTags = new Set(
  ["svg", "title", "desc", "defs", "marker", "path", "rect", "line", "text", "g"],
);

function readAttributes(source) {
  const attributes = [...source.matchAll(/([\w-]+)="([^"]*)"/g)];
  return Object.fromEntries(attributes.map(([, name, value]) => [name, value]));
}

function readElements(markup, tag) {
  const pattern = new RegExp(`<${tag}\\b([^>]*)>(?:([^<]*)</${tag}>)?`, "g");
  return [...markup.matchAll(pattern)].map(([, attributes, label]) => ({
    ...readAttributes(attributes),
    label,
  }));
}

// Splits a diagram into its groups and the markup outside them.
function splitGroups(svg, name) {
  const groups = new Map();
  const frame = svg.replace(/<g\b([^>]*)>([\s\S]*?)<\/g>/g, (_, attributes, markup) => {
    const { "data-kind": kind, "data-state": state } = readAttributes(attributes);
    assert.ok(!groups.has(`${kind}:${state}`), `${name} duplicate ${kind}:${state} group`);
    groups.set(`${kind}:${state}`, markup);
    return "";
  });
  assert.doesNotMatch(frame, /<\/?g\b/, `${name} nested groups`);
  return { groups, frame };
}

// Reads the box of a group and its labels in the order the cells are drawn, left to right.
function readCells(markup, id) {
  const rects = readElements(markup, "rect");
  assert.equal(rects.length, 1, `${id} must have one box`);
  const [left, top] = [Number(rects[0].x), Number(rects[0].y)];
  const [right, bottom] = [left + Number(rects[0].width), top + Number(rects[0].height)];

  const dividers = readElements(markup, "line").map(({ x1 }) => Number(x1));
  const edges = [left, ...dividers.sort((a, b) => a - b), right];
  const centers = edges.slice(1).map((edge, index) => (edges[index] + edge) / 2);
  const labels = centers.map(() => null);
  for (const { label, x, y, "text-anchor": anchor } of readElements(markup, "text")) {
    const cell = anchor === "middle" ? centers.indexOf(Number(x)) : -1;
    assert.notEqual(cell, -1, `${id} label ${label} must be centered in a cell`);
    assert.equal(labels[cell], null, `${id} label ${label} must not share a cell`);
    assert.ok(Number(y) > top && Number(y) < bottom, `${id} label ${label} must be in its row`);
    labels[cell] = label;
  }
  return { box: { left, right, top, bottom }, labels };
}

function checkDiagram(svg, name) {
  const tags = [...svg.matchAll(/<([a-z][\w:-]*)/gi)].map(([, tag]) => tag);
  assert.deepEqual(tags.filter((tag) => !knownTags.has(tag)), [], `${name} unexpected elements`);
  assert.doesNotMatch(
    svg,
    /\s(transform|style|class|dx|dy|display|visibility|opacity)\s*=/,
    `${name} must not move or hide elements`,
  );

  const expected = new Map();
  for (const [state, { stack, helper, clk }] of Object.entries(diagrams[name])) {
    expected.set(`stack:${state}`, stack);
    expected.set(`helper:${state}`, helper);
    if (clk !== null) expected.set(`clock:${state}`, clk);
  }
  const { groups, frame } = splitGroups(svg, name);
  assert.deepEqual([...groups.keys()].sort(), [...expected.keys()].sort(), `${name} groups`);

  const boxes = {};
  for (const [key, expectedLabels] of expected) {
    const { box, labels } = readCells(groups.get(key), `${name} ${key}`);
    assert.deepEqual(labels, expectedLabels, `${name} ${key} labels`);
    boxes[key] = box;
  }

  const before = boxes["stack:before"];
  const after = boxes["stack:after"];
  assert.ok(before.bottom < after.top, `${name} must show the state before the operation first`);
  const expectedOutside = new Map([[name, { ...before, top: before.bottom, bottom: after.top }]]);
  for (const [key, { left, right, top, bottom }] of Object.entries(boxes)) {
    const [kind, state] = key.split(":");
    const row = state === "before" ? before : after;
    const column = boxes[`${kind}:before`];
    assert.deepEqual([top, bottom], [row.top, row.bottom], `${name} ${key} row`);
    assert.deepEqual([left, right], [column.left, column.right], `${name} ${key} column`);
    expectedOutside.set(headers[kind], { ...column, top: 0, bottom: before.top });
  }

  assert.equal(readElements(frame, "rect").length, 1, `${name} boxes outside groups`);
  const outside = readElements(frame, "text");
  assert.deepEqual(
    outside.map(({ label }) => label).sort(),
    [...expectedOutside.keys()].sort(),
    `${name} labels outside groups`,
  );
  for (const { label, x, y } of outside) {
    const { left, right, top, bottom } = expectedOutside.get(label);
    const isInside = Number(x) > left && Number(x) < right && Number(y) > top && Number(y) < bottom;
    assert.ok(isInside, `${name} label ${label} is misplaced`);
  }
}

function readDiagram(name) {
  return readFileSync(new URL(`${name}.svg`, imageDir), "utf8");
}

// Moves a label without changing its position in the file.
function moveLabel(svg, label, x) {
  const pattern = new RegExp(`(<text x=")[^"]*("[^>]*>${label}</text>)`, "g");
  assert.equal([...svg.matchAll(pattern)].length, 1, `${label} must appear once`);
  return svg.replace(pattern, (_, start, end) => `${start}${x}${end}`);
}

function checkDiagramReferences(docs) {
  const sections = docs.split(/^(?=#{1,3}[ \t])/m);
  for (const name of Object.keys(diagrams)) {
    const section = sections.find((text) => text.split(/\r?\n/, 1)[0] === `### ${name}`);
    const image = section?.match(/^!\[[^\]\r\n]*\]\(([^)\r\n]+)\)[ \t]*$/m);
    assert.equal(image?.[1], `../../img/design/stack/io_ops/${name}.svg`, `${name} must embed ${name}.svg`);
    assert.doesNotMatch(docs, new RegExp(`io_ops/${name}\\.png`), `docs must not reference ${name}.png`);
  }
}

test("stack I/O SVG labels preserve the reviewed semantics", () => {
  for (const name of Object.keys(diagrams)) {
    const svgPath = fileURLToPath(new URL(`${name}.svg`, imageDir));
    assert.ok(existsSync(svgPath), `${name}.svg must exist`);
    assert.ok(!existsSync(fileURLToPath(new URL(`${name}.png`, imageDir))), `${name}.png must be replaced`);

    checkDiagram(readDiagram(name), name);
  }
});

test("each stack I/O section embeds its diagram", () => {
  checkDiagramReferences(readFileSync(docsPath, "utf8"));
});

test("rejects diagrams swapped between operation sections", () => {
  const docs = readFileSync(docsPath, "utf8");
  const swapped = docs.replace(/MLOADW\.svg|MSTOREW\.svg/g, (file) =>
    file === "MLOADW.svg" ? "MSTOREW.svg" : "MLOADW.svg",
  );
  assert.throws(() => checkDiagramReferences(swapped), /MLOADW must embed MLOADW\.svg/);
});

test("rejects a plain link in place of an embedded diagram", () => {
  const docs = readFileSync(docsPath, "utf8");
  const linked = docs.replace(/^!(.*\/MLOADW\.svg\))$/m, "$1");
  assert.throws(() => checkDiagramReferences(linked), /MLOADW must embed MLOADW\.svg/);
});

test("rejects labels drawn in the wrong cell", () => {
  const svg = readDiagram("MLOADW");
  const swapped = moveLabel(moveLabel(svg, "v0", "220.0"), "v3", "52.0");
  assert.throws(() => checkDiagram(swapped, "MLOADW"), /MLOADW stack:after labels/);
});

test("rejects offsets that swap labels without changing their x coordinates", () => {
  const swapped = readDiagram("MLOADW")
    .replace(">v1</text>", ' dx = "56">v1</text>')
    .replace(">v2</text>", ' dx = "-56">v2</text>');
  assert.throws(() => checkDiagram(swapped, "MLOADW"), /MLOADW must not move or hide elements/);
});

test("rejects content outside the reviewed groups", () => {
  const svg = readDiagram("MSTREAM");
  const [clock] = readDiagram("MLOADW").match(/<g data-kind="clock"[\s\S]*?<\/g>/);
  for (const [content, error] of [
    [clock, /MSTREAM groups/],
    [clock.replace(/ data-state="[^"]*"/, ""), /MSTREAM groups/],
    [clock.replace(/ data-kind="[^"]*"/, ""), /MSTREAM groups/],
    [clock.replace(/<\/?g\b[^>]*>/g, ""), /MSTREAM boxes outside groups/],
    ['<text x="1212.0" y="46">clk</text>', /MSTREAM labels outside groups/],
  ]) {
    assert.throws(() => checkDiagram(svg.replace("</svg>", `${content}</svg>`), "MSTREAM"), error);
  }
});
