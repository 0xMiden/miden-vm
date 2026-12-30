import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const require = createRequire(import.meta.url);
const adapter = require("../html-minifier-compat/index.cjs");

test("legacy minifier flags require boolean values", async () => {
  for (const name of ["sortClassName", "removeScriptTypeAttributes", "removeStyleLinkTypeAttributes"]) {
    for (const value of ["false", 0, null]) {
      await assert.rejects(adapter.minify("<div>test</div>", { [name]: value }), {
        name: "TypeError",
        message: `${name} must be a boolean, received ${typeof value} ${String(value)}`,
      });
    }
  }
});

for (const consumer of ["@docusaurus/bundler", "html-webpack-plugin"]) {
  test(`${consumer} loads the patched minifier through CommonJS`, async () => {
    const consumerRequire = createRequire(require.resolve(`${consumer}/package.json`));
    const { minify } = consumerRequire("html-minifier-terser");
    assert.equal(minify, adapter.minify);
    const html = await minify("<div><!-- comment -->Hello   world</div>", {
      collapseWhitespace: true,
      removeComments: true,
    });
    assert.equal(html, "<div>Hello world</div>");
  });
}

test("the Docusaurus minifier preserves React comments and minifies scripts", async () => {
  const { getHtmlMinifier } = require("@docusaurus/bundler/lib/minifyHtml.js");
  const minifier = await getHtmlMinifier({ type: "terser" });
  const { code, warnings } = await minifier.minify(
    '<!DOCTYPE html><html><body><div class="b a">one<!-- -->two</div><span class="a"></span><span class="a"></span><script type="text/javascript">console.log(1 + 2);</script></body></html>',
  );
  assert.equal(
    code,
    '<!doctype html><html><body><div class="b a">one<!-- -->two</div><span class="a"></span><span class="a"></span><script>console.log(3)</script></body></html>',
  );
  assert.deepEqual(warnings, []);
});

for (const [script, style] of [[false, false], [true, true], [true, false], [false, true]]) {
  test(`script=${script}, style=${style} type removal is explicit`, async () => {
    const input = '<script type="text/javascript">console.log(1)</script><style type="text/css">p{color:red}</style><link rel="stylesheet" type="text/css" href="/docs.css"><script type="module">export{}</script>';
    const result = adapter.minify(input, {
      removeScriptTypeAttributes: script,
      removeStyleLinkTypeAttributes: style,
    });
    if (script !== style) {
      await assert.rejects(result, {
        message: `removeScriptTypeAttributes=${script} and removeStyleLinkTypeAttributes=${style} must be enabled together`,
      });
    } else {
      assert.equal(
        await result,
        script ? '<script>console.log(1)</script><style>p{color:red}</style><link rel="stylesheet" href="/docs.css"><script type="module">export{}</script>' : input,
      );
    }
  });
}

test("the legacy class sorting option maps to the current option", async () => {
  const input = '<div class="b a"><span class="a"></span><span class="a"></span></div>';
  assert.equal(await adapter.minify(input, { sortClassName: false }), input);
  assert.equal(
    await adapter.minify(input, { sortClassName: true }),
    '<div class="a b"><span class="a"></span><span class="a"></span></div>',
  );
});

test("html-webpack-plugin minifies a production compilation", { timeout: 30_000 }, async () => {
  const webpack = require("webpack");
  const HtmlWebpackPlugin = require("html-webpack-plugin");
  const directory = await mkdtemp(join(tmpdir(), "miden-docs-minifier-"));
  try {
    const entry = join(directory, "entry.js");
    await writeFile(entry, "console.log('docs');\n");
    const compiler = webpack({
      mode: "production",
      entry,
      output: { path: join(directory, "build"), filename: "docs.js" },
      plugins: [new HtmlWebpackPlugin({
        templateContent: "<html><body><div><!-- comment -->Hello   world</div></body></html>",
        inject: false,
        minify: true,
      })],
    });
    try {
      await new Promise((resolve, reject) => compiler.run((error, stats) => {
        if (error) reject(error);
        else if (stats.hasErrors()) reject(new Error(stats.toString({ all: false, errors: true })));
        else resolve();
      }));
      const html = await readFile(join(directory, "build", "index.html"), "utf8");
      assert.equal(html, "<body><div>Hello world</div></body></html>");
    } finally {
      await new Promise((resolve, reject) => compiler.close((error) => error ? reject(error) : resolve()));
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
