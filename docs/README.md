# Docs preview dependencies

This Docusaurus package builds the local VM docs preview. The published site
imports the Markdown from `src/` through the separate `miden-docs` repository.
Use Node.js 22.13 or newer to install and build the preview:

```sh
cd docs
npm ci
npm run test:diagrams
npm run build:dev
npm run test:audit
npm run audit:ci
```

`scripts/diagram-semantics.test.mjs` is the committed oracle for the stack
I/O SVGs in `src/img/design/stack/io_ops/`. It checks the exact stack, helper
register, clock and operation labels in each SVG and where they are drawn, and
rejects any other group, label or box. It also verifies that the design docs
reference the SVG files rather than the removed PNG exports.

The `.npmrc` disables dependency install scripts. The docs build works without
them. Package code still runs during the build, so dependency review remains
necessary.

The preview replaces `html-minifier-terser` with `html-minifier` 5.8.1 through
`html-minifier-compat`. The [maintainer's advisory](https://github.com/advisories/GHSA-fqqw-8w82-9whr)
lists no patched `html-minifier-terser` release. The adapter loads the patched
ES module for Docusaurus and `html-webpack-plugin`, which use CommonJS. It maps
their older option names to the current names. Script and style type removal
must be enabled together. Remove the adapter when both
consumers support `html-minifier` directly.
`npm run test:audit` checks both the audit policy and the minifier integration.

The CI audit temporarily accepts
[GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249)
for the locked `minimatch` 3.1.5 until December 3, 2026. The advisory describes
`firstPhasePreProcess()` amplification with `optimizationLevel >= 2` in version
10.2.6. Version 3.1.5 has neither that preprocessing pass nor that option.
`serve-handler` 6.1.7 still pins version 3.1.5 and calls its CommonJS function
export. Forcing the patched version 11 would break that API. The exception
covers this exact advisory and version in the local docs preview only.

The audit also retains `main`'s exception for `picomatch` 2.3.2 until November
24, 2026. GitHub withdrew
[GHSA-fc5q-39xc-vjpf](https://github.com/advisories/GHSA-fc5q-39xc-vjpf)
on November 18, but npm still reports it. The exception requires the reviewed
advisory range and checks that the latest registry release remains 4.0.7.
Npm's suggested search plugin downgrade to 0.11.0 requires Docusaurus 2 and
cannot fix this Docusaurus 3 preview. The audit permits that specific suggestion
while continuing to reject available fixes.

The former `braces` exception has been removed because
[GHSA-vfj7-8cjw-p6xm](https://github.com/advisories/GHSA-vfj7-8cjw-p6xm)
was withdrawn. The lockfile also updates `follow-redirects` to 1.16.2 and `joi`
to 17.13.9 to address their redirect-header and email-validation advisories.

The lockfile uses `http-cache-semantics` 4.3.0 to address
[GHSA-ch52-4w7c-c8xp](https://github.com/advisories/GHSA-ch52-4w7c-c8xp).
The audit no longer accepts an exception for that advisory.

The lockfile pins `css-what` to 8.1.0 through an override to address
[GHSA-4x64-245j-54h4](https://github.com/advisories/GHSA-4x64-245j-54h4),
[GHSA-2xp8-p559-r942](https://github.com/advisories/GHSA-2xp8-p559-r942), and
[GHSA-9j36-46c5-8qff](https://github.com/advisories/GHSA-9j36-46c5-8qff).
`css-select`, `cheerio-select`, and `svgo` still request the 6.x line, so the
patched major version needs the override. The release is ESM-only, and Node 22
loads it through `require()`. The docs build and local search work with it.

The preview overrides `parse5` to require 8.1.1 or newer in the 8.x line for
[GHSA-wp8c-jm64-5g84](https://github.com/advisories/GHSA-wp8c-jm64-5g84).
Cheerio and the HTML utilities used by the Markdown build still request 7.x.
Remove the override once all consumers resolve to a patched version on their own.

`scripts/audit.mjs` checks the advisory ID and every affected locked version.
It also accepts findings inherited solely from reviewed advisories, prints the
full npm report, and fails when an exception expires or a patched release is
reported. Other advisories still fail CI. Run `npm audit` to see the raw report
and remove each exception when the advisory range is corrected or a compatible
fix is available.

The preview uses the docs plugin and classic theme directly. Installing the
classic preset also pulls in unused analytics and Algolia search integrations,
along with SVG transformation tooling. The classic theme still depends on the
blog and pages plugins even though this preview does not enable them.

Keep live Mermaid rendering. The current Docusaurus build also requires
`@mermaid-js/layout-elk` to resolve its optional layout import, even though the
existing diagram uses the default layout. The `$@mermaid-js/layout-elk` override
keeps Docusaurus on the direct dependency's version because its optional peer
range still requests ELK 0.1.9. Local search remains enabled.

KaTeX CSS and fonts come from the locked npm package. The `$katex` override also
keeps Mermaid and `rehype-katex` on the patched KaTeX 0.19 release line. Mermaid
resolves to the direct dependency's version range through the `$mermaid`
override.

The security overrides require `postcss-selector-parser` 7.1.6 or newer and
Tinypool 2.1.2 or newer because the build dependencies still request older major
versions. They require DOMPurify 3.4.17 or newer to address
[GHSA-cg2g-xh64-v4q7](https://github.com/advisories/GHSA-cg2g-xh64-v4q7).
They also update `serialize-javascript` and the `uuid` dependency of
`sockjs` beyond the vulnerable versions required by their parents. Remove these
overrides when upstream dependency ranges include patched versions.

To refresh compatible versions, run `npm update --ignore-scripts`, then repeat
the build and audit. Commit both `package.json` and `package-lock.json` when the
manifest changes. Dependabot alerts track the default branch, currently `next`,
so fixes merged into `main` also need to reach `next` to clear those alerts.
