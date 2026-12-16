// Regenerate the documentation pages after editing the Markdown sources:
//
//   cd site
//   bun install
//   bun run docs
//   bun run check:docs
//
// The output is committed under site/public/docs so the static site does not
// need a build step at deploy time. `check:docs` renders to memory and fails
// when the committed HTML has drifted from the Markdown sources.
//
// The page list, the sidebar order and the Markdown link rewrites live in
// docs-registry.mjs; this file only renders the pages.
import { marked } from "marked";
import { gfmHeadingId, getHeadingList } from "marked-gfm-heading-id";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  docs,
  repoBranch,
  repoUrl,
  rewriteLinks,
  robots,
  siteUrl,
  sitemap,
} from "./docs-registry.mjs";

const siteDir = fileURLToPath(new URL(".", import.meta.url));
const root = dirname(siteDir);
const outDir = join(siteDir, "public/docs");
const check = process.argv.includes("--check");
if (!check) await mkdir(outDir, { recursive: true });

marked.use(gfmHeadingId({ globalSlugs: false }));

const escapeHtml = (value) =>
  String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");

const stripInlineMarkdown = (value) =>
  value
    .replace(/`([^`]*)`/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/\*([^*]+)\*/g, "$1")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .trim();

const pageShell = ({ page, article, toc }) => {
  const docLinks = docs
    .map(
      (doc) => `          <a href="${doc.url}"${
        doc.key === page.key ? ' aria-current="page" class="is-active"' : ""
      }>
            <span>${doc.label}</span>
            <small>${doc.small}</small>
          </a>`,
    )
    .join("\n");

  const tocBlock = toc
    ? `          <details class="doc-toc">
            <summary>On this page</summary>
            <ol>
${toc}
            </ol>
          </details>`
    : "";

  const current = docs.findIndex((doc) => doc.key === page.key);
  const previous = current > 0 ? docs[current - 1] : null;
  const next = current < docs.length - 1 ? docs[current + 1] : null;
  const pager = [];
  if (previous) {
    pager.push(
      `<a class="doc-pager-previous" href="${previous.url}"><span>Previous</span>${previous.label}</a>`,
    );
  }
  if (next) {
    pager.push(
      `<a class="doc-pager-next" href="${next.url}"><span>Next</span>${next.label} →</a>`,
    );
  }

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(page.title)} — ironauth</title>
  <meta name="description" content="${escapeHtml(page.description)}">
  <meta name="theme-color" content="#0b0f0e">
  <link rel="canonical" href="${siteUrl}${page.url}">
  <meta property="og:type" content="article">
  <meta property="og:site_name" content="ironauth">
  <meta property="og:title" content="${escapeHtml(page.title)} — ironauth">
  <meta property="og:description" content="${escapeHtml(page.description)}">
  <meta property="og:url" content="${siteUrl}${page.url}">
  <meta name="twitter:card" content="summary">
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/style.css">
  <link rel="stylesheet" href="/docs.css">
</head>
<body class="doc-page">
  <a class="skip" href="#main">Skip to content</a>

  <header class="site-header">
    <a class="wordmark" href="/" aria-label="ironauth home">
      <svg class="mark" viewBox="0 0 32 32" aria-hidden="true">
        <path d="M16 4.5l9 4v6.8c0 5-3.7 9.1-9 10.7-5.3-1.6-9-5.7-9-10.7V8.5z" />
        <circle class="user" cx="16" cy="13.6" r="2.6" />
        <path class="user" d="M16 16.2v6M16 20h2.6" />
      </svg>
      <span>ironauth</span>
    </a>
    <nav aria-label="Sections">
      <a href="/#why">Why</a>
      <a href="/#features">What you get</a>
      <a href="/#rust">Rust port</a>
      <a href="/#quickstart">Quick start</a>
      <a href="/#scope">Scope</a>
    </nav>
    <a class="btn btn-small" href="/docs/readme">Docs</a>
    <a class="btn btn-small btn-ghost" href="https://github.com/Bindles/ironauth">GitHub</a>
  </header>

  <main id="main" class="doc-main">
    <div class="doc-layout">
      <aside class="doc-sidebar">
        <p class="doc-label">Documentation</p>
        <nav class="doc-switch" aria-label="Documents">
${docLinks}
        </nav>
${tocBlock}
      </aside>

      <article class="doc-content">
        <p class="doc-kicker">${escapeHtml(page.kicker)}</p>
${article}
        <p class="doc-source"><a href="${repoUrl}/blob/${repoBranch}/${page.source}">Edit this page on GitHub</a></p>
        <nav class="doc-pager" aria-label="Documentation pages">
${pager.join("\n")}
        </nav>
      </article>
    </div>
  </main>

  <footer class="site-footer">
    <div class="foot-brand">
      <svg class="mark" viewBox="0 0 32 32" aria-hidden="true">
        <path d="M16 4.5l9 4v6.8c0 5-3.7 9.1-9 10.7-5.3-1.6-9-5.7-9-10.7V8.5z" />
        <circle class="user" cx="16" cy="13.6" r="2.6" />
        <path class="user" d="M16 16.2v6M16 20h2.6" />
      </svg>
      <span>ironauth</span>
    </div>
    <p>Devise's shape for Go's net/http. Not affiliated with Rails or the Ruby project.</p>
    <p class="foot-meta"><a href="https://github.com/Bindles/ironauth">GitHub</a> · <a href="/docs/license">MIT</a> · v0.2.2 · 2026</p>
  </footer>
</body>
</html>
`;
};

const prepareHtml = (html) =>
  html
    .replace(/<table>/g, '<div class="table-wrap"><table>')
    .replace(/<\/table>/g, "</table></div>")
    .replace(
      /<a href="(https?:\/\/[^"]+)"/g,
      '<a href="$1" target="_blank" rel="noreferrer"',
    );

let stale = 0;

for (const page of docs) {
  const source = await readFile(join(root, page.source), "utf8");
  if (source.includes("__SITE_URL__")) {
    console.error(`placeholder left in ${page.source}`);
    process.exit(1);
  }
  let article;
  let toc = "";

  if (page.plainText) {
    article = `<h1>MIT license</h1>
<pre class="license-text">${escapeHtml(source.trimEnd())}</pre>`;
  } else {
    const markdown = rewriteLinks(source, page);
    const html = prepareHtml(await marked.parse(markdown));
    const headings = getHeadingList();
    const entries = headings.filter(
      (heading) => heading.level === 2 && heading.id !== "contents",
    );
    toc = entries
      .map(
        (heading) =>
          `              <li><a href="#${heading.id}">${escapeHtml(
            stripInlineMarkdown(heading.raw),
          )}</a></li>`,
      )
      .join("\n");
    article = html;
  }

  const output = pageShell({ page, article, toc });
  const outputPath = join(outDir, page.out);

  if (check) {
    const existing = await readFile(outputPath, "utf8").catch(() => null);
    if (existing !== output) {
      console.error(`stale: site/public/docs/${page.out}`);
      stale += 1;
    }
  } else {
    await writeFile(outputPath, output, "utf8");
    console.log(`wrote ${page.out} (${output.length} bytes)`);
  }
}

// robots.txt and sitemap.xml come from the same registry, so a new page is
// listed for search engines without a second edit.
for (const [name, output] of [
  ["robots.txt", robots()],
  ["sitemap.xml", sitemap()],
]) {
  const outputPath = join(siteDir, "public", name);
  if (check) {
    const existing = await readFile(outputPath, "utf8").catch(() => null);
    if (existing !== output) {
      console.error(`stale: site/public/${name}`);
      stale += 1;
    }
  } else {
    await writeFile(outputPath, output, "utf8");
    console.log(`wrote public/${name} (${output.length} bytes)`);
  }
}

if (check) {
  if (stale > 0) {
    console.error(`\n${stale} generated file(s) are stale; run bun run docs.`);
    process.exit(1);
  }
  console.log("documentation pages and sitemap are current");
}
