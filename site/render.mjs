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
import { marked } from "marked";
import { gfmHeadingId, getHeadingList } from "marked-gfm-heading-id";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const siteDir = fileURLToPath(new URL(".", import.meta.url));
const root = dirname(siteDir);
const siteUrl = "https://ironauth.freebuff.site";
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

const docs = [
  {
    key: "readme",
    source: "README.md",
    out: "readme.html",
    url: "/docs/readme",
    label: "Manual",
    small: "The complete surface",
    kicker: "Documentation · Manual · v0.2.2",
    title: "The manual",
    description:
      "The complete ironauth manual: install, quick start, service API, routes, config, store and mailer rules, sessions, CSRF, Google auth, account editing, TOTP, the security model and the release scope.",
  },
  {
    key: "tutorial",
    source: "TUTORIAL.md",
    out: "tutorial.html",
    url: "/docs/tutorial",
    label: "Tutorial",
    small: "A Go app in 15 minutes",
    kicker: "Documentation · Tutorial",
    title: "Add authentication to a Go app",
    description:
      "A hands-on tutorial: create a Go module, mount the ironauth handler, protect a page, reset a password, add TOTP and call the JSON API.",
  },
  {
    key: "guides",
    source: "GUIDES.md",
    out: "guides.html",
    url: "/docs/guides",
    label: "Guides",
    small: "Production",
    kicker: "Documentation · Production guides",
    title: "Production guides",
    description:
      "Production guidance for ironauth: a PostgreSQL store, atomic token consumption, mail delivery, reverse proxies, sessions, JSON clients, testing and the Devise mapping.",
  },
  {
    key: "porting",
    source: "PORTING.md",
    out: "porting.html",
    url: "/docs/porting",
    label: "Creation record",
    small: "How it was made",
    kicker: "Documentation · Creation record",
    title: "How the Go port was made",
    description:
      "The creation record: the Rust modules the Go package came from, the mapping, the invariants kept, the deliberate differences and the test strategy.",
  },
  {
    key: "rust",
    source: "RUST.md",
    out: "rust.html",
    url: "/docs/rust",
    label: "Rust port",
    small: "The original",
    kicker: "Documentation · Rust port",
    title: "The Rust port",
    description:
      "Where iron::auth lives, the modules it owns, why it stays inside the iron framework and how it maps to the Go package.",
  },
  {
    key: "parity",
    source: "PARITY.md",
    out: "parity.html",
    url: "/docs/parity",
    label: "Parity",
    small: "The Rust and Go contract",
    kicker: "Documentation · Parity · v0.2.2",
    title: "The parity contract",
    description:
      "The canonical route, JSON, throttle and header contract shared by the Rust and Go ports, and the differences that remain.",
  },
  {
    key: "performance",
    source: "PERFORMANCE.md",
    out: "performance.html",
    url: "/docs/performance",
    label: "Performance",
    small: "Measured, not asserted",
    kicker: "Documentation · Performance · v0.2.2",
    title: "Performance",
    description:
      "Reproducible Argon2id, session and token measurements for ironauth, with the method and the limits.",
  },
  {
    key: "decisions",
    source: "DECISIONS.md",
    out: "decisions.html",
    url: "/docs/decisions",
    label: "Decisions",
    small: "The decision log",
    kicker: "Documentation · Decisions · v0.2.2",
    title: "Decisions",
    description:
      "The decision log: what was chosen, what was rejected and why, including passkeys, WebAuthn and the provider table.",
  },
  {
    key: "blog",
    source: "BLOG.md",
    out: "blog.html",
    url: "/docs/blog",
    label: "Blog",
    small: "The story",
    kicker: "Documentation · Blog",
    title: "Devise without Ruby",
    description:
      "Why the Devise-shaped auth surface was ported to Go, the decisions worth keeping, and what the package refuses to do.",
  },
  {
    key: "google",
    source: "GOOGLE_SETUP.md",
    out: "google.html",
    url: "/docs/google",
    label: "Google setup",
    small: "Free, optional",
    kicker: "Documentation · Google setup",
    title: "Google one-click setup",
    description:
      "A free, console-by-console brief for enabling optional Google one-click auth, with the exact redirect URIs and a verification checklist.",
  },
  {
    key: "changelog",
    source: "CHANGELOG.md",
    out: "changelog.html",
    url: "/docs/changelog",
    label: "Changelog",
    small: "v0.2.2",
    kicker: "Documentation · Changelog",
    title: "Changelog",
    description:
      "The release history of ironauth, starting with the standalone releases.",
  },
  {
    key: "security",
    source: "SECURITY.md",
    out: "security.html",
    url: "/docs/security",
    label: "Security",
    small: "Report a problem",
    kicker: "Documentation · Security policy",
    title: "Security policy",
    description:
      "How to report a vulnerability in ironauth, what is in scope, and the production settings most often wrong.",
  },
  {
    key: "license",
    source: "LICENSE",
    out: "license.html",
    url: "/docs/license",
    label: "License",
    small: "MIT",
    kicker: "Documentation · License",
    title: "MIT license",
    description: "The MIT license that covers ironauth and its documentation.",
    plainText: true,
  },
];

const docUrls = Object.fromEntries(
  docs.map((doc) => [doc.source.split("/").pop(), doc.url]),
);

const rewriteLinks = (markdown) =>
  markdown.replace(
    /\]\(((?:\.\/)?(?:README|TUTORIAL|GUIDES|PORTING|RUST|PARITY|PERFORMANCE|DECISIONS|BLOG|GOOGLE_SETUP|CHANGELOG|SECURITY)\.md|LICENSE)(#[^)]*)?\)/g,
    (_match, file, anchor = "") => {
      const base = file.replace(/^\.\//, "");
      const url = docUrls[base];
      return url ? `](${url}${anchor})` : `](${file}${anchor})`;
    },
  );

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
        <p class="doc-source"><a href="https://github.com/Bindles/ironauth/blob/main/${page.source}">Edit this page on GitHub</a></p>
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
    const markdown = rewriteLinks(source);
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

if (check) {
  if (stale > 0) {
    console.error(`\n${stale} documentation page(s) are stale; run bun run docs.`);
    process.exit(1);
  }
  console.log("documentation pages are current");
}
