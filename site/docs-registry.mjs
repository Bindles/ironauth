// The one registry for the ironauth documentation site.
//
// A page is one entry in `pages`. The renderer, the sidebar, the pager, the
// Markdown link rewrites and the link crawler all read this list. To add a
// page, add one entry here and run `bun run docs`.
//
//   cd site
//   bun run docs        # write site/public/docs
//   bun run check:docs  # fail when the committed HTML is stale
//   bun run check:links # crawl the published site
export const siteUrl = "https://ironauth.freebuff.site";
export const repoUrl = "https://github.com/Bindles/ironauth";
export const repoBranch = "main";

const pages = [
  {
    source: "README.md",
    url: "/docs/readme",
    label: "Manual",
    small: "The complete surface",
    kicker: "Documentation · Manual · v0.2.2",
    title: "The manual",
    description:
      "The complete ironauth manual: install, quick start, service API, routes, config, store and mailer rules, sessions, CSRF, Google auth, account editing, TOTP, the security model and the release scope.",
  },
  {
    source: "TUTORIAL.md",
    url: "/docs/tutorial",
    label: "Tutorial",
    small: "A Go app in 15 minutes",
    kicker: "Documentation · Tutorial",
    title: "Add authentication to a Go app",
    description:
      "A hands-on tutorial: create a Go module, mount the ironauth handler, protect a page, reset a password, add TOTP and call the JSON API.",
  },
  {
    source: "GUIDES.md",
    url: "/docs/guides",
    label: "Guides",
    small: "Production",
    kicker: "Documentation · Production guides",
    title: "Production guides",
    description:
      "Production guidance for ironauth: a PostgreSQL store, atomic token consumption, mail delivery, reverse proxies, sessions, JSON clients, testing and the Devise mapping.",
  },
  {
    source: "PORTING.md",
    url: "/docs/porting",
    label: "Creation record",
    small: "How it was made",
    kicker: "Documentation · Creation record",
    title: "How the Go port was made",
    description:
      "The creation record: the Rust modules the Go package came from, the mapping, the invariants kept, the deliberate differences and the test strategy.",
  },
  {
    source: "RUST.md",
    url: "/docs/rust",
    label: "Rust port",
    small: "The original",
    kicker: "Documentation · Rust port",
    title: "The Rust port",
    description:
      "Where iron::auth lives, the modules it owns, why it stays inside the iron framework and how it maps to the Go package.",
  },
  {
    source: "PARITY.md",
    url: "/docs/parity",
    label: "Parity",
    small: "The Rust and Go contract",
    kicker: "Documentation · Parity · v0.2.2",
    title: "The parity contract",
    description:
      "The canonical route, JSON, throttle and header contract shared by the Rust and Go ports, and the differences that remain.",
  },
  {
    source: "PERFORMANCE.md",
    url: "/docs/performance",
    label: "Performance",
    small: "Measured, not asserted",
    kicker: "Documentation · Performance · v0.2.2",
    title: "Performance",
    description:
      "Reproducible Argon2id, session and token measurements for ironauth, with the method and the limits.",
  },
  {
    source: "DECISIONS.md",
    url: "/docs/decisions",
    label: "Decisions",
    small: "The decision log",
    kicker: "Documentation · Decisions · v0.2.2",
    title: "Decisions",
    description:
      "The decision log: what was chosen, what was rejected and why, including passkeys, WebAuthn and the provider table.",
  },
  {
    source: "BLOG.md",
    url: "/docs/blog",
    label: "Blog",
    small: "The story",
    kicker: "Documentation · Blog",
    title: "Devise without Ruby",
    description:
      "Why the Devise-shaped auth surface was ported to Go, the decisions worth keeping, and what the package refuses to do.",
  },
  {
    source: "GOOGLE_SETUP.md",
    url: "/docs/google",
    label: "Google setup",
    small: "Free, optional",
    kicker: "Documentation · Google setup",
    title: "Google one-click setup",
    description:
      "A free, console-by-console brief for enabling optional Google one-click auth, with the exact redirect URIs and a verification checklist.",
  },
  {
    source: "CHANGELOG.md",
    url: "/docs/changelog",
    label: "Changelog",
    small: "v0.2.2",
    kicker: "Documentation · Changelog",
    title: "Changelog",
    description:
      "The release history of ironauth, starting with the standalone releases.",
  },
  {
    source: "SECURITY.md",
    url: "/docs/security",
    label: "Security",
    small: "Report a problem",
    kicker: "Documentation · Security policy",
    title: "Security policy",
    description:
      "How to report a vulnerability in ironauth, what is in scope, and the production settings most often wrong.",
  },
  {
    source: "LICENSE",
    url: "/docs/license",
    label: "License",
    small: "MIT",
    kicker: "Documentation · License",
    title: "MIT license",
    description: "The MIT license that covers ironauth and its documentation.",
    plainText: true,
  },
];

// Two pages that share a URL or a source would silently replace each other, so
// refuse to load instead of writing one page twice.
function validate(list) {
  const urls = new Set();
  const sources = new Set();
  for (const page of list) {
    for (const field of [
      "source",
      "url",
      "label",
      "small",
      "kicker",
      "title",
      "description",
    ]) {
      if (!page[field]) {
        throw new Error(`page is missing ${field}: ${JSON.stringify(page)}`);
      }
    }
    if (!/^\/docs\/[a-z0-9-]+$/.test(page.url)) {
      throw new Error(`page url must look like /docs/name: ${page.url}`);
    }
    if (urls.has(page.url)) throw new Error(`duplicate page url: ${page.url}`);
    if (sources.has(page.source)) {
      throw new Error(`duplicate page source: ${page.source}`);
    }
    urls.add(page.url);
    sources.add(page.source);
  }
}

validate(pages);

// The key drives the sidebar and the pager; `out` is the file to write. Both
// follow from the URL, so a page cannot drift from its own address.
export const docs = pages.map((page) => {
  const key = page.url.slice(page.url.lastIndexOf("/") + 1);
  return { ...page, key, out: `${key}.html` };
});

// Every page is crawled, so a page that renders but is unreachable still
// fails the link check.
export const crawlStarts = docs.map((doc) => doc.url);

// Public pages that are not built from a Markdown source. The home page is
// the only one today.
const staticPaths = [];

// Every public page, in reading order, for search engines. The home page and
// the manual come first, then the static pages.
export const sitemapPaths = [
  "/",
  ...docs.map((doc) => doc.url),
  ...staticPaths,
];

export const sitemap = () =>
  [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ...sitemapPaths.map((path) => `  <url><loc>${siteUrl}${path}</loc></url>`),
    "</urlset>",
    "",
  ].join("\n");

export const robots = () =>
  [
    "User-agent: *",
    "Allow: /",
    "",
    `Sitemap: ${siteUrl}/sitemap.xml`,
    "",
  ].join("\n");

const bySource = new Map(docs.map((doc) => [doc.source, doc]));

// Resolve `target` as if the link sat in the folder of the page source, and
// stop at the repository root.
const resolveSource = (from, target) => {
  const dir = from.includes("/") ? from.slice(0, from.lastIndexOf("/") + 1) : "";
  const parts = `${dir}${target}`.split("/");
  const out = [];
  for (const part of parts) {
    if (!part || part === ".") continue;
    if (part === "..") {
      out.pop();
      continue;
    }
    out.push(part);
  }
  return out.join("/");
};

const isAbsolute = (href) => /^(?:[a-z][a-z0-9+.-]*:|\/\/|#|\/)/i.test(href);

// Point every repository-relative Markdown link at its site page. A link to a
// page becomes that page's URL.
export const rewriteLinks = (markdown, page) =>
  markdown.replace(/\[([^\]]+)\]\(([^()\s]+)\)/g, (match, text, href, offset, whole) => {
    // An image is not a link; leave its source alone.
    if (whole[offset - 1] === "!") return match;

    if (isAbsolute(href)) return match;

    const hashAt = href.indexOf("#");
    const target = hashAt === -1 ? href : href.slice(0, hashAt);
    const anchor = hashAt === -1 ? "" : href.slice(hashAt);
    const path = target.replace(/^\.\//, "");

    const doc = bySource.get(resolveSource(page.source, path));
    return doc ? `[${text}](${doc.url}${anchor})` : match;
  });
