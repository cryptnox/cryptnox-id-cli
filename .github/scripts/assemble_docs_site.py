#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""
Assemble the versioned documentation site that docs.yml deploys to gh-pages.

    python .github/scripts/assemble_docs_site.py \\
        --prev gh-pages-prev --build docs/_build/html --out docs/_site \\
        --latest v1.3 --base-url https://docs.cryptnox.com/cryptnox-id-cli

The version being built becomes /<latest>/; earlier /v*/ trees are copied from
the previous gh-pages checkout. Every page of an earlier tree then:

* points its <link rel="canonical"> at the same page in the latest version, so
  search engines show the current text and not a frozen copy;
* shows an "older version" notice linking to that page.

A page the latest version no longer has is canonical to itself, and its notice
links to the latest index page. Nothing else in a page changes.

Both rewrites replace what an earlier run wrote, so a tree that was older
already is moved on to the new latest version, and running twice changes
nothing. The script also writes sitemap.xml at the site root, listing the
latest version only, and the root index.html redirecting to it.
"""

import argparse
import html
import re
import shutil
import sys
from html.parser import HTMLParser
from pathlib import Path

MOVED_TO = {
    "factory/pre-personalization-profiles.html": "piv/pre-personalization-profiles.html",
}

NOT_IN_SITEMAP = {"genindex.html", "search.html"}

NOTICE_START = "<!-- old-version-notice -->"
NOTICE_END = "<!-- /old-version-notice -->"
NOTICE_RE = re.compile(f"\n{re.escape(NOTICE_START)}.*?{re.escape(NOTICE_END)}\n", re.DOTALL)
VERSION_DIR_RE = re.compile(r"^v\d+\.\d+$")


def old_version_notice(version, latest, url, same_page=True):
    link = f'<a href="{html.escape(url)}">'
    if same_page:
        current = f": {link}read this page for the current version</a>."
    else:
        current = f", which no longer has this page: {link}read the current documentation</a>."
    return (
        f"\n{NOTICE_START}\n"
        '<div class="admonition warning" id="old-version-notice">\n'
        '<p class="admonition-title">Older version</p>\n'
        f"<p>You are reading the documentation for CLI version {html.escape(version)}. "
        f"The current version is {html.escape(latest)}{current}</p>\n"
        "</div>\n"
        f"{NOTICE_END}\n"
    )


class PageMarks(HTMLParser):
    """Where a page has its canonical links, the end of its head and its article body."""

    def __init__(self, text):
        super().__init__(convert_charrefs=False)
        self.text = text
        self.line_starts = [0] + [newline.end() for newline in re.finditer("\n", text)]
        self.canonicals = []
        self.head_end = None
        self.body_start = None
        self.feed(text)
        self.close()

    def offset_of(self, raw):
        line, column = self.getpos()
        start = self.line_starts[line - 1] + column
        # A parser that counts positions differently must stop the deploy, not shift the edits.
        if not self.text.startswith(raw, start):
            raise ValueError(f"line {line}: {raw!r} is not where the parser reports it")
        return start

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        raw = self.get_starttag_text()
        if tag == "link" and "canonical" in (attrs.get("rel") or "").lower().split():
            start = self.offset_of(raw)
            self.canonicals.append((start, start + len(raw)))
        elif tag == "div" and attrs.get("itemprop") == "articleBody" and self.body_start is None:
            self.body_start = self.offset_of(raw) + len(raw)

    def handle_endtag(self, tag):
        if tag == "head" and self.head_end is None:
            self.head_end = self.offset_of("</")


def rewrite_old_page(text, canonical_url, notice):
    """Return the page with one canonical link and the notice, and what found no place."""
    text = NOTICE_RE.sub("", text)
    marks = PageMarks(text)
    tag = f'<link rel="canonical" href="{html.escape(canonical_url)}" />'
    edits = [(start, end, "") for start, end in marks.canonicals[1:]]
    unplaced = []
    if marks.canonicals:
        edits.append((*marks.canonicals[0], tag))
    elif marks.head_end is not None:
        edits.append((marks.head_end, marks.head_end, f"    {tag}\n"))
    else:
        unplaced.append("canonical")
    if marks.body_start is not None:
        edits.append((marks.body_start, marks.body_start, notice))
    else:
        unplaced.append("notice")
    for start, end, new in sorted(edits, reverse=True):
        text = text[:start] + new + text[end:]
    return text, unplaced


def assemble(prev, build, out, latest, base_url):
    """Write the site to out; return the older versions, the sitemap URL count, notes, warnings."""
    base_url = base_url.rstrip("/")

    def url(version, rel):
        return f"{base_url}/{version}/{rel}"

    for source in (prev, build):
        ours, theirs = out.resolve(), source.resolve()
        if ours.is_relative_to(theirs) or theirs.is_relative_to(ours):
            raise SystemExit(f"refusing to delete {out}: it overlaps the input {source}")
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    older = []
    if prev.is_dir():
        for d in sorted(prev.iterdir()):
            if d.is_dir() and VERSION_DIR_RE.match(d.name) and d.name != latest:
                shutil.copytree(d, out / d.name)
                older.append(d.name)
    shutil.copytree(build, out / latest)

    latest_pages = {p.relative_to(out / latest).as_posix() for p in (out / latest).rglob("*.html")}

    notes, warnings = [], []
    for version in older:
        root = out / version
        unmatched, unplaced = [], {}
        for page in sorted(root.rglob("*.html")):
            rel = page.relative_to(root).as_posix()
            target = MOVED_TO.get(rel, rel)
            if target in latest_pages:
                canonical = url(latest, target)
                notice = old_version_notice(version, latest, canonical)
            else:
                unmatched.append(rel)
                canonical = url(version, rel)
                index = url(latest, "index.html")
                notice = old_version_notice(version, latest, index, same_page=False)
            # Bytes, not text mode: the rest of a published page must stay as it is.
            text = page.read_bytes().decode("utf-8")
            new, missing = rewrite_old_page(text, canonical, notice)
            for what in missing:
                unplaced.setdefault(what, []).append(rel)
            if new != text:
                page.write_bytes(new.encode("utf-8"))
        if unmatched:
            notes.append(
                f"{version}: not in {latest}, canonical to itself: " + ", ".join(unmatched)
            )
        for what, pages in sorted(unplaced.items()):
            warnings.append(f"{version}: no place for the {what}: " + ", ".join(pages))

    urls = sorted(url(latest, rel) for rel in latest_pages if rel not in NOT_IN_SITEMAP)
    sitemap = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    sitemap += [f"  <url><loc>{html.escape(u)}</loc></url>" for u in urls]
    sitemap.append("</urlset>")
    (out / "sitemap.xml").write_text("\n".join(sitemap) + "\n", encoding="utf-8")

    (out / "index.html").write_text(
        f'<link rel="canonical" href="{html.escape(url(latest, "index.html"))}">\n'
        f'<meta http-equiv="refresh" content="0; url=./{latest}/">\n',
        encoding="utf-8",
    )
    return older, len(urls), notes, warnings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--prev", type=Path, required=True, help="previous gh-pages checkout")
    parser.add_argument("--build", type=Path, required=True, help="Sphinx HTML output")
    parser.add_argument("--out", type=Path, required=True, help="site directory to write")
    parser.add_argument("--latest", required=True, help="version being built, e.g. v1.3")
    parser.add_argument("--base-url", required=True, help="published root of these docs")
    args = parser.parse_args(argv)
    if not VERSION_DIR_RE.match(args.latest):
        parser.error(f"--latest must look like vMAJ.MIN, got {args.latest!r}")
    older, count, notes, warnings = assemble(
        args.prev, args.build, args.out, args.latest, args.base_url
    )
    print(f"latest {args.latest}, older {', '.join(older) or 'none'}, sitemap {count} URLs")
    for note in notes:
        print(note)
    for warning in warnings:
        print("::warning::" + warning)
    return 0


if __name__ == "__main__":
    sys.exit(main())
