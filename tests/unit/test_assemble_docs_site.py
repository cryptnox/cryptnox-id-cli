# SPDX-FileCopyrightText: 2026 Cryptnox SA
# SPDX-License-Identifier: LGPL-3.0-only OR LicenseRef-Commercial

"""The docs deploy rewrites the published older versions on every run.

No job runs that step before a merge, and a mistake in it lands on the public
site, so its rules are pinned here on a small site shaped like the theme's
output.
"""

import importlib.util
import runpy
import shlex
import types
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github" / "scripts" / "assemble_docs_site.py"
BASE = "https://docs.cryptnox.com/cryptnox-id-cli"
ELSEWHERE = "https://example.com/elsewhere.html"
LATEST = "v1.2"
PAGES = ["index.html", "piv/piv-commands.html", "genindex.html", "search.html"]
PROFILES = "pre-personalization-profiles.html"
CANONICAL = '<link rel="canonical" href="{href}" />'
ARTICLE_BODY = '<div itemprop="articleBody">'
PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <title>{rel}</title>
    {canonical}
<meta property="og:url" content="{url}" />
</head>
<body>
           {article_body}
  <section id="page"><h1>{rel} in {version}</h1></section>
           </div>
</body>
</html>
"""


@pytest.fixture(scope="module")
def script() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("assemble_docs_site", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _CanonicalLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "link" and "canonical" in (attrs.get("rel") or "").lower().split():
            self.hrefs.append(attrs.get("href"))


def _canonicals(path: Path) -> list[str]:
    """The canonical links a parser finds; a crawler that finds two follows neither."""
    links = _CanonicalLinks()
    links.feed(path.read_text(encoding="utf-8"))
    return links.hrefs


def _url(version: str, rel: str) -> str:
    return f"{BASE}/{version}/{rel}"


def _tree(root: Path, version: str, pages: list[str]) -> Path:
    for rel in pages:
        url = _url(version, rel)
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            PAGE.format(
                rel=rel,
                version=version,
                url=url,
                canonical=CANONICAL.format(href=url),
                article_body=ARTICLE_BODY,
            ),
            encoding="utf-8",
        )
    return root


def _files(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _replace(page: Path, old: str, new: str) -> None:
    text = page.read_text(encoding="utf-8")
    assert old in text
    page.write_text(text.replace(old, new), encoding="utf-8")


def _assemble(script, prev: Path, build: Path, tmp_path: Path, latest: str = LATEST):
    """Assemble into a fresh directory; return it with the notes and the warnings."""
    out = tmp_path / f"site-{latest}"
    _, _, notes, warnings = script.assemble(prev, build, out, latest, BASE)
    return out, notes, warnings


def _sitemap(site: Path) -> list[str]:
    root = ET.parse(site / "sitemap.xml").getroot()
    return [loc.text for loc in root.iter("{http://www.sitemaps.org/schemas/sitemap/0.9}loc")]


@pytest.fixture
def published(tmp_path):
    """gh-pages as the older deploys left it: two versions, every page canonical to itself."""
    prev = tmp_path / "gh-pages-prev"
    _tree(prev / "v1.0", "v1.0", [*PAGES, f"factory/{PROFILES}"])
    _tree(prev / "v1.1", "v1.1", [*PAGES, f"piv/{PROFILES}"])
    (prev / "v1.0" / "cryptnox-id-cli.pdf").write_bytes(b"%PDF-1.5 v1.0")
    return prev


@pytest.fixture
def build(tmp_path):
    return _tree(tmp_path / "html", LATEST, [*PAGES, f"piv/{PROFILES}"])


@pytest.fixture
def site(script, published, build, tmp_path):
    return _assemble(script, published, build, tmp_path)[0]


def test_older_pages_point_at_the_same_page_in_the_latest_version(site):
    for version in ("v1.0", "v1.1"):
        for rel in PAGES:
            assert _canonicals(site / version / rel) == [_url(LATEST, rel)]


def test_a_moved_page_points_at_its_new_path(site):
    old = site / "v1.0" / "factory" / PROFILES
    assert _canonicals(old) == [_url(LATEST, f"piv/{PROFILES}")]


def test_the_notice_is_the_themes_warning_box(script):
    target = _url(LATEST, "index.html")
    assert script.old_version_notice("v1.0", LATEST, target) == (
        "\n<!-- old-version-notice -->\n"
        '<div class="admonition warning" id="old-version-notice">\n'
        '<p class="admonition-title">Older version</p>\n'
        "<p>You are reading the documentation for CLI version v1.0. "
        f'The current version is v1.2: <a href="{target}">'
        "read this page for the current version</a>.</p>\n"
        "</div>\n"
        "<!-- /old-version-notice -->\n"
    )


def test_an_older_page_changes_in_its_canonical_and_its_notice_only(script, published, site):
    rel = "piv/piv-commands.html"
    target = _url(LATEST, rel)
    after = (site / "v1.0" / rel).read_text(encoding="utf-8")
    notice = script.old_version_notice("v1.0", LATEST, target)
    assert after.count(ARTICLE_BODY + notice) == 1
    restored = after.replace(notice, "", 1).replace(target, _url("v1.0", rel), 1)
    assert restored == (published / "v1.0" / rel).read_text(encoding="utf-8")
    assert (site / "v1.0" / "cryptnox-id-cli.pdf").read_bytes() == b"%PDF-1.5 v1.0"


def test_the_latest_version_is_published_as_built(build, site):
    assert _files(site / LATEST) == _files(build)


def test_a_second_run_changes_nothing(script, build, site, tmp_path):
    again, _, _ = _assemble(script, site, build, tmp_path / "again")
    assert _files(again) == _files(site)


def test_a_new_version_moves_the_previous_latest_along(script, site, tmp_path):
    newer = _tree(tmp_path / "html-next", "v1.3", PAGES)
    out, _, _ = _assemble(script, site, newer, tmp_path, latest="v1.3")
    for version in ("v1.0", "v1.1", "v1.2"):
        page = out / version / "index.html"
        text = page.read_text(encoding="utf-8")
        assert _canonicals(page) == [_url("v1.3", "index.html")]
        assert text.count('id="old-version-notice"') == 1
        assert f"CLI version {version}. The current version is v1.3" in text
    assert _canonicals(out / "v1.3" / "index.html") == [_url("v1.3", "index.html")]


def test_a_page_the_latest_version_dropped_is_canonical_to_itself(script, site, tmp_path):
    dropped = f"piv/{PROFILES}"
    newer = _tree(tmp_path / "html-next", "v1.3", PAGES)
    out, notes, warnings = _assemble(script, site, newer, tmp_path, latest="v1.3")
    index = _url("v1.3", "index.html")
    for version in ("v1.1", "v1.2"):
        page = out / version / dropped
        text = page.read_text(encoding="utf-8")
        assert _canonicals(page) == [_url(version, dropped)]
        assert text.count('id="old-version-notice"') == 1
        assert f'which no longer has this page: <a href="{index}">' in text
    assert notes == [
        f"v1.0: not in v1.3, canonical to itself: factory/{PROFILES}",
        f"v1.1: not in v1.3, canonical to itself: {dropped}",
        f"v1.2: not in v1.3, canonical to itself: {dropped}",
    ]
    assert warnings == []


def test_a_page_ends_up_with_one_canonical_link(script, published, build, tmp_path):
    twice, none = published / "v1.0" / "index.html", published / "v1.0" / "search.html"
    for page, wanted in ((twice, 2), (none, 0)):
        tag = "    " + CANONICAL.format(href=_url("v1.0", page.name)) + "\n"
        _replace(page, tag, tag * wanted)
        assert len(_canonicals(page)) == wanted
    out, _, _ = _assemble(script, published, build, tmp_path)
    for page in (twice, none):
        assert _canonicals(out / "v1.0" / page.name) == [_url(LATEST, page.name)]


@pytest.mark.parametrize(
    "markup",
    [
        "<link href='{own}' rel='canonical'>",
        "<LINK REL=canonical HREF={own}>",
        '<link rel="canonical nofollow" href="{own}" />',
        '<!-- <link rel="canonical" href="{other}" /> -->\n    ' + CANONICAL.format(href="{own}"),
        '<script>var tag = \'<link rel="canonical" href="{other}">\';</script>\n    '
        + CANONICAL.format(href="{own}"),
    ],
    ids=[
        "single quotes",
        "upper case, no quotes",
        "two rel values",
        "after a comment",
        "after a script",
    ],
)
def test_the_canonical_link_is_found_however_it_is_written(
    script, published, build, tmp_path, markup
):
    own = _url("v1.0", "index.html")
    written = markup.format(own=own, other=ELSEWHERE)
    _replace(published / "v1.0" / "index.html", CANONICAL.format(href=own), written)
    out, _, _ = _assemble(script, published, build, tmp_path)
    page = out / "v1.0" / "index.html"
    assert _canonicals(page) == [_url(LATEST, "index.html")]
    assert page.read_text(encoding="utf-8").count(ELSEWHERE) == written.count(ELSEWHERE)


def test_a_missing_canonical_link_goes_before_the_real_end_of_the_head(
    script, published, build, tmp_path
):
    own = "    " + CANONICAL.format(href=_url("v1.0", "index.html")) + "\n"
    decoys = "<!-- </head> -->\n<script>var end = '</head>';</script>\n"
    _replace(published / "v1.0" / "index.html", own, decoys)
    out, _, warnings = _assemble(script, published, build, tmp_path)
    text = (out / "v1.0" / "index.html").read_text(encoding="utf-8")
    added = "    " + CANONICAL.format(href=_url(LATEST, "index.html")) + "\n</head>\n<body>"
    assert _canonicals(out / "v1.0" / "index.html") == [_url(LATEST, "index.html")]
    assert decoys in text and added in text
    assert warnings == []


@pytest.mark.parametrize(
    "markup", ['<div class="body" itemprop="articleBody">', "<div itemprop='articleBody'>"]
)
def test_the_article_body_is_found_however_it_is_written(
    script, published, build, tmp_path, markup
):
    _replace(published / "v1.0" / "index.html", ARTICLE_BODY, markup)
    out, _, warnings = _assemble(script, published, build, tmp_path)
    notice = script.old_version_notice("v1.0", LATEST, _url(LATEST, "index.html"))
    assert markup + notice in (out / "v1.0" / "index.html").read_text(encoding="utf-8")
    assert warnings == []


def test_the_notice_goes_into_the_real_article_body(script, published, build, tmp_path):
    decoy = f"<!-- {ARTICLE_BODY} -->\n"
    _replace(published / "v1.0" / "index.html", "<body>\n", "<body>\n" + decoy)
    out, _, _ = _assemble(script, published, build, tmp_path)
    text = (out / "v1.0" / "index.html").read_text(encoding="utf-8")
    notice = script.old_version_notice("v1.0", LATEST, _url(LATEST, "index.html"))
    assert text.count(notice) == 1
    assert decoy + "           " + ARTICLE_BODY + notice in text


def test_line_endings_of_an_older_page_survive(script, published, build, tmp_path):
    page = published / "v1.0" / "index.html"
    crlf = page.read_bytes().replace(b"\n", b"\r\n")
    page.write_bytes(crlf)
    out, _, _ = _assemble(script, published, build, tmp_path)
    assert _canonicals(out / "v1.0" / "index.html") == [_url(LATEST, "index.html")]
    assert (out / "v1.0" / "index.html").read_bytes().count(b"\r\n") == crlf.count(b"\r\n")


def test_a_page_name_is_escaped_where_it_is_written(script, published, build, tmp_path):
    odd = "q&a.html"
    _tree(published / "v1.0", "v1.0", [odd])
    _tree(build, LATEST, [odd])
    out, _, _ = _assemble(script, published, build, tmp_path)
    assert _canonicals(out / "v1.0" / odd) == [_url(LATEST, odd)]
    assert (out / "v1.0" / odd).read_text(encoding="utf-8").count(_url(LATEST, "q&amp;a.html")) == 2
    assert _url(LATEST, odd) in _sitemap(out)


def test_a_page_with_no_place_for_an_edit_is_reported(script, published, build, tmp_path):
    _replace(published / "v1.0" / "index.html", ARTICLE_BODY, '<div role="main">')
    (published / "v1.0" / "search.html").write_text("<p>Search moved.</p>\n", encoding="utf-8")
    out, notes, warnings = _assemble(script, published, build, tmp_path)
    assert _canonicals(out / "v1.0" / "index.html") == [_url(LATEST, "index.html")]
    assert "old-version-notice" not in (out / "v1.0" / "index.html").read_text(encoding="utf-8")
    assert (out / "v1.0" / "search.html").read_text(encoding="utf-8") == "<p>Search moved.</p>\n"
    assert notes == []
    assert warnings == [
        "v1.0: no place for the canonical: search.html",
        "v1.0: no place for the notice: index.html, search.html",
    ]


def test_a_parser_that_loses_its_place_stops_the_run(
    script, published, build, tmp_path, monkeypatch
):
    monkeypatch.setattr(script.PageMarks, "getpos", lambda self: (1, 0))
    with pytest.raises(ValueError, match="not where the parser reports it"):
        _assemble(script, published, build, tmp_path)


def test_the_sitemap_lists_the_latest_version_only(site):
    assert _sitemap(site) == [
        _url(LATEST, "index.html"),
        _url(LATEST, "piv/piv-commands.html"),
        _url(LATEST, f"piv/{PROFILES}"),
    ]


def test_the_site_root_redirects_to_the_latest_version(site):
    root = (site / "index.html").read_text(encoding="utf-8")
    assert '<meta http-equiv="refresh" content="0; url=./v1.2/">' in root
    assert _canonicals(site / "index.html") == [_url(LATEST, "index.html")]


def test_the_first_deploy_has_no_older_versions(script, build, tmp_path):
    out = tmp_path / "site"
    first = script.assemble(tmp_path / "no-gh-pages-yet", build, out, LATEST, BASE)
    assert first == ([], 3, [], [])
    assert sorted(p.name for p in out.iterdir()) == ["index.html", "sitemap.xml", LATEST]


def test_out_is_refused_when_it_overlaps_an_input(script, published, build, tmp_path):
    for out in (published, build, tmp_path, published / "v1.0", build / "site"):
        with pytest.raises(SystemExit):
            script.assemble(published, build, out, LATEST, BASE)
    assert (published / "v1.0" / "index.html").is_file()
    assert (build / "index.html").is_file()


def test_the_run_prints_what_it_left_as_it_was(script, published, build, tmp_path, capsys):
    (build / "piv" / "piv-commands.html").unlink()
    _replace(published / "v1.0" / "index.html", ARTICLE_BODY, '<div role="main">')
    args = ["--prev", published, "--build", build, "--out", tmp_path / "site"]
    assert script.main([*map(str, args), "--latest", LATEST, "--base-url", BASE]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "latest v1.2, older v1.0, v1.1, sitemap 2 URLs",
        "v1.0: not in v1.2, canonical to itself: piv/piv-commands.html",
        "v1.1: not in v1.2, canonical to itself: piv/piv-commands.html",
        "::warning::v1.0: no place for the notice: index.html",
    ]


def test_latest_has_to_be_a_version_directory(script, published, build, tmp_path):
    out = tmp_path / "site"
    args = ["--prev", published, "--build", build, "--out", out, "--base-url", BASE]
    with pytest.raises(SystemExit):
        script.main([*map(str, args), "--latest", "main"])
    assert not out.exists()


def test_the_deploy_step_calls_the_script_with_arguments_it_takes(
    script, published, tmp_path, monkeypatch
):
    workflow = ROOT / ".github" / "workflows" / "docs.yml"
    jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
    steps = {step.get("name"): step for job in jobs.values() for step in job["steps"]}
    commands = steps["Assemble versioned site"]["run"].replace("\\\n", " ").splitlines()
    (command,) = [line for line in commands if SCRIPT.name in line]
    _, path, *args = shlex.split(command)
    assert ROOT / path == SCRIPT

    conf = runpy.run_path(str(ROOT / "docs" / "conf.py"))
    args = [conf["docs_version"] if arg == "$SLUG" else arg for arg in args]
    options = dict(zip(args[::2], args[1::2], strict=True))
    assert _url(options["--latest"], "") == conf["html_baseurl"]
    assert options["--base-url"] == BASE
    assert options["--out"] == steps["Deploy to GitHub Pages"]["with"]["publish_dir"]

    assert tmp_path / options["--prev"] == published
    _tree(tmp_path / options["--build"], options["--latest"], PAGES)
    monkeypatch.chdir(tmp_path)
    assert script.main(args) == 0
    assert (tmp_path / options["--out"] / options["--latest"] / "index.html").is_file()
