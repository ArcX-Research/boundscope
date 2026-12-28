"""Check local links in the project overview and guides without network access."""

from functools import cache
from pathlib import Path
import re
import unittest
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
GUIDES = ROOT / "docs"
INDEX = GUIDES / "README.md"


def prose(path):
    """Skip fenced examples, which can contain Markdown-like source text."""
    fence = None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if fence:
            if line.strip() == fence:
                fence = None
        elif match := re.match(r"^ {0,3}(~{3,}|`{3,})", line):
            fence = match[1]
        else:
            yield number, line


@cache
def anchors(path):
    """GitHub slugs for the ATX headings used in these guides."""
    names = set()
    for _, line in prose(path):
        if heading := re.match(r"^#{1,6}\s+(.+)$", line):
            base = re.sub(r"[^\w -]", "", heading[1].strip().lower()).replace(" ", "-")
            name = base
            suffix = 0
            while name in names:
                suffix += 1
                name = f"{base}-{suffix}"
            names.add(name)
    return names


def local_links(path):
    for number, line in prose(path):
        for href in re.findall(r"\[[^]]*\]\(([^)\s]+)\)", line):
            url = urlsplit(href)
            if url.scheme or url.netloc:
                continue
            target = path.parent / unquote(url.path) if url.path else path
            yield number, target.resolve(), unquote(url.fragment)


class Documentation(unittest.TestCase):
    def test_local_links_and_anchors(self):
        for source in [ROOT / "README.md", ROOT / "AGENTS.md", ROOT / "ROADMAP.md",
                       *sorted(GUIDES.glob("*.md"))]:
            for number, target, fragment in local_links(source):
                with self.subTest(source=str(source.relative_to(ROOT)), line=number):
                    self.assertTrue(target.is_relative_to(ROOT), "link leaves the repository")
                    self.assertTrue(target.exists(), f"missing {target.relative_to(ROOT)}")
                    if not fragment:
                        continue
                    if target.suffix == ".md":
                        self.assertIn(fragment, anchors(target))
                    else:
                        match = re.fullmatch(r"L([1-9]\d*)(?:-L([1-9]\d*))?", fragment)
                        self.assertIsNotNone(match, f"unexpected fragment #{fragment}")
                        start = int(match[1])
                        end = int(match[2] or start)
                        self.assertLessEqual(start, end)
                        self.assertLessEqual(end, len(target.read_bytes().splitlines()))

    def test_guide_index(self):
        linked = {target for _, target, _ in local_links(INDEX)}
        for guide in GUIDES.glob("*.md"):
            if guide != INDEX:
                self.assertIn(guide, linked, f"link {guide.name} from docs/README.md")


if __name__ == "__main__":
    unittest.main()
