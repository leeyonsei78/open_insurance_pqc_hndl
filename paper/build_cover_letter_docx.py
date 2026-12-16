"""Build `paper/CSI_COVER_LETTER_r1.docx` from `paper/CSI_COVER_LETTER_r1.md`.

The Markdown file stays the source. The letter is rendered as a plain business
letter: Times New Roman 11 pt, US Letter, 1 in margins, no Markdown symbols.

- the leading `#` heading (a file label, not part of the letter) is skipped;
- `**bold**`, `*italic*` and `` `code` `` spans become bold, italic and plain text;
- `1.` items become a numbered list;
- the closing lines after "Sincerely," are kept as separate lines.

Usage:
    python3 paper/build_cover_letter_docx.py [--src ...] [--out ...]
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from docx import Document
from docx.shared import Inches, Pt

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SRC = REPO_ROOT / "paper" / "CSI_COVER_LETTER_r1.md"
DEFAULT_OUT = REPO_ROOT / "paper" / "CSI_COVER_LETTER_r1.docx"

INLINE_RE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)")
ORDERED_RE = re.compile(r"^(\d+)\.\s+")


def _add_inline(paragraph, text: str) -> None:
    for part in INLINE_RE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            paragraph.add_run(part[2:-2]).bold = True
        elif part.startswith("`") and part.endswith("`"):
            paragraph.add_run(part[1:-1])
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            paragraph.add_run(part[1:-1]).italic = True
        else:
            paragraph.add_run(part)


def build(src: Path = DEFAULT_SRC, out: Path = DEFAULT_OUT) -> Path:
    doc = Document()
    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(8)
    for section in doc.sections:
        section.page_width, section.page_height = Inches(8.5), Inches(11)
        section.left_margin = section.right_margin = Inches(1)
        section.top_margin = section.bottom_margin = Inches(1)

    lines = src.read_text(encoding="utf-8").splitlines()
    in_signature = False
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = ORDERED_RE.match(line)
        if match:
            para = doc.add_paragraph(style="List Number")
            _add_inline(para, line[match.end():])
            continue
        para = doc.add_paragraph()
        _add_inline(para, line)
        if in_signature:
            para.paragraph_format.space_after = Pt(0)
        if line == "Sincerely,":
            in_signature = True
            para.paragraph_format.space_after = Pt(18)

    out.parent.mkdir(parents=True, exist_ok=True)
    doc.save(out)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", type=Path, default=DEFAULT_SRC)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    print(build(args.src, args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
