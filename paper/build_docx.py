"""Build the submission manuscript .docx from a Markdown draft.

The manuscript is a plain Markdown draft; this converter keeps the print
formatting agreed for the submission:

- Times New Roman 11 pt body, US Letter, 1 in margins; automatic page numbers
  in the footer (a Word `PAGE` field);
- `#` -> Title, `##` -> Heading 1, `###` -> Heading 2, `####` -> Heading 3;
- `-` bullets -> List Bullet, `1.` items -> List Number;
- pipe tables -> Table Grid, bold 9.5 pt header row, 9 pt body cells;
- inline `code` -> Consolas 9.5 pt (9 pt inside tables), `**bold**`, `*italic*`;
- `$...$` math is emitted verbatim, as in the draft.

Usage:
    python3 paper/build_docx.py [--src paper/draft_en_jnsm_r2.md] [--out paper/manuscript_JNSM_r2.docx]
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SRC = REPO_ROOT / "paper" / "draft_en_jnsm_r2.md"
DEFAULT_OUT = REPO_ROOT / "paper" / "manuscript_JNSM_r2.docx"

INLINE_RE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)")
ORDERED_RE = re.compile(r"^\d+\.\s+")


def _add_inline(paragraph, text: str, base_size: float | None = None) -> None:
    """Render `**bold**`, `*italic*` and `` `code` `` spans inside a paragraph."""

    for part in INLINE_RE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            run = paragraph.add_run(part[2:-2])
            run.bold = True
        elif part.startswith("`") and part.endswith("`"):
            run = paragraph.add_run(part[1:-1])
            run.font.name = "Consolas"
            run.font.size = Pt(9.5 if base_size is None else base_size)
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            run = paragraph.add_run(part[1:-1])
            run.italic = True
        else:
            paragraph.add_run(part)
        if base_size is not None and paragraph.runs:
            paragraph.runs[-1].font.size = Pt(base_size)


def _split_row(line: str) -> list[str]:
    cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
    return cells


def _add_page_number_footer(section) -> None:
    """Insert an automatic Word PAGE field in the section footer."""

    paragraph = section.footer.paragraphs[0]
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = paragraph.add_run()
    for tag, attrs, text in (
        ("w:fldChar", {"w:fldCharType": "begin"}, None),
        ("w:instrText", {"xml:space": "preserve"}, "PAGE"),
        ("w:fldChar", {"w:fldCharType": "separate"}, None),
        ("w:t", {}, "1"),
        ("w:fldChar", {"w:fldCharType": "end"}, None),
    ):
        element = OxmlElement(tag)
        for key, value in attrs.items():
            element.set(qn(key), value)
        if text is not None:
            element.text = text
        run._r.append(element)


def build(src: Path = DEFAULT_SRC, out: Path = DEFAULT_OUT) -> Path:
    lines = src.read_text(encoding="utf-8").split("\n")

    document = Document()
    normal = document.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(11)
    for section in document.sections:
        section.left_margin = section.right_margin = Cm(2.54)
        section.top_margin = section.bottom_margin = Cm(2.54)
        _add_page_number_footer(section)

    index = 0
    total = len(lines)
    while index < total:
        raw = lines[index]
        line = raw.rstrip()
        stripped = line.strip()

        if not stripped:
            index += 1
            continue

        if stripped.startswith("|"):
            block: list[str] = []
            while index < total and lines[index].strip().startswith("|"):
                block.append(lines[index].strip())
                index += 1
            rows = []
            for row_line in block:
                cells = _split_row(row_line)
                if all(re.fullmatch(r":?-{2,}:?", cell or "-") for cell in cells):
                    continue
                rows.append(cells)
            if not rows:
                continue
            width = max(len(row) for row in rows)
            table = document.add_table(rows=0, cols=width)
            table.style = "Table Grid"
            for row_idx, row in enumerate(rows):
                target = table.add_row().cells
                for col_idx in range(width):
                    value = row[col_idx] if col_idx < len(row) else ""
                    cell_paragraph = target[col_idx].paragraphs[0]
                    if row_idx == 0:
                        _add_inline(cell_paragraph, value, base_size=9.5)
                        for run in cell_paragraph.runs:
                            run.bold = True
                    else:
                        _add_inline(cell_paragraph, value, base_size=9.0)
            document.add_paragraph()
            continue

        if stripped.startswith("#"):
            level = len(stripped) - len(stripped.lstrip("#"))
            title = stripped[level:].strip()
            style = {1: "Title", 2: "Heading 1", 3: "Heading 2", 4: "Heading 3"}.get(level, "Heading 3")
            _add_inline(document.add_paragraph(style=style), title)
            index += 1
            continue

        if stripped.startswith("- "):
            item = [stripped[2:].strip()]
            index += 1
            while index < total:
                nxt = lines[index].strip()
                if not nxt or nxt.startswith(("- ", "#", "|")) or ORDERED_RE.match(nxt):
                    break
                item.append(nxt)
                index += 1
            _add_inline(document.add_paragraph(style="List Bullet"), " ".join(item))
            continue

        if ORDERED_RE.match(stripped):
            item = [ORDERED_RE.sub("", stripped).strip()]
            index += 1
            while index < total:
                nxt = lines[index].strip()
                if not nxt or nxt.startswith(("- ", "#", "|")) or ORDERED_RE.match(nxt):
                    break
                item.append(nxt)
                index += 1
            _add_inline(document.add_paragraph(style="List Number"), " ".join(item))
            continue

        paragraph_lines = [stripped]
        index += 1
        while index < total:
            nxt = lines[index].strip()
            if not nxt or nxt.startswith(("- ", "#", "|")) or ORDERED_RE.match(nxt):
                break
            paragraph_lines.append(nxt)
            index += 1
        _add_inline(document.add_paragraph(style="Normal"), " ".join(paragraph_lines))

    out.parent.mkdir(parents=True, exist_ok=True)
    document.save(out)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the manuscript .docx from the Markdown draft")
    parser.add_argument("--src", type=Path, default=DEFAULT_SRC)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    path = build(args.src, args.out)
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
