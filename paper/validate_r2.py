"""Consistency checks for paper/draft_en_jnsm_r2.md and manuscript_JNSM_r2.docx.

Checks:
1.  Abstract <= 250 words; 6 keywords.
2.  Table captions and in-text Table references: numbering, first-mention
    order, and every table cited at least once outside its caption.
3.  Figure references: none (no numbered figures in the manuscript).
4.  Section / Appendix cross-references point to headings that exist.
5.  Reference list numbering: [1..N], first-citation order, every entry cited,
    no uncited or duplicate entry, and every entry carries a DOI or URL.
6.  Forbidden legacy strings (old journal names, internal filenames,
    over-claim wording) in the r2 draft, r2 docx XML, cover letter, README and
    code.
7.  Numeric-token comparison against r1: unchanged blocks must carry the exact
    same numeric tokens; changed blocks are listed for review.
8.  Key abbreviations are defined at (or before) first prose use.

Usage: python3 paper/validate_r2.py
Exit status is 0 only when every check passes.
"""

from __future__ import annotations

import difflib
import re
import sys
import zipfile
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
# r1 was removed from the working tree (it carried earlier-journal filenames);
# it is still in git history at this commit and is read from there for the
# numeric regression check.
R1 = REPO / "paper" / "draft_en_jnsm_r1.md"
R1_COMMIT = "572ed9f"
R2 = REPO / "paper" / "draft_en_jnsm_r2.md"
DOCX = REPO / "paper" / "manuscript_JNSM_r2.docx"
COVER = REPO / "paper" / "JNSM_COVER_LETTER_r2.md"

results: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, bool(ok), detail))


def split_refs(text: str) -> tuple[str, str]:
    marker = "\n## References\n"
    assert marker in text
    return text.split(marker, 1)


def normalize_for_block_compare(text: str) -> str:
    t = re.sub(r"\[\d+\](?:\s*(?:,|–)\s*\[\d+\])*", "[CITE]", text)
    t = re.sub(r"Table \d+", "Table #", t)
    t = re.sub(r"Sections? [0-9A-Z][\w.]*", "Section #", t)
    t = re.sub(r"Appendix [A-Z]\.?\d*", "Appendix #", t)
    return t


def main() -> int:
    text = R2.read_text(encoding="utf-8")
    body, refs = split_refs(text)
    if R1.exists():
        r1_text = R1.read_text(encoding="utf-8")
    else:
        import subprocess
        r1_text = subprocess.run(
            ["git", "-C", str(REPO), "show", f"{R1_COMMIT}:paper/draft_en_jnsm_r1.md"],
            capture_output=True, text=True, check=True).stdout
    r1_body, _ = split_refs(r1_text)

    # ---------------------------------------------------------------- 1 abstract/keywords
    abstract = body.split("## Abstract", 1)[1].split("**Keywords:**", 1)[0].strip()
    abstract_words = len(abstract.split())
    record("abstract <= 250 words", abstract_words <= 250, f"{abstract_words} words")
    kw_line = body.split("**Keywords:**", 1)[1].splitlines()[0].strip()
    keywords = [k.strip() for k in kw_line.split(";") if k.strip()]
    record("6 keywords", len(keywords) == 6, f"{len(keywords)}: {keywords}")
    after_abstract = body.split("**Keywords:**", 1)[1]
    abs_nums = set(re.findall(r"\d+(?:[.,]\d+)*", abstract))
    abs_missing = sorted(n for n in abs_nums if n not in after_abstract)
    record("abstract numbers appear in body", not abs_missing, f"missing={abs_missing}")

    # ---------------------------------------------------------------- 2 tables
    captions = [(m.start(), int(m.group(1))) for m in re.finditer(r"^\*\*Table (\d+)\.\*\*", body, flags=re.M)]
    cap_nums = [n for _, n in captions]
    record("table captions sequential 1..N", cap_nums == list(range(1, len(cap_nums) + 1)), f"{cap_nums[0]}..{cap_nums[-1]} ({len(cap_nums)})")
    first_seen: list[int] = []
    for m in re.finditer(r"Table (\d+)", body):
        n = int(m.group(1))
        if n not in first_seen:
            first_seen.append(n)
    record("table first-mention order = caption order", first_seen == cap_nums, f"first-seen={first_seen[:10]}...")
    non_caption_lines = [ln for ln in body.splitlines() if not ln.startswith("**Table ")]
    non_caption = "\n".join(non_caption_lines)
    uncited = [n for n in cap_nums if not re.search(rf"Table {n}\b", non_caption)]
    record("every table cited in text outside caption", not uncited, f"uncited={uncited}")

    # ---------------------------------------------------------------- 3 figures
    fig_refs = re.findall(r"(?:Figure|Fig\.)\s*\d+", body)
    record("no dangling Figure references", not fig_refs, f"found={fig_refs}" if fig_refs else "no numbered figures")

    # ---------------------------------------------------------------- 4 section references
    targets: set[str] = set()
    for ln in body.splitlines():
        m = re.match(r"^#{2,4}\s+(?:(\d+(?:\.\d+)*)|([A-Z]\.\d+))", ln)
        if m:
            targets.add(m.group(1) or m.group(2))
    targets.update({"A", "B"})
    missing: list[str] = []
    refs_found: set[str] = set()
    for m in re.finditer(r"Sections? ([0-9A-Z][\w.]*)", body):
        token = m.group(1).rstrip(".,;:")
        if "–" in token:
            a, b = token.split("–", 1)
            refs_found.update({a, b})
        else:
            refs_found.add(token)
    # ranges written as "Sections 4.6 and 4.8" etc.: capture second number after and
    for m in re.finditer(r"Sections? [\d.]+(?:–[\d.]+)?(?: and [\d.]+)?", body):
        for num in re.findall(r"\d+(?:\.\d+)*", m.group(0)):
            refs_found.add(num)
    for t in sorted(refs_found):
        if t not in targets:
            missing.append(t)
    record("all Section references resolve", not missing, f"missing={missing}; checked={len(refs_found)}")
    app_missing: list[str] = []
    app_found: set[str] = set()
    for m in re.finditer(r"Appendix ([A-Z](?:\.\d+)?)", body):
        app_found.add(m.group(1))
        if m.group(1) not in targets:
            app_missing.append(m.group(1))
    record("all Appendix references resolve", not app_missing, f"refs={sorted(app_found)} missing={app_missing}")

    # ---------------------------------------------------------------- 5 references
    entries = re.findall(r"^\[(\d+)\]\s+(.*)$", refs, flags=re.M)
    nums = [int(n) for n, _ in entries]
    record("reference entries numbered sequentially", nums == list(range(1, len(nums) + 1)), f"1..{len(nums)}")
    entry_text = {int(n): t for n, t in entries}
    record("no duplicate reference entries", len(set(t.lower() for t in entry_text.values())) == len(entry_text), f"{len(entry_text)} entries")
    no_link = [n for n, t in entry_text.items() if "https://" not in t and "http://" not in t]
    record("every reference carries DOI/URL", not no_link, f"missing={no_link}")

    CITE_SEQ = re.compile(r"\[\d+\](?:\s*(?:,|–)\s*\[\d+\])*")
    TOKEN = re.compile(r"\[(\d+)\]")

    def expand(group: str) -> list[int]:
        pieces = [p for p in re.split(r"(\[\d+\]|–|,)", group) if p and p not in ("–", ",") and not p.startswith(",")]
        out: list[int] = []
        prev = None
        conn = None
        for p in re.split(r"(\[\d+\]|–|,)", group):
            p = p.strip()
            if not p:
                continue
            if p in ("–", ","):
                conn = p
                continue
            if p.startswith("["):
                n = int(p[1:-1])
                if prev is not None and conn == "–":
                    out.extend(range(prev + 1, n + 1))
                else:
                    out.append(n)
                prev, conn = n, None
        return out

    first_order: list[int] = []
    cited_set: set[int] = set()
    for m in CITE_SEQ.finditer(body):
        for n in expand(m.group(0)):
            cited_set.add(n)
            if n not in first_order:
                first_order.append(n)
    record("citation set == reference set (1..N)", cited_set == set(nums), f"cited={len(cited_set)} refs={len(nums)} diff={sorted(cited_set ^ set(nums))}")
    record("first-citation order is 1..N", first_order == list(range(1, len(nums) + 1)), f"first 12={first_order[:12]}")
    uncited_refs = sorted(set(nums) - cited_set)
    record("no uncited reference entries", not uncited_refs, f"uncited={uncited_refs}")
    # reference note after the list also uses mapped numbers
    note = refs.split("\n\n")[-1]
    if "[" in note:
        note_nums = {n for m in CITE_SEQ.finditer(note) for n in expand(m.group(0))}
        record("reference note citations valid", note_nums <= set(nums), f"{sorted(note_nums)}")

    # ---------------------------------------------------------------- 6 forbidden strings
    forbidden_ci = ["jnca", "jisa", "computer standards", "journal of information security",
                    "revision experiment", "non-obvious", "resubmission", "re-submission",
                    "withdrawn", "desk reject", "previous submission", "prior submission"]
    forbidden_exact = ["CSI", "JNCA", "JISA", "withdraw", "resubmit"]
    def scan(text_: str, label: str, docx_xml: bool = False) -> list[str]:
        hits = []
        low = text_.lower()
        for s in forbidden_ci:
            if s in low:
                hits.append(f"{s}({low.count(s)})")
        for s in forbidden_exact:
            if docx_xml:
                if s in text_:
                    hits.append(f"{s}({text_.count(s)})")
            else:
                if re.search(r"(?<![A-Za-z])" + re.escape(s) + r"(?![A-Za-z])", text_):
                    hits.append(f"{s}")
        return hits

    draft_hits = scan(text, "body")
    record("r2 draft (body+refs): legacy/over-claim terms 0", not draft_hits, f"{draft_hits}")
    with zipfile.ZipFile(DOCX) as z:
        doc_xml = z.read("word/document.xml").decode("utf-8")
        footers = "".join(z.read(n).decode("utf-8") for n in z.namelist() if n.startswith("word/footer"))
        core = z.read("docProps/core.xml").decode("utf-8") if "docProps/core.xml" in z.namelist() else ""
    docx_hits = scan(doc_xml, "docx") + scan(core, "core", docx_xml=True)
    record("r2 docx XML: legacy/over-claim terms 0", not docx_hits, f"{docx_hits}")
    cover_text = COVER.read_text(encoding="utf-8")
    cover_hits = scan(cover_text, "cover")
    record("r2 cover letter md: legacy/over-claim terms 0", not cover_hits, f"{cover_hits}")
    with zipfile.ZipFile(REPO / "paper" / "JNSM_COVER_LETTER_r2.docx") as zc:
        cover_xml = zc.read("word/document.xml").decode("utf-8")
    cover_docx_hits = scan(cover_xml, "cover_docx", docx_xml=True)
    record("r2 cover letter docx XML: legacy/over-claim terms 0", not cover_docx_hits, f"{cover_docx_hits}")
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    readme_hits = scan(readme, "readme")
    record("README: legacy terms 0", not readme_hits, f"{readme_hits}")
    code_hits: dict[str, list[str]] = {}
    for path in list((REPO / "simulator").glob("*.py")) + list((REPO / "crypto").glob("*.py")) + list((REPO / "tests").glob("*.py")) + [REPO / "paper" / "build_docx.py", REPO / "paper" / "build_cover_letter_docx.py", REPO / "paper" / "validate_r2.py"]:
        h = scan(path.read_text(encoding="utf-8", errors="ignore"), path.name)
        # the validator's own forbidden-term list is not a hit
        if path.name == "validate_r2.py":
            continue
        if h:
            code_hits[path.name] = h
    record("code files: legacy terms 0", not code_hits, f"{code_hits}")

    # ---------------------------------------------------------------- 7 numeric comparison vs r1
    def numeric_tokens(s: str) -> list[str]:
        return re.findall(r"\d+(?:[.,]\d+)*(?:×10[⁻⁰¹²³⁴⁵⁶⁷⁸⁹]+)?", s)

    def blocks(t: str) -> list[str]:
        return [b.strip() for b in re.split(r"\n\s*\n", t) if b.strip()]

    def strip_numbers_for_block_key(b: str) -> str:
        n = normalize_for_block_compare(b)
        return re.sub(r"\s+", " ", n)

    # table rows comparison (excluding the new Table 5 block); citations are
    # normalized because reference numbers were renumbered
    def table_rows(t: str) -> list[str]:
        t = re.sub(
            r"\*\*Table 5\.\*\* Counterfactual.*?\n\n(?=The 83%)",
            "",
            t,
            flags=re.S,
        )
        # the one new Table 1 row is the only added row outside Table 5
        t = t.replace(
            "| Network and service management precedents [14]–[18] | – | – | – | – | – | – |\n",
            "",
        )
        out = []
        for ln in t.splitlines():
            if ln.strip().startswith("|"):
                out.append(normalize_for_block_compare(ln.strip()))
        return out

    r1_rows = Counter(table_rows(r1_body))
    r2_rows = Counter(table_rows(body))
    record("all r1 table rows kept (numeric content identical)", r1_rows == r2_rows, f"r1 rows={sum(r1_rows.values())}, r2 rows={sum(r2_rows.values())}, diff={list((r1_rows - r2_rows).items())[:3]}")

    # block-level comparison after citation/table/section normalization
    b1 = blocks(r1_body)
    b2 = blocks(body)
    k1 = [strip_numbers_for_block_key(b) for b in b1]
    k2 = [strip_numbers_for_block_key(b) for b in b2]
    sm = difflib.SequenceMatcher(a=k1, b=k2, autojunk=False)
    unchanged_pairs = []
    changed_blocks = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            unchanged_pairs.extend(zip(b1[i1:i2], b2[j1:j2]))
        else:
            changed_blocks.extend(b2[j1:j2])
    mismatched_numeric = []
    for old, new in unchanged_pairs:
        no, nn = strip_numbers_for_block_key(old), strip_numbers_for_block_key(new)
        if numeric_tokens(no) != numeric_tokens(nn):
            mismatched_numeric.append((old[:60], new[:60]))
    record("unchanged blocks: identical numeric tokens", not mismatched_numeric, f"compared {len(unchanged_pairs)} unchanged blocks; mismatches={len(mismatched_numeric)}")
    # numeric token diff over changed blocks only (for review), citations normalized
    old_changed_nums = Counter()
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            for b in b1[i1:i2]:
                old_changed_nums.update(numeric_tokens(strip_numbers_for_block_key(b)))
    new_changed_nums = Counter()
    for b in changed_blocks:
        new_changed_nums.update(numeric_tokens(strip_numbers_for_block_key(b)))
    added = new_changed_nums - old_changed_nums
    removed = old_changed_nums - new_changed_nums

    # ---------------------------------------------------------------- 8 abbreviations
    prose = body.split("## 1. Introduction", 1)[1]
    abbrev_defs = {
        "HNDL": r"harvest-now-decrypt-later \(HNDL\)",
        "DEK": r"data-encryption keys \(DEKs\)",
        "KMS": r"key management service \(KMS\)",
        "FIFO": r"first-in-first-out \(FIFO\)",
        "EDF": r"earliest-expiry-first \(EDF\)",
        "WSPT": r"weighted shortest-processing-time\s+\(WSPT\)",
        "ML-KEM": r"Module-Lattice-Based Key-Encapsulation Mechanism \(ML-KEM-768, FIPS 203\)",
        "KEM": r"key-encapsulation\s+mechanism \(KEM\)",
        "AWS": r"Amazon Web Services \(AWS\)",
        "EVM": r"Ethereum Virtual Machine \(EVM\)",
        "QPS": r"queries per second \(QPS\)",
        "RTT": r"round-trip time \(RTT\)",
        "PQC": r"post-quantum cryptography \(PQC\)",
        "HSM": r"hardware security module \(HSM\)",
        "EDPB": r"European Data Protection\s+Board \(EDPB\)",
        "GDPR": r"General Data Protection Regulation\s+\(GDPR\)",
        "BIS": r"Bank for International Settlements \(BIS\)",
    }
    abbr_fail = []
    full_text = body  # includes abstract and title
    for abbr, pattern in abbrev_defs.items():
        m_def = re.search(pattern, full_text)
        if not m_def:
            abbr_fail.append(f"{abbr}: no definition")
            continue
        # first occurrence of the abbreviation must be part of / at the definition
        # (except KMS/ML-KEM, which also occur in the paper title before the abstract)
        title_end = full_text.index("\n")
        after_title = full_text[title_end:]
        m_first = re.search(r"(?<![A-Za-z0-9-])" + re.escape(abbr) + r"(?![A-Za-z0-9])", after_title)
        if m_first is None:
            abbr_fail.append(f"{abbr}: not used")
            continue
        if m_first.start() + title_end < m_def.start():
            abbr_fail.append(f"{abbr}: used before definition")
    record("key abbreviations defined at first prose use", not abbr_fail, f"failures={abbr_fail}")

    # ---------------------------------------------------------------- 9 docx checks
    try:
        from docx import Document

        doc = Document(str(DOCX))
        paras = [p.text for p in doc.paragraphs]
        docx_text = "\n".join(paras)
        docx_abs = docx_text.split("Abstract", 1)[1].split("Keywords:", 1)[0].strip()
        record("docx abstract <= 250 words", len(docx_abs.split()) <= 250, f"{len(docx_abs.split())} words")
        record("docx has page-number field (PAGE)", "PAGE" in footers, f"footer field chars={len(footers)}")
        record("docx 'Corresponding author' present", "Corresponding author" in docx_text)
        record("docx 'Statements and Declarations' heading", any(p.strip() == "Statements and Declarations" for p in paras))
        record("docx table count == md table count", len(doc.tables) == len(cap_nums), f"docx={len(doc.tables)} md={len(cap_nums)}")
        required_phrases = [
            "mostly an exclusion effect",
            "tag `jnsm-v2`" if "tag `jnsm-v2`" in docx_text else "tag jnsm-v2",
            "is not under consideration elsewhere",
        ]
        missing_phrases = [p for p in ["mostly an exclusion effect", "jnsm-v2"] if p not in docx_text]
        record("docx contains required phrases", not missing_phrases, f"missing={missing_phrases}")
    except Exception as exc:  # pragma: no cover
        record("docx checks", False, f"error: {exc}")

    # ---------------------------------------------------------------- report
    print("=" * 78)
    for name, ok, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    print("=" * 78)
    print(f"changed blocks vs r1 after citation/table/section normalization: {len(changed_blocks)}")
    print("numeric tokens added in changed blocks:", dict(sorted(added.items())))
    print("numeric tokens removed in changed blocks:", dict(sorted(removed.items())))
    failed = [r for r in results if not r[1]]
    print(f"RESULT: {'ALL PASS' if not failed else str(len(failed)) + ' FAIL'}")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
