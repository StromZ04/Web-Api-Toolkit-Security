"""
pdf_report.py
Professional pentest PDF report -- 2-colour design (Navy + Amber).
Uses fpdf2 (pip install fpdf2). All strings sanitised for latin-1.
No blank pages -- sections flow continuously.
"""

import os
import time
from urllib.parse import urlparse

from fpdf import FPDF
from fpdf.enums import XPos, YPos

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

# ── Palette: Navy + Amber (2 colours only) ────────────────────────────────────
NAVY   = (15,  35,  75)   # primary dark
NAVY2  = (26,  52, 102)   # slightly lighter navy
AMBER  = (220, 155,  30)  # accent gold/amber
AMBER2 = (245, 195,  80)  # lighter amber for text on dark
WHITE  = (255, 255, 255)
OFFWHT = (248, 248, 244)
LIGHT  = (235, 240, 250)  # very light navy tint
MID    = (140, 150, 165)  # mid-grey for body text
DARK   = (25,  25,  35)   # near-black for main text
RULE   = (200, 205, 215)  # light rule colour
STRIPE = (242, 244, 250)  # alternating row stripe

# Severity: only navy shades + amber for critical
SEV_RGB = {
    "critical": (180,  30,  30),  # deep red -- only exception to 2-colour rule
    "high":     NAVY,
    "medium":   NAVY2,
    "low":      MID,
    "info":     (185, 190, 200),
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Left-border weight per severity
SEV_BORDER = {"critical": 3.5, "high": 2.5, "medium": 1.8, "low": 1.2, "info": 0.6}

L  = 18   # left margin mm
R  = 18   # right margin mm
W  = 174  # usable width mm
TM = 22   # top margin
BM = 18   # bottom margin


# ── String sanitiser (latin-1 safe) ──────────────────────────────────────────
def _s(v) -> str:
    """Convert any value to a latin-1-safe string for fpdf2."""
    s = str(v)
    for orig, rep in [
        ('\u2014','--'), ('\u2013','-'), ('\u2012','-'), ('\u2011','-'),
        ('\u2010','-'), ('\u2019',"'"), ('\u2018',"'"), ('\u201c','"'),
        ('\u201d','"'), ('\u2022','*'), ('\u00b7','*'), ('\u2026','...'),
        ('\u00a0',' '), ('\u2192','->'), ('\u2190','<-'), ('\u00a9','(c)'),
        ('\u00ae','(R)'), ('\u2122','(TM)'), ('\u2713','[x]'), ('\u2717','[ ]'),
        ('\u2044','/'), ('\u2212','-'), ('\u00d7','x'), ('\u00b1','+/-'),
        ('\u2260','!='), ('\u2264','<='), ('\u2265','>='), ('\u00ab','<<'),
        ('\u00bb','>>'), ('\u00b0','deg'), ('\ufffd','?'),
    ]:
        s = s.replace(orig, rep)
    return s.encode('latin-1', errors='replace').decode('latin-1')


def _sorted_r(results):
    return sorted(results, key=lambda r: SEV_ORDER.get(r.get("severity","info"), 99))


def _summary(results):
    by_sev = {k: 0 for k in SEV_ORDER}
    for r in results:
        s = r.get("severity","info")
        if s in by_sev:
            by_sev[s] += 1
    return {
        "total":      len(results),
        "vulnerable": sum(1 for r in results if r.get("status") == "vulnerable"),
        "exposed":    sum(1 for r in results if r.get("status") == "exposed"),
        "safe":       sum(1 for r in results if r.get("status") == "safe"),
        "info_count": sum(1 for r in results if r.get("status") == "info"),
        "by_severity": by_sev,
    }


# ── PDF class ─────────────────────────────────────────────────────────────────
class PentestPDF(FPDF):
    def __init__(self, target, scan_date):
        super().__init__()
        self.target    = _s(target)
        self.scan_date = _s(scan_date)
        self.set_margins(L, TM, R)
        self.set_auto_page_break(auto=True, margin=BM)
        self._page_type = "normal"   # "cover" suppresses header/footer

    # ── font shortcuts ─────────────────────────────────────────
    def f(self, bold=False, size=9, italic=False):
        style = ("B" if bold else "") + ("I" if italic else "")
        self.set_font("Helvetica", style, size)

    def mono(self, size=8):
        self.set_font("Courier", "", size)

    # ── colour shortcuts ───────────────────────────────────────
    def ink(self, rgb=DARK):   self.set_text_color(*rgb)
    def fill(self, rgb):       self.set_fill_color(*rgb)
    def stroke(self, rgb, w=0.3): self.set_draw_color(*rgb); self.set_line_width(w)

    # ── header / footer ───────────────────────────────────────
    def header(self):
        if self._page_type == "cover":
            return
        # Navy top bar
        self.fill(NAVY)
        self.rect(0, 0, 210, 12, "F")
        # Amber accent line
        self.fill(AMBER)
        self.rect(0, 11.5, 210, 1.0, "F")
        self.f(True, 7)
        self.ink(AMBER2)
        self.set_xy(L, 3.5)
        self.cell(W/2, 5, "PENETRATION TEST REPORT", align="L")
        host = urlparse(self.target).netloc
        self.cell(W/2, 5, _s(f"CONFIDENTIAL  |  {host}"), align="R",
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ink(DARK)

    def footer(self):
        if self._page_type == "cover":
            return
        self.set_y(-14)
        self.stroke(RULE, 0.25)
        self.line(L, self.get_y(), L+W, self.get_y())
        self.ln(1.5)
        self.f(False, 7)
        self.ink(MID)
        self.cell(W/2, 4, _s(f"Generated: {self.scan_date}"), align="L")
        self.cell(W/2, 4, _s(f"Page {self.page_no()}"), align="R",
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ink(DARK)

    # ── section heading (navy bar, amber left accent) ──────────
    def sec(self, num, title):
        self.ln(3)
        y = self.get_y()
        self.fill(NAVY)
        self.rect(L, y, W, 11, "F")
        self.fill(AMBER)
        self.rect(L, y, 4, 11, "F")
        self.f(True, 12)
        self.ink(WHITE)
        self.set_xy(L+7, y+1.5)
        self.cell(W-7, 8, _s(f"{num}  {title}"),
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ink(DARK)
        self.ln(4)

    def sub(self, title):
        """Sub-section heading."""
        self.ln(2)
        self.f(True, 10)
        self.ink(NAVY)
        self.set_x(L)
        self.cell(W, 7, _s(title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.stroke(AMBER, 0.5)
        self.line(L, self.get_y(), L+40, self.get_y())
        self.ln(3)
        self.ink(DARK)

    def body(self, text, indent=0):
        self.f(False, 9)
        self.ink((50, 55, 65))
        self.set_x(L+indent)
        self.multi_cell(W-indent, 5.5, _s(text))
        self.ink(DARK)
        self.ln(1)

    def kv(self, key, val, shade=False):
        """Key-value row for finding details."""
        bg = STRIPE if shade else WHITE
        self.fill(bg)
        self.f(True, 8)
        self.ink(NAVY)
        self.set_x(L+4)
        self.cell(34, 6.5, _s(key).upper(), fill=True)
        self.f(False, 8)
        self.ink((50, 55, 65))
        self.multi_cell(W-38, 6.5, _s(str(val)), fill=True)
        self.ink(DARK)

    def rule(self, shade=200):
        self.stroke((shade, shade, shade), 0.25)
        self.line(L, self.get_y(), L+W, self.get_y())
        self.ln(2)

    def amber_rule(self):
        self.stroke(AMBER, 0.8)
        self.line(L, self.get_y(), L+W, self.get_y())
        self.ln(2)

    # ── Stat tile ─────────────────────────────────────────────
    def stat_tile(self, x, y, label, value, dark=True):
        bg  = NAVY if dark else LIGHT
        txt = WHITE if dark else NAVY
        acc = AMBER if dark else AMBER
        self.fill(bg)
        self.rect(x, y, 34, 22, "F")
        # Amber top accent stripe
        self.fill(acc)
        self.rect(x, y, 34, 2.5, "F")
        self.f(True, 18)
        self.ink(txt)
        self.set_xy(x, y+2.5)
        self.cell(34, 11, _s(str(value)), align="C",
                  new_x=XPos.RIGHT, new_y=YPos.LAST)
        self.f(False, 6.5)
        self.ink((180,185,200) if dark else MID)
        self.set_xy(x, y+13.5)
        self.cell(34, 5, _s(label.upper()), align="C",
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ink(DARK)

    # ── Severity bar ───────────────────────────────────────────
    def sev_bar(self, sev, count, max_count):
        rgb = SEV_RGB.get(sev, MID)
        bar_area = 88
        filled   = int(count/max_count*bar_area) if max_count else 0
        self.f(False, 8)
        self.ink(MID)
        self.set_x(L)
        self.cell(24, 6, _s(sev.capitalize()))
        # Track
        self.fill(LIGHT)
        self.rect(L+24, self.get_y()+1.3, bar_area, 3.5, "F")
        if filled > 0:
            self.fill(rgb)
            self.rect(L+24, self.get_y()+1.3, filled, 3.5, "F")
        self.f(True, 8)
        self.ink(rgb)
        self.set_x(L+24+bar_area+3)
        self.cell(10, 6, _s(str(count)),
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ink(DARK)

    # ── Finding block ─────────────────────────────────────────
    def finding_block(self, idx, r):
        sev    = r.get("severity","info")
        stype  = r.get("status","info")
        rgb    = SEV_RGB.get(sev, MID)
        border = SEV_BORDER.get(sev, 1)
        name   = _s(r.get("test_name", r.get("test","-")))
        y_top  = self.get_y()

        # Title bar -- navy background
        self.fill(NAVY)
        self.rect(L+4, y_top, W-4, 10, "F")
        # Amber left accent
        self.fill(AMBER)
        self.rect(L+4, y_top, 3.5, 10, "F")
        # Severity pill (right side of title bar)
        self.fill(rgb)
        self.rect(L+W-28, y_top+1.2, 26, 7.6, "F")
        self.f(True, 7)
        self.ink(WHITE)
        self.set_xy(L+W-28, y_top+2)
        self.cell(26, 5.5, _s(sev.upper()), align="C")
        # Index + name
        self.f(True, 9)
        self.ink(WHITE)
        self.set_xy(L+9, y_top+1.5)
        self.cell(W-42, 7, _s(f"#{idx}  {name[:68]}"))
        self.ln()
        self.ink(DARK)

        # Detail rows (alternating stripe)
        rows = [
            ("Category",  r.get("category","-")),
            ("Status",    stype.upper()),
            ("Target URL",r.get("url","-")),
            ("Detail",    r.get("detail","-")),
        ]
        if r.get("evidence"):
            rows.append(("Evidence", r["evidence"]))
        rows.append(("Timestamp", r.get("timestamp","-")))

        for j, (k, v) in enumerate(rows):
            self.set_x(L+4)
            self.kv(k, v, shade=(j % 2 == 0))

        # Remediation block -- amber left border
        fix = _s(r.get("fix","No specific remediation available."))
        y_fix = self.get_y()
        self.fill(OFFWHT)
        self.f(True, 8)
        self.ink(AMBER)
        self.set_x(L+4)
        self.cell(30, 6.5, "REMEDIATION", fill=True)
        self.f(False, 8)
        self.ink((40, 45, 55))
        self.multi_cell(W-34, 6.5, fix, fill=True)
        # Amber left rule
        y_end = self.get_y()
        self.stroke(AMBER, 2.5)
        self.line(L+4, y_fix, L+4, y_end)
        # Severity left border for whole block
        self.stroke(rgb, border)
        self.line(L, y_top, L, y_end)
        self.stroke(RULE, 0.25)
        self.ink(DARK)
        self.ln(6)

    # ── Table helpers ──────────────────────────────────────────
    def th(self, cols, widths):
        self.fill(NAVY)
        self.f(True, 8)
        self.ink(WHITE)
        self.set_x(L)
        for txt, w in zip(cols, widths):
            self.cell(w, 7.5, _s(txt), fill=True, align="C")
        self.ln()
        self.ink(DARK)

    def td(self, cells, widths, shade=False, sev_cell=None, sev_idx=None):
        bg = STRIPE if shade else WHITE
        self.fill(bg)
        self.f(False, 8)
        self.ink((40,45,55))
        self.set_x(L)
        for i, (txt, w) in enumerate(zip(cells, widths)):
            if sev_idx is not None and i == sev_idx:
                self.fill(SEV_RGB.get(sev_cell, MID))
                self.ink(WHITE)
                self.f(True, 7)
                self.cell(w, 7, _s(str(txt))[:20], fill=True, align="C")
                self.fill(bg)
                self.ink((40,45,55))
                self.f(False, 8)
            else:
                self.cell(w, 7, _s(str(txt))[:52], fill=True)
        self.stroke(RULE, 0.2)
        self.ln()
        self.line(L, self.get_y(), L+W, self.get_y())
        self.ink(DARK)


# ── Report builder ────────────────────────────────────────────────────────────
def generate_pdf(results: list, target: str, scan_id: str) -> str:
    path     = os.path.join(REPORTS_DIR, f"{scan_id}.pdf")
    summary  = _summary(results)
    sr       = _sorted_r(results)
    date_str = time.strftime("%d %B %Y, %H:%M UTC", time.gmtime())
    host     = urlparse(target).netloc

    crit = summary["by_severity"]["critical"]
    high = summary["by_severity"]["high"]
    med  = summary["by_severity"]["medium"]
    risk = ("CRITICAL" if crit > 0 else
            "HIGH"     if high > 0 else
            "MEDIUM"   if med  > 0 else "LOW")
    risk_rgb = {"CRITICAL":(180,30,30),"HIGH":NAVY,"MEDIUM":NAVY2,"LOW":MID}[risk]

    pdf = PentestPDF(target, date_str)

    # =========================================================
    # PAGE 1 — COVER
    # =========================================================
    pdf._page_type = "cover"
    pdf.add_page()

    # Full-page navy background
    pdf.fill(NAVY)
    pdf.rect(0, 0, 210, 297, "F")

    # Amber top stripe (thick)
    pdf.fill(AMBER)
    pdf.rect(0, 0, 210, 6, "F")

    # Amber bottom stripe
    pdf.fill(AMBER)
    pdf.rect(0, 285, 210, 12, "F")

    # Left side navy block with "PT" mark
    pdf.fill(NAVY2)
    pdf.rect(0, 0, 18, 297, "F")
    pdf.f(True, 8)
    pdf.ink(AMBER)
    pdf.set_xy(2, 140)
    pdf.cell(14, 5, "P", align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(2)
    pdf.cell(14, 5, "T", align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # CONFIDENTIAL top label
    pdf.f(True, 8)
    pdf.ink(AMBER2)
    pdf.set_xy(20, 14)
    pdf.cell(170, 6, "CONFIDENTIAL -- FOR AUTHORISED RECIPIENTS ONLY", align="C",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Main title
    pdf.set_y(55)
    pdf.f(True, 42)
    pdf.ink(WHITE)
    pdf.cell(0, 20, "PENETRATION", align="C",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.f(True, 42)
    pdf.ink(AMBER)
    pdf.cell(0, 20, "TEST REPORT", align="C",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Subtitle
    pdf.ln(3)
    pdf.f(False, 13)
    pdf.ink((180,190,210))
    pdf.cell(0, 8, "Web Application & API Security Assessment", align="C",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Divider
    pdf.ln(4)
    pdf.stroke(AMBER, 0.8)
    pdf.line(50, pdf.get_y(), 160, pdf.get_y())

    # Risk rating box
    pdf.ln(8)
    rr, rg, rb = risk_rgb
    pdf.fill((rr, rg, rb))
    pdf.rect(70, pdf.get_y(), 70, 12, "F")
    pdf.fill(AMBER)
    pdf.rect(70, pdf.get_y(), 3, 12, "F")
    pdf.f(True, 11)
    pdf.ink(WHITE)
    pdf.set_xy(73, pdf.get_y()+2)
    pdf.cell(67, 8, _s(f"OVERALL RISK:  {risk}"), align="C",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ink(DARK)

    # Meta info block (bottom half of cover)
    pdf.set_y(175)
    meta = [
        ("Target",       _s(target)),
        ("Date",         _s(date_str)),
        ("Methodology",  "OWASP WSTG v4.2 + OWASP API Top 10"),
        ("Tool",         "PentestKit v2.0 -- Automated Security Scanner"),
        ("Distribution", "Authorised recipients only"),
    ]
    for k, v in meta:
        pdf.f(True, 8)
        pdf.ink(AMBER2)
        pdf.set_x(30)
        pdf.cell(38, 7, _s(k)+":")
        pdf.f(False, 8)
        pdf.ink((200,210,225))
        pdf.multi_cell(140, 7, _s(v))

    # Stats row on cover
    pdf.set_y(233)
    tiles = [
        ("Total",      summary["total"],      True),
        ("Vulnerable", summary["vulnerable"], True),
        ("Exposed",    summary["exposed"],    True),
        ("Safe",       summary["safe"],       True),
        ("Info",       summary["info_count"], True),
    ]
    gap = (170 - 5*34) / 4
    y_t = pdf.get_y()
    for i, (lbl, val, dk) in enumerate(tiles):
        pdf.stat_tile(20 + i*(34+gap), y_t, lbl, val, dark=dk)

    # Bottom classification bar text
    pdf.f(True, 7)
    pdf.ink(NAVY)
    pdf.set_xy(0, 288)
    pdf.cell(210, 5,
             _s(f"Target: {host}  |  Date: {date_str}  |  CONFIDENTIAL"),
             align="C")

    # =========================================================
    # Back to normal pages
    # =========================================================
    pdf._page_type = "normal"

    # =========================================================
    # PAGE 2 — TABLE OF CONTENTS + FINDINGS INDEX
    # (no page break before next section if empty)
    # =========================================================
    pdf.add_page()
    pdf.sec("", "Table of Contents")

    toc_items = [
        ("1", "Executive Summary"),
        ("2", "Methodology & Scope"),
        ("3", "Detailed Findings"),
        ("4", "Remediation Summary"),
        ("5", "Appendix -- Findings by Category"),
    ]
    for num, title in toc_items:
        pdf.fill(OFFWHT)
        pdf.f(True, 10)
        pdf.ink(AMBER)
        pdf.set_x(L)
        pdf.cell(10, 8, _s(num+"."), fill=True)
        pdf.f(False, 10)
        pdf.ink(NAVY)
        pdf.cell(W-10, 8, _s(title), fill=True,
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.rule(215)

    # Findings index (inline, no page break)
    if sr:
        pdf.ln(4)
        pdf.sub("Findings Index")
        for i, r in enumerate(sr, 1):
            sev  = r.get("severity","info")
            rgb  = SEV_RGB.get(sev, MID)
            name = _s(r.get("test_name", r.get("test","-")))
            pdf.f(True, 7.5)
            pdf.ink(rgb)
            pdf.set_x(L+2)
            pdf.cell(10, 5.5, _s(f"#{i}"))
            pdf.f(False, 7.5)
            pdf.ink((40,45,55))
            pdf.cell(W-10, 5.5, name, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ink(DARK)

    # =========================================================
    # EXECUTIVE SUMMARY (continues on same page if space, else new)
    # =========================================================
    pdf.add_page()
    pdf.sec("1", "Executive Summary")

    # Risk callout box
    y_box = pdf.get_y()
    pdf.fill(NAVY)
    pdf.rect(L, y_box, W, 13, "F")
    pdf.fill(AMBER)
    pdf.rect(L, y_box, 4, 13, "F")
    pdf.f(True, 10)
    pdf.ink(WHITE)
    pdf.set_xy(L+8, y_box+2.5)
    pdf.cell(60, 8, "Overall Risk Rating:")
    rr, rg, rb = risk_rgb
    pdf.fill((rr, rg, rb))
    pdf.rect(L+74, y_box+2, 36, 9, "F")
    pdf.f(True, 10)
    pdf.ink(WHITE)
    pdf.set_xy(L+74, y_box+2.5)
    pdf.cell(36, 8, _s(risk), align="C",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ink(DARK)
    pdf.set_y(y_box + 17)

    # Summary paragraph
    pdf.body(
        f"An automated security assessment was conducted against {_s(target)} on "
        f"{_s(date_str)}. The engagement applied seven test suites aligned with the "
        f"OWASP Web Security Testing Guide (v4.2) and OWASP API Security Top 10.\n\n"
        f"The assessment identified {summary['total']} findings in total: "
        f"{summary['vulnerable']} confirmed vulnerabilities, "
        f"{summary['exposed']} exposed misconfigurations, and "
        f"{summary['info_count']} informational observations. "
        f"Of confirmed vulnerabilities: {crit} CRITICAL, {high} HIGH, {med} MEDIUM.\n\n"
        f"All CRITICAL and HIGH findings require immediate remediation. Each finding "
        f"in Section 3 includes specific, actionable remediation guidance."
    )

    # Severity breakdown bars
    pdf.sub("Severity Breakdown")
    max_n = max(summary["by_severity"].values()) or 1
    for sev in ["critical","high","medium","low","info"]:
        pdf.sev_bar(sev, summary["by_severity"][sev], max_n)
    pdf.ln(3)

    # Category table (inline -- no page break if it fits)
    cats = {}
    for r in sr:
        c = r.get("category","Other")
        cats[c] = cats.get(c, 0) + 1

    if cats:
        pdf.sub("Findings by Category")
        cw = [W-28, 28]
        pdf.th(["Category","Count"], cw)
        for i, (cat, cnt) in enumerate(sorted(cats.items(), key=lambda x: -x[1])):
            pdf.td([cat, str(cnt)], cw, shade=(i%2==0))
        pdf.ln(3)

    # =========================================================
    # METHODOLOGY
    # =========================================================
    pdf.add_page()
    pdf.sec("2", "Methodology & Scope")

    pdf.body(
        "All tests were executed using automated probes with false-positive mitigation "
        "at each stage. No exploitation beyond proof-of-concept was performed. "
        "Detections require positive confirmation signals -- anomalous HTTP status "
        "codes alone are never sufficient to raise a finding."
    )

    modules = [
        ("SQL Injection",
         "Error-based (DB pattern must be absent from baseline + response diverges), "
         "boolean-based blind (5 true/false pairs, >=3 must show diff >80 chars), "
         "time-based blind (3 consecutive delays above threshold), "
         "UNION-based (column count confirmed via ORDER BY, string reflection verified)."),
        ("Cross-Site Scripting",
         "Reflected XSS: unique nonce per request, payload must appear unencoded in "
         "HTML 200 response. Context analysed (HTML/attribute/JS). CSP checked -- "
         "findings downgraded if strong CSP present. Stored: nonce re-fetched across "
         "multiple pages. DOM: sink AND controllable source must both be present."),
        ("API Security (OWASP API Top 10)",
         "BOLA/IDOR on sequential IDs, broken function-level auth on admin paths, "
         "mass assignment with privileged field reflection check, excessive data "
         "exposure via regex matching, rate limiting (30 rapid requests), "
         "GraphQL introspection + batching + data exposure, header-based auth bypass, "
         "deprecated version enumeration, JS source mining for endpoint discovery."),
        ("Authentication & Access Control",
         "Default credentials with multi-signal success heuristic (cookie diff + body "
         "keywords). Sensitive path detection requires content signature match AND "
         "response length exceeds soft-404 baseline by >50 bytes. JWT alg=none attack "
         "confirmed by positive login indicator in response. Rate limiting checked with "
         "CAPTCHA and Retry-After detection."),
        ("Path Traversal / LFI",
         "File-parameter injection with URL, double-encoded, and null-byte variants. "
         "File content signatures (/etc/passwd, win.ini, /proc/version etc.) must "
         "be present in response AND absent from baseline. Minimum match length enforced."),
        ("HTTP Methods & Security Headers",
         "TRACE confirmed by response body mirroring. CORS tested across 5 origin "
         "variants (arbitrary, null, prefix, suffix, subdomain bypass). Security "
         "header quality checked (not just presence -- CSP checked for unsafe-inline)."),
        ("Header Injection & Redirects",
         "Open redirect confirmed by following full redirect chain and verifying "
         "final destination domain. CRLF injection confirmed by injected header "
         "appearing in response headers. Host injection confirmed by body reflection."),
    ]

    for i, (name, desc) in enumerate(modules):
        bg = STRIPE if i%2==0 else WHITE
        pdf.fill(bg)
        pdf.f(True, 9)
        pdf.ink(NAVY)
        pdf.set_x(L)
        pdf.cell(W, 7, _s(f"  {name}"), fill=True,
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.f(False, 8)
        pdf.ink((60,65,75))
        pdf.set_x(L+4)
        pdf.multi_cell(W-4, 5.5, _s(desc), fill=True)
        pdf.ln(1)

    # =========================================================
    # DETAILED FINDINGS
    # =========================================================
    pdf.add_page()
    pdf.sec("3", "Detailed Findings")

    if not sr:
        pdf.body("No findings recorded during this assessment.")
    else:
        for idx, r in enumerate(sr, 1):
            pdf.finding_block(idx, r)

    # =========================================================
    # REMEDIATION SUMMARY
    # =========================================================
    # Don't add_page -- let it flow naturally to avoid blank pages
    pdf.ln(4)
    pdf.sec("4", "Remediation Summary")

    actionable = [r for r in sr if r.get("status") in ("vulnerable","exposed")]
    if not actionable:
        pdf.body("No vulnerabilities or exposed misconfigurations identified.")
    else:
        cws = [10, W-10-26-22-38, 26, 22, 38]
        pdf.th(["#","Finding","Severity","Status","Category"], cws)
        for i, r in enumerate(actionable, 1):
            sev = r.get("severity","info")
            pdf.td(
                [i,
                 r.get("test_name", r.get("test","-")),
                 sev.upper(),
                 r.get("status","").upper(),
                 r.get("category","-")],
                cws,
                shade=(i%2==0),
                sev_cell=sev,
                sev_idx=2,
            )

    # =========================================================
    # APPENDIX -- no add_page, flow naturally
    # =========================================================
    pdf.ln(6)
    pdf.sec("5", "Appendix -- Findings by Category")

    cat_map = {}
    for r in sr:
        c = r.get("category","Other")
        cat_map.setdefault(c, []).append(r)

    for cat, items in sorted(cat_map.items()):
        pdf.sub(_s(cat))
        cws2 = [10, W-10-26-22, 26, 22]
        pdf.th(["#","Test Name","Severity","Status"], cws2)
        for j, r in enumerate(items):
            sev = r.get("severity","info")
            pdf.td(
                [j+1, r.get("test_name", r.get("test","-")),
                 sev.upper(), r.get("status","").upper()],
                cws2,
                shade=(j%2==0),
                sev_cell=sev,
                sev_idx=2,
            )
        pdf.ln(3)

    pdf.output(path)
    return path
