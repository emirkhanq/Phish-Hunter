"""Build docs/PROJECT_HANDOFF.pdf from the markdown brief + embedded figures."""

import base64
import os

import markdown

DOCS = "docs"
MD = os.path.join(DOCS, "PROJECT_HANDOFF.md")
HTML = os.path.join(DOCS, "PROJECT_HANDOFF.html")
FIGS = [("fig_topology.png", "Figure — Isolated lab topology"),
        ("fig_pipeline.png", "Figure — Defence pipeline"),
        ("fig_metrics.png", "Figure — Model performance (held-out test set)"),
        ("fig_drift.png", "Figure — Drift (older vs newer phishing)")]

CSS = """
@page { size: A4; margin: 1.8cm 1.6cm; }
body { font-family: 'DejaVu Sans', sans-serif; font-size: 10.5pt; color: #1f1a0b; line-height: 1.45; }
h1 { font-size: 20pt; border-bottom: 3px solid #FFC400; padding-bottom: 4px; }
h2 { font-size: 14pt; margin-top: 18px; border-bottom: 1px solid #EBD98A; padding-bottom: 2px; }
h3 { font-size: 11.5pt; }
code { background: #f5f0d8; padding: 1px 4px; border-radius: 3px; font-size: 9pt; }
table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 9.2pt; }
th, td { border: 1px solid #d8c97a; padding: 4px 7px; text-align: left; vertical-align: top; }
th { background: #FFE9A8; }
em { color: #5c4c12; }
hr { border: none; border-top: 1px solid #EBD98A; margin: 14px 0; }
.fig { page-break-inside: avoid; margin: 14px 0; text-align: center; }
.fig img { max-width: 100%; border: 1px solid #e5dca0; border-radius: 6px; }
.fig p { font-size: 9pt; color: #5c4c12; margin: 4px 0 0; }
"""


def main():
    text = open(MD, encoding="utf-8").read()
    body = markdown.markdown(text, extensions=["tables", "fenced_code", "sane_lists"])

    figs_html = ['<h2>Appendix: figures (embedded)</h2>']
    for name, caption in FIGS:
        path = os.path.join(DOCS, "figures", name)
        with open(path, "rb") as f:
            b64 = base64.b64encode(f.read()).decode()
        figs_html.append(
            f'<div class="fig"><img src="data:image/png;base64,{b64}">'
            f'<p>{caption} &nbsp;(<code>{name}</code>)</p></div>')

    html = (f"<!doctype html><html><head><meta charset='utf-8'>"
            f"<style>{CSS}</style></head><body>{body}{''.join(figs_html)}</body></html>")
    with open(HTML, "w", encoding="utf-8") as f:
        f.write(html)
    print("wrote", HTML)


if __name__ == "__main__":
    main()
