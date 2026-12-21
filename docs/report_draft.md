# Phish-Hunter: A Web Data Extraction Pipeline for Phishing Site Detection

> **Working draft.** Factual sections (Lab architecture, Attack, Countermeasure
> design) are drafted. Sections marked **[TEAM]** must be written by the team
> (the assignment forbids AI-written Evaluation/Discussion). Sections marked
> **[FILL AFTER TRAINING]** need the real numbers from `python -m ml.train`.
> Target: 8–12 pages, 11–12 pt, IEEE style.

---

## 1. Title page
- **Project:** P2 — Phish-Hunter: a web data extraction pipeline for phishing site detection
- **Team:** Emirkhan (student ID: `[TEAM]`), Azimbay (student ID: `[TEAM]`)
- **Course:** Cyber Attacks and Defences
- **Date:** December 2026

## 2. Abstract (≤150 words) — draft, **[TEAM]** to refine wording
Phishing login pages imitate trusted sites to steal credentials; they are quick to
build and short-lived. We collected ~1000 phishing URLs from the OpenPhish feed and
~1000 legitimate URLs from Tranco, downloaded each page safely, and extracted URL,
HTML and domain features. A gradient-boosting classifier reached **84.6% accuracy**
(**0.836 five-fold cross-validation**, precision 0.78, recall 0.86), far above a
hand-written rule baseline (**58.9%**, recall 0.10). On a temporal split — training
on older phishing URLs and testing on the newest — accuracy fell to **61.1%**,
showing measurable drift over roughly three weeks. The most informative features
were HTML link structure, domain age and certificate validity, not the URL string.
We also report two data leaks we caught (a ~100% artefact), and a generalisation
limit found by testing on real login pages, which adding such pages to training
reduced.

## 3. Introduction
Phishing login pages steal credentials by imitating a trusted site. They are
cheap to create — our own attack (Section 5) clones a login page in under a minute
with an off-the-shelf tool — and short-lived, which makes blunt blocklists age
quickly. This project builds a lightweight, content-based detector that looks at a
URL, its HTML and its domain, and asks:

> **Research question:** Which features scraped from a URL, its HTML and its
> domain best separate phishing pages from legitimate ones, and does accuracy hold
> a week later?

Our contribution is (i) a reproducible collection + feature pipeline, (ii) a
trained classifier compared against a hand-written rule baseline, and (iii) an
honest temporal-drift test using dated phishing snapshots.

## 4. Related work
This project is compared against two reference-based phishing detectors:

- **KnowPhish** [1] — uses large language models and a multimodal knowledge graph
  to improve *reference-based* detection (matching a page against known brands).
- **Liu et al. (2024)** [2] — reference-based detection *without* a predefined
  reference list ("Less Defined Knowledge and More True Alarms").

**Why they behave differently from ours:** reference-based detectors recognise a
*brand* (logo/layout matching). Our detector is *content/feature-based*: it never
matches a brand, it scores structural signals (URL shape, form targets, domain
age, certificate). **[TEAM]** add the critique: strengths/weaknesses of each paper
vs our approach, and **at least three more peer-reviewed sources from 2022+ that
you have actually read** (e.g. the OpenPhish/Tranco methodology, the PhiUSIIL
dataset, a feature-based phishing ML paper).

## 5. Lab architecture
All work runs inside a single **Kali Linux** virtual machine on one laptop.

| Component | Detail |
|-----------|--------|
| OS | Kali GNU/Linux Rolling (aarch64) |
| Tools | Docker 28.5.2, Social-Engineer Toolkit (SET), Apache 2.4.68, PHP 8.4.24, Python 3.14.7 |
| Target | DVWA in a Docker container (MariaDB backend) at `http://127.0.0.1:4280` |
| Attacker | SET credential harvester, hosting the clone at `http://192.168.0.107` |
| VM address | `192.168.0.107/24` |

**Scope (approved by the instructor before any attack):** only the team's own VM
(`127.0.0.1` and `192.168.0.107`) and the local DVWA instance are in scope. No
other host, the campus network, the internet, or any real account is targeted.
The phishing feed is only *read* as a URL list; pages are fetched read-only
(GET-only, every redirect validated, 1 request/second, no form ever submitted).
Full statement: `docs/scope_statement.md`. *Insert topology diagram here.*

## 6. Attack / test reproduction
Using SET's **Credential Harvester → Site Cloner**, we cloned the DVWA login page
(`http://127.0.0.1:4280/login.php`). SET served a look-alike at
`http://192.168.0.107` and captured submitted (synthetic) credentials
(`username=Emirkhan`, `password=Azimbai`), proving the harvest works.

What makes the clone a phishing page (evidence: `docs/clone_analysis.md`,
`evidence/clone_source.html`):

| Signal | Original DVWA | SET clone |
|--------|---------------|-----------|
| Form action | `action="login.php"` (own site) | `action="index.html"` — posts to the attacker |
| External resources | own origin | CSS/logo hot-linked from the original host while the page is served elsewhere |
| TLS | — | plain `http://`, no certificate |

These are exactly the structural signals the detector in Section 7 is built to
catch. *Insert screenshots 03_set, 04_original_vs_clone, 05_form_action.*

## 7. Countermeasure design and implementation
A content-based classifier (`ml/` package), reusing the project's existing
feature extractors (`backend/`).

**Data (`ml/collect.py`, `ml/sources.py`).** ~1000 phishing URLs from the
OpenPhish community feed (via its GitHub mirror, whose git history provides dated
snapshots) and ~1000 legitimate URLs from the Tranco top-sites list. Each page's
HTML is downloaded through an SSRF-protected fetcher (every redirect hop
validated, private addresses blocked, 1 req/s, GET-only).

**Features (`ml/features.py`).** Three groups:
- *URL*: length, host/path length, dots, hyphens, `@`, IP-in-URL, subdomain
  count, digit count, suspicious-keyword count, punycode.
- *HTML*: form count, password/hidden fields, iframes, link count, external-link
  ratio, external form-action count, suspicious-text count.
- *Domain*: domain age (whois), whois presence, valid TLS certificate,
  certificate days-to-expiry, free-CA issuer flag.
- The raw `https` scheme is **deliberately excluded** — it was an artifact of how
  the URL lists were built (legitimate URLs stored as `http://`, phishing as
  `https://`); the measured `has_valid_cert` is used instead. (This is the kind of
  leak that caused the earlier PhiUSIIL experiments — kept in `old_experiments/` —
  to score ~100%.)

**Models (`ml/train.py`).** Three classifiers — Logistic Regression, Random
Forest and Gradient Boosting — are compared against a hand-written rule baseline
(the website's heuristic score), with 5-fold cross-validation and
`class_weight='balanced'` for the imbalance. The design is a *two-model* one: the
main model uses all features; a separate drift model uses only URL+domain features
(which survive even when a phishing page is already dead). The best model
(Gradient Boosting) is saved with its feature order for the CLI and website.

**Drift test.** Instead of waiting a real week (submission is two days away), we
use the dated OpenPhish snapshots: train on older phishing URLs (by first-seen
date) and test on the newest. This is an approved substitute and is reported
honestly as such.

**CLI checker (`cli.py`).** `python cli.py <url>` fetches a page safely, computes
all features and prints the phishing probability with the top contributing
features. Tests in `tests/` cover feature extraction offline.

## 8. Evaluation
Data actually used: HTML downloaded for **872** pages (350 phishing, 522
legitimate — including 42 real login pages added to fix a generalisation bias);
phishing pages are often already dead. The **held-out test set is 175 pages (70
phishing, 105 legitimate)**. The drift test uses all 2042 URLs (URL+domain
features only). Numbers are from `results/own_data/` (`python -m ml.train`).

**Table I — Main model, held-out 20% test set (175 pages)**

| Model | Accuracy | Precision | Recall | F1 |
|-------|----------|-----------|--------|----|
| Gradient Boosting | **0.846** | 0.779 | 0.857 | 0.816 |
| Random Forest | 0.834 | 0.760 | 0.857 | 0.805 |
| Logistic Regression | 0.800 | 0.692 | 0.900 | 0.783 |
| Rule-based baseline | 0.589 | 0.438 | 0.100 | 0.163 |

Best model 5-fold cross-validation accuracy: **0.836 ± 0.046**.

**Table II — Drift (URL + domain features)**

| Split | Test set | Accuracy | Precision | Recall | F1 |
|-------|----------|----------|-----------|--------|----|
| Random split (no time gap) | 300 ph / 313 leg | 0.690 | 0.616 | 0.973 | 0.755 |
| Temporal split (old→new phishing) | 297 ph / 521 leg | 0.611 | 0.483 | 0.976 | 0.646 |

**Top features (Random Forest):** `links_count`, `external_links_count`,
`external_link_ratio`, `domain_age_days`, `cert_days_to_expiry`, `has_valid_cert`.

> **[TEAM]** write the interpretation of these numbers (why ML beats rules, what
> the precision/recall trade-off means, what the drop from random to temporal split
> says about drift).

## 9. Discussion — **[TEAM]**
> Compare your numbers with the reference-based detectors [1][2]; discuss
> limitations (short-lived phishing URLs, class-construction bias such as
> legitimate URLs being bare domains, whois gaps), threats to validity, and the
> ethical/legal considerations (isolated lab, synthetic credentials). The
> accidental PhiUSIIL leak is a good honesty point.

## 10. Conclusion and future work — **[TEAM]** (short)
> One paragraph summarising the result and 2–3 future ideas (e.g. screenshot
> perceptual-hash check — the assignment's bonus; larger/longer collection; a real
> one-week drift test).

## 11. References (IEEE)
[1] Y. Li, C. Huang, S. Deng, M. L. Lock, T. Cao, N. Oo, H. W. Lim, and B. Hooi,
"KnowPhish: Large Language Models Meet Multimodal Knowledge Graphs for Enhancing
Reference-Based Phishing Detection," in *Proc. 33rd USENIX Security Symposium*, 2024.

[2] R. Liu, Y. Lin, X. Teoh, G. Liu, Z. Huang, and J. S. Dong, "Less Defined
Knowledge and More True Alarms: Reference-based Phishing Detection without a
Pre-defined Reference List," in *Proc. 33rd USENIX Security Symposium*, 2024, pp. 523–540.

[3]–[5] **[TEAM]** at least three more peer-reviewed sources from 2022+ that you read.

## 12. Appendices
- **Contribution table [TEAM]:** who did what, in %.
  - Emirkhan — data, features, model, CLI (`ml/`, `backend/`).
  - Azimbay — lab, attack, security, website.
- **AI-use statement:** see `docs/ai_use_log.md`.
- **Repository:** https://github.com/emirkhanq/Phish-Hunter
- **Scope approval:** `docs/scope_statement.md` (approved by instructor).
