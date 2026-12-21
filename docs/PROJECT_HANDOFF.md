# Phish-Hunter — Project Handoff Brief

*Give this document to an AI assistant to help finish the report and slides. It
contains the full project context, the real measured results, the figures, and a
screenshot plan. All numbers here are real — do not invent or change them.*

---

## 0. Instructions for the assistant

You are helping two students (**Emirkhan** and **Azimbay**) finish their mini-
project **P2 "Phish-Hunter"** for the course *Cyber Attacks and Defences*. The
technical work is **already done**; what remains is writing and media.

Produce two things:
1. **Technical report** — IEEE style, 8–12 pages, 11–12 pt, the 12 sections in §3.
2. **Slide deck** — ~12 slides (outline in §6).

**Academic-integrity constraints (important):**
- The assignment **forbids AI from writing the Evaluation and Discussion
  sections** or citing papers the students have not read. For those two sections,
  give the students a scaffold and the numbers, but they must write/finalise the
  prose themselves and be able to defend every line.
- Reusing a public tool is fine; presenting its output as one's own is not.
- Every team member must be able to explain any line of the submitted code.

**Figures** are provided as `fig_*.png` (see §4). **Screenshots** are provided
separately by the students (see §5) — place them where indicated.

---

## 1. Project at a glance

- **Research question:** *Which features scraped from a URL, its HTML and its
  domain best separate phishing pages from legitimate ones, and does accuracy hold
  a week later?*
- **Attack:** clone a DVWA login page with SET's site cloner; document the clone.
- **Defence:** collect ~1000 phishing URLs (OpenPhish) + ~1000 legitimate (Tranco),
  extract URL/HTML/domain features, train a classifier, wrap it in a CLI checker
  and a website.
- **Headline result:** a gradient-boosting model reaches **86.2% accuracy**
  (0.85 cross-validation) vs **59.9%** for a hand-written rule baseline; on a
  temporal split (older→newer phishing) accuracy drops to **61.4%** (drift).
- **Repository:** https://github.com/emirkhanq/Phish-Hunter
- **Team split:** Emirkhan — data, features, model, CLI. Azimbay — lab, attack,
  security, website.

---

## 2. Measured results (real — do not change)

**Main model, held-out 20% test set (834 pages: 350 phishing, 484 legitimate):**

| Model | Accuracy | Precision | Recall | F1 |
|-------|----------|-----------|--------|----|
| Gradient Boosting | 0.862 | 0.790 | 0.914 | 0.848 |
| Random Forest | 0.856 | 0.788 | 0.900 | 0.840 |
| Logistic Regression | 0.808 | 0.711 | 0.914 | 0.800 |
| Rule-based baseline | 0.599 | 0.615 | 0.114 | 0.193 |

Best model 5-fold cross-validation accuracy: **0.851 ± 0.027**.

**Drift test (URL + domain features; train on older phishing, test on newest ~3 weeks):**

| Split | Accuracy | Precision | Recall | F1 |
|-------|----------|-----------|--------|----|
| Random split (no time gap) | 0.698 | 0.625 | 0.993 | 0.767 |
| Temporal split (old→new phishing) | 0.614 | 0.491 | 0.980 | 0.654 |

**Top features (Random Forest importance):** links_count, external_links_count,
external_link_ratio, domain_age_days, cert_days_to_expiry, has_valid_cert.

**Data collected:** 1000 phishing URLs (OpenPhish, first-seen dates 29 Nov / 6 Dec
/ 13 Dec / 20 Dec 2026) + 1000 legitimate (Tranco). HTML downloaded for 834 pages
(phishing sites are often already dead). Domain features (whois age, TLS) for all.

**Honesty note (good for Discussion):** an earlier experiment on the PhiUSIIL
dataset and a first model on this data both hit ~100% accuracy; both were traced
to **data leakage** — the PhiUSIIL one to the dataset, ours to URL-length features
that were an artefact of legitimate URLs being homepages while phishing URLs were
deep links. Removing those features gave the honest 86%.

---

## 3. Report sections (8–12 pages, IEEE, in this order)

1. **Title page** — "P2 — Phish-Hunter: a web data extraction pipeline for phishing
   site detection"; team: Emirkhan (ID: **[STUDENT FILL]**), Azimbay (ID:
   **[STUDENT FILL]**); course; December 2026.
2. **Abstract (≤150 words)** — problem, approach, main result with its number. Draft:
   *"Phishing login pages imitate trusted sites to steal credentials. We collected
   ~1000 phishing URLs (OpenPhish) and ~1000 legitimate URLs (Tranco), extracted
   URL/HTML/domain features, and trained a classifier. A gradient-boosting model
   reached 86.2% accuracy (0.85 CV, precision 0.79, recall 0.91), far above a rule
   baseline (59.9%). On a temporal split accuracy fell to 61.4%, showing drift.
   The most informative features were HTML link structure, domain age and
   certificate validity, not the URL string."*
3. **Introduction** — phishing login pages steal credentials, are cheap (our attack
   clones one in <1 min) and short-lived; state the research question.
4. **Related work** — **[STUDENTS READ & WRITE]** summarise + critique the two
   required papers and add **≥3 more peer-reviewed sources from 2022+**:
   - KnowPhish (Li et al., 2024, USENIX Security) — LLM + multimodal knowledge
     graph, reference-based (brand matching).
   - Liu et al. (2024, USENIX Security) — reference-based detection without a
     predefined reference list.
   - Contrast: those match a *brand/logo*; our detector is *feature-based* and
     matches no brand — so it fails/behaves differently on brand-new look-alikes.
5. **Lab architecture** — insert **fig_topology.png**. One isolated Kali VM
   (192.168.0.107/24, loopback only). Tools: Docker 28.5.2, SET, Apache 2.4.68,
   PHP 8.4.24, Python 3.14.7. Target: DVWA in Docker at 127.0.0.1:4280. Include the
   approved scope statement (only the VM is in scope; synthetic credentials only;
   phishing feeds read-only, GET, 1 req/s). Insert screenshot **01_scope**.
6. **Attack / test reproduction** — SET site-cloner copied the DVWA login page; SET
   served a look-alike at http://192.168.0.107 and captured synthetic credentials.
   The clone's three phishing tells: **form action** rewritten to the attacker
   (`action="index.html"` vs the real `login.php`); **external resources** hot-
   linked from the original host; **no TLS** (plain http). Insert screenshots
   **03_set, 04_original_vs_clone, 05_form_action**. (Do not paste long command
   dumps.)
7. **Countermeasure design** — insert **fig_pipeline.png**. Data: OpenPhish (via
   GitHub mirror, whose git history gives dated snapshots for the drift test) +
   Tranco; fetched through an SSRF-safe fetcher (every redirect validated, 1 req/s,
   GET only). Features in three groups — URL (IP-in-URL, punycode, keywords…),
   HTML (forms, password fields, external-link ratio, external form actions…),
   domain (whois age, TLS cert validity/expiry, free-CA flag). Two features are
   deliberately dropped to avoid artefacts: raw `https` scheme and URL-length
   features (see honesty note). Models: Logistic Regression, Random Forest,
   Gradient Boosting (best) vs the rule baseline, with 5-fold CV. A separate
   drift model uses only URL+domain features (they survive when a page is dead).
   A CLI checker (`cli.py`) and the website score any single URL live.
8. **Evaluation** — **[STUDENTS WRITE the interpretation]**. Insert
   **fig_metrics.png** and **fig_drift.png** and the two tables from §2. State the
   data sizes and that it is one run (plus 5-fold CV). Insert screenshots
   **07_train** and **08_cli**.
9. **Discussion** — **[STUDENTS WRITE]**. Suggested points: ML beats rules because
   rules miss modern phishing on shared hosts (blogspot/pages.dev with valid
   certs); the precision/recall trade-off; drift (accuracy 0.70→0.61, recall stays
   high but precision falls → more false alarms on new phishing); why reference-
   based detectors [KnowPhish, Liu] differ; limitations (dead phishing URLs, the
   homepage-vs-deep-link sampling bias, whois gaps); the two data leaks we caught;
   ethics/legality (isolated lab, synthetic credentials, read-only scraping).
10. **Conclusion & future work** — **[STUDENTS WRITE, short]**. Ideas: perceptual-
    hash screenshot similarity (the assignment bonus), a real one-week drift test,
    larger/balanced collection.
11. **References (IEEE)** — the two required papers + **≥3 from 2022+ the students
    read**. Required two:
    - [1] Y. Li et al., "KnowPhish: Large Language Models Meet Multimodal Knowledge
      Graphs for Enhancing Reference-Based Phishing Detection," USENIX Security, 2024.
    - [2] R. Liu et al., "Less Defined Knowledge and More True Alarms: Reference-
      based Phishing Detection without a Pre-defined Reference List," USENIX
      Security, 2024, pp. 523–540.
12. **Appendices** — contribution table with **percentages [STUDENTS FILL]**
    (Emirkhan: data/features/model/CLI; Azimbay: lab/attack/security/website);
    AI-use statement (the project keeps a full log in `docs/ai_use_log.md` — AI was
    used for debugging, explaining docs, scaffolding reviewed code and language,
    **not** for inventing results or writing Evaluation/Discussion); repository
    link; scope approval (`docs/scope_statement.md`).

---

## 4. Figures provided (embed these)

| File | Caption | Report section |
|------|---------|----------------|
| `fig_metrics.png` | Model performance on the held-out test set | §8 Evaluation |
| `fig_drift.png` | Drift: accuracy/precision fall on newer phishing URLs | §8 Evaluation |
| `fig_topology.png` | Isolated lab topology | §5 Lab architecture |
| `fig_pipeline.png` | Defence pipeline (collection → features → model) | §7 Countermeasure |

---

## 5. Screenshots (evidence) — students provide the image files

Upload these alongside this brief. Those marked ✅ already exist; the rest the
students still capture (filename pattern `NN_name_2026-12-DD.png`, time visible).

| Screenshot | Shows | Section | Status |
|------------|-------|---------|--------|
| 01_scope | the approved scope statement | §5 | to take |
| 02_versions | OS + tool versions | §5 | to take |
| 03_set | SET harvester + captured credentials | §6 | ✅ done |
| 04_original_vs_clone | real DVWA login vs SET clone | §6 | ✅ done |
| 05_form_action | the clone's `<form action=...>` | §6 | ✅ done |
| 07_train | `python -m ml.train` metrics output | §8 | to take |
| 08_cli | `python cli.py <url>` verdict | §8 | to take |
| 09_web | the website showing an ML verdict | §8 or appendix | to take |

---

## 6. Slide deck outline (~12 slides)

1. Title — Phish-Hunter; Emirkhan & Azimbay; P2.
2. Problem & research question.
3. Lab & scope (fig_topology / 01_scope).
4. Attack — SET clone (03_set).
5. What makes the clone phishing: form action, external resources, no TLS (04/05).
6. Defence — data (~1000+1000, safe collection).
7. Defence — features (URL/HTML/domain) + why length/https dropped.
8. Defence — models (LR/RF/GB vs rules; two-model design).
9. Results — fig_metrics; GB 86% vs rules 60% (07_train).
10. Drift — fig_drift; 0.70→0.61.
11. Comparison (KnowPhish/Liu) & limitations & the two data leaks.
12. Conclusion + live demo (08_cli / 09_web).

---

## 7. Still needs the students' own input

- Student IDs; contribution table with percentages.
- Related work: read the two papers, write the critique, add ≥3 sources from 2022+.
- Evaluation and Discussion prose (AI must not write these).
- Convert the report to an IEEE-formatted PDF; export the slides to PDF.
- Record the demo video (`..._Demo.mp4`).
- Take the remaining screenshots (§5).

---

## 8. Submission file names

`CAD_MiniProject_P2_<TeamName>_Report.pdf`, `..._Slides.pdf`,
`..._Code.zip` (or the repository link in the report appendix), `..._Demo.mp4`.
One team member uploads all files to the OCS assignment page.
