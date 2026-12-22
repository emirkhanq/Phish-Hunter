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

**Facts already decided — use these, do not ask the students again:**
- **Team name:** 2PAC.
- **Authors:** Kaldarbekov Emirkhan (ID 240141041) and Zhoodarov Azimbai (ID
  240141032).
- **Scope approval:** the instructor **approved the scope verbally** before any
  attack. The `01_scope` screenshot is the written scope statement
  (`docs/scope_statement.md`); there is no email because approval was verbal.
- **Drift substitute:** using dated OpenPhish snapshots instead of a real one-week
  re-test was **also approved verbally** by the instructor.
- **Network:** treat the lab as the single VM; do not raise the host-only/bridged
  question — it is out of scope for this write-up.
- **Related work:** summarise the two required papers [1][2] from their titles/
  abstracts; the **students will read them and write the critique and add the 3
  extra 2022+ sources** — do not invent citations.
- **Submission:** due tomorrow morning; file names in §8 use TeamName = 2PAC.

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

**Data used:** collected 1000 phishing URLs (OpenPhish, first-seen dates 29 Nov /
6 Dec / 13 Dec / 20 Dec 2026) + 1000 legitimate (Tranco homepages) + **42 real
legitimate login pages** added later (see the login-page fix below). HTML was
downloaded for **872 pages** (350 phishing, 522 legitimate); phishing sites are
often already dead. The main model is trained/tested on these 872.

**Main model — held-out 20% test set = 175 pages (70 phishing, 105 legitimate):**

| Model | Accuracy | Precision | Recall | F1 |
|-------|----------|-----------|--------|----|
| Gradient Boosting | 0.846 | 0.779 | 0.857 | 0.816 |
| Random Forest | 0.834 | 0.760 | 0.857 | 0.805 |
| Logistic Regression | 0.800 | 0.692 | 0.900 | 0.783 |
| Rule-based baseline | 0.589 | 0.438 | 0.100 | 0.163 |

Best model 5-fold cross-validation accuracy: **0.836 ± 0.046**.

**Drift test (URL + domain features; dataset = all 2042 URLs):** train on phishing
with first-seen dates 29 Nov / 6 Dec / 13 Dec, test on the newest (20 Dec).

| Split | Test set | Accuracy | Precision | Recall | F1 |
|-------|----------|----------|-----------|--------|----|
| Random split (no time gap) | 613 (300 phishing, 313 legit) | 0.690 | 0.616 | 0.973 | 0.755 |
| Temporal split (old→new phishing) | 818 (297 phishing, 521 legit) | 0.611 | 0.483 | 0.976 | 0.646 |

Note the two drift test sets have different class ratios (49% vs 36% phishing),
which by itself lowers precision in the temporal test — so the precision drop is
partly a class-ratio effect, not only drift. Be honest about this in the Discussion.

**Top features (Random Forest importance):** links_count, external_link_ratio,
external_links_count, domain_age_days, cert_days_to_expiry, has_valid_cert.

**Data leaks we caught (good for Discussion):** our own data had **two** leaks —
the raw `https` scheme (legitimate URLs stored as `http://`, phishing as
`https://`) and URL-length features (legitimate URLs were homepages, phishing were
deep links). Both were dropped, giving an honest ~0.86. Separately, an **earlier
experiment on the PhiUSIIL dataset** also hit ~100% from a leak inside that
dataset — a third honesty example, kept in `old_experiments/`.

**Login-page generalisation fix (important, good for Discussion):** testing the
first honest model on *real* login pages (github.com/login, etc.) showed it wrongly
flagged ~4 of 9 as phishing — because the legitimate training data were homepages
(many links), not login pages, so the model partly learned "thin login-style page
→ phishing". We added 42 real legitimate login pages to the training data and
retrained. Overall accuracy dipped slightly (0.862 → 0.846, the harder, more
realistic task) but false positives on a *held-out* set of real login pages fell
from ~44% to ~22% (4 of 9 → 2 of 9 real login pages tested) — the model now relies more on domain age and certificate than
on link count. This is a genuine limitation we found and reduced.

---

## 3. Report sections (8–12 pages, IEEE, in this order)

1. **Title page** — "P2 — Phish-Hunter: a web data extraction pipeline for phishing
   site detection"; **Team 2PAC**: Kaldarbekov Emirkhan (ID 240141041) and
   Zhoodarov Azimbai (ID 240141032); course *Cyber Attacks and Defences*;
   December 2026.
2. **Abstract (≤150 words)** — problem, approach, main result with its number. Draft:
   *"Phishing login pages imitate trusted sites to steal credentials. We collected
   ~1000 phishing URLs (OpenPhish) and ~1000 legitimate URLs (Tranco), plus real
   legitimate login pages, extracted URL/HTML/domain features, and trained a
   classifier. A gradient-boosting model reached 84.6% accuracy (0.836 CV, precision
   0.78, recall 0.86), far above a rule baseline (58.9%). On a temporal split
   accuracy fell to 61.1%, showing drift. The most informative features were HTML
   link structure, domain age and certificate validity, not the URL string. Testing
   on real login pages revealed—and adding them to training reduced—a tendency to
   over-flag thin login-style pages."*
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
   (192.168.0.102/24, loopback only). Tools: Docker 28.5.2, SET, Apache 2.4.68,
   PHP 8.4.24, Python 3.14.7. Target: DVWA in Docker at 127.0.0.1:4280. Include the
   approved scope statement (only the VM is in scope; synthetic credentials only;
   phishing feeds read-only, GET, 1 req/s). Insert screenshot **01_scope**.
6. **Attack / test reproduction** — SET site-cloner copied the DVWA login page; SET
   served a look-alike at http://192.168.0.102 and captured synthetic credentials.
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

- Contribution table with percentages (names/IDs already provided — see §0).
- Related work: read the two papers, write the critique, add ≥3 sources from 2022+.
- Evaluation and Discussion prose (AI must not write these).
- Convert the report to an IEEE-formatted PDF; export the slides to PDF.
- Record the demo video (`..._Demo.mp4`).
- Take the remaining screenshots (§5).

---

## 8. Submission file names

`CAD_MiniProject_P2_2PAC_Report.pdf`, `CAD_MiniProject_P2_2PAC_Slides.pdf`,
`CAD_MiniProject_P2_2PAC_Code.zip` (or the repository link in the report appendix),
`CAD_MiniProject_P2_2PAC_Demo.mp4`. One team member uploads all files to the OCS
assignment page (due tomorrow morning).

---

## 9. Full development history (the whole project story)

A narrative of how the project was built — useful context for writing, and the
honesty points are good material for the Discussion. The students directed and
reviewed every step; AI assistance is logged in §11.

1. **Starting point.** The repository already had a Flask website and early ML
   experiments on the public **PhiUSIIL** dataset. Those scored ~100% accuracy —
   which turned out to be **data leakage in the dataset**. They were moved to
   `old_experiments/` and kept as an honesty example.
2. **Decision to rebuild.** An expected code-update archive was missing and the
   old experiments were tangled, so the detection pipeline was rewritten cleanly
   from scratch as the `ml/` package, reusing the existing SSRF-safe page fetcher
   and the URL/HTML feature extractors in `backend/`.
3. **Cleanup.** Removed an empty duplicate `web/` directory and Python caches;
   archived the leaky PhiUSIIL results under `old_experiments/results_leaky/`.
4. **Data sources (verified reachable).** Phishing — the OpenPhish community feed
   via its GitHub mirror (`openphish/public_feed`), whose **git history gives
   dated snapshots** (the honest substitute for waiting a real week). Legitimate —
   the Tranco top-sites list. Backup for volume — Phishing.Database.
5. **Collection.** 1000 phishing URLs (first-seen dates 29 Nov / 6 Dec / 13 Dec /
   20 Dec 2026) + 1000 legitimate URLs. HTML downloaded for **834 pages** at this
   stage (later 872, after the login-page fix in step 9); phishing sites are
   short-lived, so many were already dead. Domain features (whois age, TLS
   certificate) for all. Fetching was SSRF-guarded, GET-only, throttled to 1
   request/second, and never submitted a form.
6. **Leak #1 — URL scheme.** Legitimate URLs were stored as `http://domain` and
   phishing as `https://...`, so the raw `https` feature split the classes by an
   artefact of how the lists were built, not reality. It was dropped; the measured
   `has_valid_cert` is used instead.
7. **Leak #2 — URL length.** The first trained model hit a suspicious ~100%.
   Feature importances showed `path_length`/`url_length` dominating — because the
   legitimate URLs were homepages (no path) while phishing URLs were deep links.
   Those length features were dropped; the honest accuracy settled at ~0.86.
8. **Models.** Logistic Regression, Random Forest and **Gradient Boosting (best)**
   vs the website's hand-written rule baseline, with 5-fold cross-validation and
   class balancing. A separate drift model uses only URL+domain features so it
   still works when a phishing page is dead.
9. **Login-page generalisation fix.** Testing the honest model on *real* login
   pages showed it over-flagged them as phishing (the legitimate training data were
   homepages, not login pages). We added 42 real legitimate login pages and
   retrained; false positives on a held-out set fell from ~44% to ~22% (4 of 9 -> 2 of 9 login pages tested).
10. **Final results.** Gradient Boosting 0.846 accuracy (0.836 CV); rule baseline
    0.589; temporal drift split 0.611 (full numbers in §2).
10. **Attack (scope approved first).** DVWA was run in Docker as the target; SET's
    site cloner copied its login page; the clone was served at
    `http://192.168.0.102` and captured synthetic credentials. The clone's phishing
    tells (form action rewritten to the attacker, external resources hot-linked, no
    TLS) were documented.
11. **Website + deployment.** The trained model was integrated into the Flask site
    (an ML verdict beside the rule baseline, which is clearly labelled as a
    baseline); the UI was refreshed; the domain lookups were refactored into a
    shared `ml/domain.py`; and a Dockerfile + docker-compose + pinned requirements
    were added so the project runs with `docker compose up` — verified end-to-end
    (image built, container served the ML verdict). The small trained model is
    committed so ML works right after cloning.
12. **Review.** A full pass verified tests, imports, SSRF guards and a scan battery
    (legitimate 0%, phishing 98%), silenced noisy whois output, fixed stale
    references, and produced the figures and this document.

## 10. Complete commit history

24 commits; authorship reflects whose part each change belongs to (Emirkhan —
data/features/model/CLI/evaluation; Azimbay — lab/attack/security/website/Docker).

| Date | Author | Change |
|------|--------|--------|
| 2026-12-20 | Emirkhan | Initial project structure and documentation |
| 2026-12-20 | Emirkhan | Implement URL feature extraction module |
| 2026-12-20 | Azimbay | Add Flask scanning interface |
| 2026-12-20 | Azimbay | Improve scan error handling |
| 2026-12-20 | Emirkhan | Add phishing detection ML experiments |
| 2026-12-20 | Azimbay | Follow redirects safely with per-hop validation |
| 2026-12-20 | Emirkhan | Move early PhiUSIIL experiments to old_experiments |
| 2026-12-20 | Emirkhan | Redesign web interface |
| 2026-12-20 | Emirkhan | Archive leaky PhiUSIIL experiment results under old_experiments |
| 2026-12-20 | Emirkhan | Add ml/ data-collection, feature and training pipeline with CLI checker |
| 2026-12-20 | Emirkhan | Cache whois lookups per registered domain to speed up enrich |
| 2026-12-20 | Azimbay | Add lab scope statement and SET/DVWA attack runbook |
| 2026-12-20 | Azimbay | Document SET-cloned DVWA login page (form action, external resources, TLS) |
| 2026-12-21 | Emirkhan | Add report draft with factual sections |
| 2026-12-21 | Emirkhan | Add presentation outline |
| 2026-12-21 | Emirkhan | Remove URL-length leakage, add gradient boosting and cross-validation |
| 2026-12-21 | Emirkhan | Speed up enrich: skip TLS probe on dead hosts |
| 2026-12-21 | Emirkhan | Add final evaluation results and fill report/slides with metrics |
| 2026-12-22 | Emirkhan | Extract shared domain-feature lookups into ml/domain.py |
| 2026-12-22 | Azimbay | Add ML verdict to website, refresh UI, and Docker deployment |
| 2026-12-22 | Azimbay | Ship the trained model so the site runs with ML after clone |
| 2026-12-22 | Emirkhan | Polish after review: silence whois noise, fix stale references |
| 2026-12-22 | Emirkhan | Add report figures and PROJECT_HANDOFF.pdf brief |
| 2026-12-22 | Azimbay | Label the rule-based ring as a baseline |

## 11. AI-use log (full — for the report's AI-use appendix)

AI (Claude) was used for debugging help, explaining tool/library documentation,
scaffolding code that the students reviewed, and language editing. AI was **not**
used to invent results, write the Evaluation or Discussion sections, or cite
papers the students have not read. Every team member can explain any line of the
submitted code.

| Date | Directed by | What the AI did |
|------|-------------|-----------------|
| 2026-12-20 | Emirkhan | Read the assignment PDF (P2) and summarised the required scope. |
| 2026-12-20 | Emirkhan | Audited the project; removed empty `web/` tree and caches; archived leaky PhiUSIIL results. |
| 2026-12-20 | Emirkhan | Verified data sources (OpenPhish mirror, Tranco, Phishing.Database); installed python-whois. |
| 2026-12-20 | Emirkhan | Scaffolded the `ml/` collection/feature/training pipeline, reusing `backend/`. |
| 2026-12-20 | Emirkhan | Spotted and removed the `https`-scheme leak; validated the pipeline on a small sample. |
| 2026-12-20 | Azimbay | Gathered lab facts and drafted the scope statement and SET/DVWA attack runbook. |
| 2026-12-20 | Azimbay | Fetched the SET clone and wrote the clone analysis (form action, resources, TLS). |
| 2026-12-21 | Emirkhan | Drafted the report skeleton (factual sections); left Evaluation/Discussion for the team. |
| 2026-12-21 | Emirkhan | Drafted the presentation outline. |
| 2026-12-21 | Emirkhan | Found the URL-length leak (~100%); dropped it; added gradient boosting + CV. |
| 2026-12-21 | Emirkhan | Completed domain enrichment; produced final metrics; filled report/slides numbers. |
| 2026-12-22 | Emirkhan | Refactored domain lookups into `ml/domain.py`. |
| 2026-12-22 | Azimbay | Integrated the model into the website; refreshed UI; added Docker + pinned requirements. |
| 2026-12-22 | Emirkhan | Full review (tests, SSRF, scan battery); silenced whois noise; fixed stale references. |
| 2026-12-22 | Emirkhan+Azimbay | Generated figures and this PROJECT_HANDOFF document. |

---

## 13. Reading the results — plain-language guide (to help write §8–§9)

*This explains what each number means, so the students can write the Evaluation
and Discussion in their own words. The AI must not write those two sections; this
is explanation of the data, not the finished prose.*

**The four metrics (best model, Gradient Boosting):**
- **Accuracy 0.846** — of the 175 test pages, ~85% were labelled correctly.
- **Precision 0.779** — of the pages the model *called phishing*, 78% really were;
  the other ~22% were legitimate pages wrongly flagged (≈16% of the 105 legitimate
  test pages). (Precision is the share of the *flagged* set that is wrong, not the
  share of all legitimate pages.)
- **Recall 0.857** — of all the *real phishing* pages, 86% were caught; ~14% slipped
  through.
- **F1 0.816** — a single number balancing precision and recall.
- **Cross-validation 0.836 ± 0.046** — accuracy measured on 5 different splits; it
  stayed around 84% (±4.6%), so 0.85 is *not a fluke*.

**ML vs the rule baseline (the main story):**
- The hand-written rules got **accuracy 0.589** and, crucially, **recall 0.100** —
  they caught only ~10% of phishing. They rely on obvious signs (keywords, an IP in
  the URL, a password field), which modern phishing on shared hosts
  (blogspot/pages.dev, with a valid certificate) simply doesn't show.
- Live example: for `facebook-channel.blogspot.com` the rules scored 5/100 ("low
  risk") but the ML model scored 98% phishing. **ML catches what rules miss** —
  that is the project's headline.

**Drift ("does accuracy hold a week later?"):**
- Random split (no time gap): accuracy **0.690**. Temporal split (train on older
  phishing, test on the newest): accuracy **0.611** — about 8 points lower.
- Breakdown: **recall stays high (0.973 → 0.976)** but **precision falls
  (0.616 → 0.483)**. The model keeps *catching* new phishing, but on newer data it
  becomes *less sure* and flags more legitimate pages by mistake.
- **Caveat (be honest):** the two test sets have different class ratios — 50%
  phishing (random) vs 36% (temporal) — and precision drops when there is relatively
  more legitimate traffic, so part of the precision fall is a class-ratio effect,
  not pure drift. The accuracy drop is the cleaner drift signal.
- Conclusion: **accuracy does not fully hold over time** — the model drifts and
  would need periodic retraining. (Drift numbers are lower than the main model
  because this test uses URL+domain features only, so already-dead pages are kept.)

**Why these features (not the URL text):**
- The top features are page-structure and domain signals: `links_count`,
  `external_links_count`, `external_link_ratio` (a phishing login clone is a thin
  page with few links / borrowed external resources, unlike a real homepage),
  `domain_age_days` (phishing domains are younger), and the TLS certificate.
- We deliberately removed URL-length and raw `https` features because they were
  artefacts of how the data was built (see §9, the two leaks) — a good honesty and
  methodology point for the Discussion.

**Comparison with the reference-based papers (KnowPhish [1], Liu et al. [2]):**
- Those detectors recognise a **brand** (logo/layout matching). They can say *which*
  brand is being impersonated, but depend on knowing the brand in advance.
- Ours is **feature-based**: it needs no brand list and flags structural phishing
  signals, but it only says "phishing / legitimate", not which brand. So the two
  approaches catch different cases and are complementary.

**Honest limitations to mention (Discussion):**
- Only 872 pages had HTML (phishing URLs die quickly); classes are imbalanced
  (350 phishing vs 522 legitimate).
- Sampling bias: most legitimate URLs were Tranco homepages while phishing URLs
  were login/deep-link pages. We (a) dropped the URL-length features this created
  and (b) added 42 real legitimate login pages, which cut false positives on
  held-out login pages (9 tested) from ~44% to ~22% — but some residual bias may remain
  (`links_count` is still a top feature).
- whois data was missing for some domains.
- One run per model (mitigated by 5-fold cross-validation).
- The drift test uses dated OpenPhish snapshots as a substitute for a real
  prospective week — approved, but it is a substitute; its two test sets also have
  different class ratios (see Drift above).

## 12. Repository & how to run (for reference)

- **Repo:** https://github.com/emirkhanq/Phish-Hunter
- **Run the website (Docker):** `git clone … && cd Phish-Hunter && docker compose up --build` → http://localhost:5000
- **Run locally:** `pip install -r requirements.txt && python app.py` (and `python cli.py <url>`)
- **Rebuild the model:** `python -m ml.collect phish|legit|pages|enrich` then `python -m ml.train`
- **Tests:** `python -m pytest`
- **Key files:** `app.py` (website + ML verdict), `ml/` (pipeline), `backend/`
  (feature extractors), `cli.py` (checker), `docs/` (scope, runbook, report draft,
  slides outline, figures, this brief), `old_experiments/` (leaky PhiUSIIL, kept).
