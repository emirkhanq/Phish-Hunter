# AI Use Log — Phish-Hunter (P2)

This log records how a generative AI assistant (Claude) was used on this
project, as required by the assignment. AI was used for debugging help,
explaining tool/library documentation, scaffolding code that we reviewed, and
language editing. AI was **not** used to invent results, write the Evaluation
or Discussion sections, or cite papers we have not read. Every team member can
explain any line of the submitted code.

| Date | Who directed it | What the AI did |
|------|-----------------|-----------------|
| 2026-12-20 | Emirkhan | Read the assignment PDF (P2) and summarised the required scope. |
| 2026-12-20 | Emirkhan | Audited the existing project; removed empty `web/` tree and Python caches; archived the leaky PhiUSIIL experiment results under `old_experiments/results_leaky/`. |
| 2026-12-20 | Emirkhan | Verified data-source availability (OpenPhish GitHub mirror, Tranco, Phishing.Database) and installed `python-whois`. |
| 2026-12-20 | Emirkhan | Scaffolded the `ml/` collection, feature and training pipeline, reusing the existing `backend/` feature extractors. |
| 2026-12-20 | Emirkhan | Spotted and removed a feature leak (raw `https` scheme was an artifact of how legitimate vs phishing URLs were built); validated the full pipeline end-to-end on a small sample. |
| 2026-12-20 | Azimbay | Gathered lab facts (VM address, tool versions) and drafted the scope statement and the SET/DVWA attack runbook for review. |
| 2026-12-20 | Azimbay | Fetched the SET-cloned login page and wrote the clone analysis (form action, external resources, missing TLS) comparing it with the original DVWA page. |
| 2026-12-21 | Emirkhan | Drafted the report skeleton with the factual sections (lab architecture, attack reproduction, countermeasure design, references); Evaluation and Discussion left for the team to write. |
| 2026-12-21 | Emirkhan | Drafted the presentation outline (slides), with results slides left as placeholders for the team. |
| 2026-12-21 | Emirkhan | Found a second data leak at training time (near-100% driven by URL-length artifacts of homepage-vs-deep-link sampling); dropped the contaminated length features, added gradient boosting + class balancing + cross-validation. Honest accuracy ~0.86. |
| 2026-12-21 | Emirkhan | Completed domain enrichment, produced final metrics (gradient boosting 0.86 accuracy, 0.85 CV; rule baseline 0.60; drift 0.70->0.61), and inserted the numbers into the report draft and slides. |
| 2026-12-22 | Emirkhan | Refactored the whois/TLS domain lookups into a shared `ml/domain.py` so the website, CLI and collector use identical feature code. |
| 2026-12-22 | Azimbay | Integrated the trained model into the website (shows an ML verdict beside the rule score), refreshed the UI, and added a Dockerfile + compose + pinned requirements so the project runs with `docker compose up`. |
| 2026-12-22 | Emirkhan | Full project/website review: verified tests, imports, SSRF guards, scan battery (legit 0%, phishing 98.7%); silenced noisy whois stderr; fixed stale 'Random Forest' references and the models README. |
| 2026-12-22 | Emirkhan+Azimbay | Generated report figures (metrics, drift, lab topology, pipeline) and a PROJECT_HANDOFF.pdf brief (all real numbers, figures, screenshot plan) for finishing the report and slides. |
| 2026-12-22 | Emirkhan | Tested the model on real login pages (it over-flagged them), added 42 legitimate login pages to training and retrained; false positives on held-out login pages fell ~44%->~22% (accuracy 0.862->0.846). Made enrich incremental. Updated figures, report, slides and handoff with the new numbers. |
