# Phish-Hunter — Presentation Outline

> ~10–12 slides for the live demo + talk. One idea per slide, few words, big
> visuals (screenshots). **[TEAM]** = your words; **[FILL AFTER TRAINING]** = real
> numbers. Build in PowerPoint/Google Slides/Beamer from this outline.

---

**1. Title**
Phish-Hunter: detecting phishing login pages from URL, HTML and domain features.
Emirkhan & Azimbay · Cyber Attacks and Defences · P2.

**2. The problem & our question**
- Phishing login pages steal credentials by imitating trusted sites.
- Cheap to make, short-lived → blocklists age fast.
- **Q:** which URL/HTML/domain features best separate phishing from legit, and
  does accuracy hold a week later?

**3. Lab & scope**
- One Kali VM. DVWA (docker) as target; SET as attacker.
- Isolated: only our VM in scope, synthetic creds, GET-only scraping at 1 req/s.
- *(screenshot 01_scope / topology diagram)*

**4. Attack — cloning a login page (SET)**
- SET site-cloner copied DVWA login in < 1 min; captured our test credentials.
- *(screenshot 03_set — "WE GOT A HIT")*

**5. What makes the clone "phishing"**
- Form action rewritten → posts to attacker.
- Resources hot-linked from the real host.
- No TLS (plain http).
- *(screenshot 04_original_vs_clone / 05_form_action)*
- → these are the signals our detector learns.

**6. Defence — data**
- ~1000 phishing (OpenPhish, dated snapshots) + ~1000 legit (Tranco).
- Safe collection: SSRF-protected fetch, every redirect checked, 1 req/s, GET-only.

**7. Defence — features (3 groups)**
- URL: length, IP-in-URL, subdomains, keywords, punycode…
- HTML: forms, password fields, external-link ratio, external form actions…
- Domain: whois age, valid TLS cert, free-CA flag…
- Dropped raw `https` (collection artifact) → avoid leakage.

**8. Defence — models**
- Logistic Regression, Random Forest, Gradient Boosting vs hand-written rules.
- Two models: full-feature (main) + URL+domain (drift-safe).

**9. Results**
- Gradient Boosting: **84.6%** accuracy (0.836 CV), recall 0.86.
- Rule baseline: **58.9%** (recall 0.10) → ML clearly wins.
- Test set 175 pages (70 phishing, 105 legit).
- Top signals: link structure, domain age, certificate.
- *(screenshot 07_train)*

**10. Drift — does it hold a week later?**
- Train on older phishing snapshots, test on the newest (~3 weeks).
- Accuracy **0.70 → 0.61**; recall stays ~0.98 but precision drops → more false
  alarms on new phishing. Drift is real.

**11. Comparison & limitations** — **[TEAM]**
- vs reference-based detectors KnowPhish [1], Liu et al. [2] (brand matching vs
  our feature-based approach).
- Limits: dead phishing URLs, class-construction bias, whois gaps.
- Honesty: two data leaks caught (PhiUSIIL dataset + URL-length → ~100%).
- Generalisation: real login pages were over-flagged; adding login pages to
  training cut this (~44% → ~22% false positives).

**12. Conclusion + live demo**
- One-line result + the CLI checker live: `python cli.py <url>`.
- *(demo video 08_cli / 09_web)*
