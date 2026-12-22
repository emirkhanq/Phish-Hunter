# Cloned Login Page — Analysis

What a SET-cloned credential-harvesting page looks like, compared with the real
DVWA login page it copies. This is the evidence for assignment Part 1 (Attack).

- **Tool:** Social-Engineer Toolkit (SET), Credential Harvester → Site Cloner.
- **Original page cloned:** `http://127.0.0.1:4280/login.php` (local DVWA).
- **Clone served by SET at:** `http://192.168.0.102/` (the VM's own address).
- **Saved clone source:** `evidence/clone_source.html` (1.3 KB).

## Original vs clone

| Signal | Original DVWA | SET clone |
|--------|---------------|-----------|
| Form action | `<form action="login.php" method="post">` — posts back to the site's own login handler | `<form action="index.html" method="post">` — SET rewrote it so the submitted credentials go to the harvester (the attacker), not to DVWA |
| External resources | CSS/images loaded from the site's own origin | CSS and the logo are loaded from the **original** host (`http://127.0.0.1:4280/dvwa/css/login.css`, `.../login_logo.png`) while the page itself is served from `192.168.0.102` — a host mismatch typical of a clone |
| TLS | n/a (lab) | Served over plain `http://` with **no certificate**; a genuine login page would be `https://` |

## The three phishing tells (as the assignment asks)

1. **Form action** — changed to send the typed username/password to the attacker
   instead of the legitimate login endpoint.
2. **External resources** — the look is borrowed by hot-linking the victim site's
   own stylesheet and logo from a different host than the page is served on.
3. **Missing TLS** — the harvesting page has no HTTPS certificate.

## Link to the defence

These are exactly the kinds of features the defence model uses: an external /
cross-host form action (`external_form_actions_count`), the ratio of external
resources (`external_link_ratio`), and the absence of a valid certificate
(`has_valid_cert`). The attack therefore produces the very signals the detector
is trained to catch.
