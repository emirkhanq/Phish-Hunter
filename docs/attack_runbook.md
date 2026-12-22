# Attack Runbook — Cloning the DVWA Login Page with SET

Goal (assignment Part 1 — Attack): use SET's site cloner to copy a lab login
page (DVWA), then document what the cloned credential-harvesting page looks like:
its **form action**, its **external resources**, and its **missing TLS**.

Run everything inside the Kali VM. Scope is approved (see `scope_statement.md`).
Use only synthetic credentials. Do not expose the cloned page outside the VM.

---

## Step 1 — Start the DVWA target (Docker)

A working DVWA (with its MariaDB) already runs via Docker Compose on port
**4280** (containers `dvwa-dvwa-1` + `dvwa-db-1`). Make sure it is up:

```bash
sudo systemctl start docker          # if the daemon is not running
sudo docker ps | grep dvwa           # dvwa-dvwa-1 should be on 127.0.0.1:4280
```

Open `http://127.0.0.1:4280` in the VM's browser. Log in with `admin` /
`password`, then click **Create / Reset Database** if prompted. The login page is
at `http://127.0.0.1:4280/login.php` — this is the page we clone.

📸 **02_lab**: screenshot the running DVWA login page in the browser (address bar
+ page visible, with date/time).

> If port 80 is busy later (SET needs it), stop Apache first: `sudo systemctl stop apache2`.

---

## Step 2 — Clone the login page with SET

```bash
sudo setoolkit
```

Choose these menu options in order:

1. `1` → **Social-Engineering Attacks**
2. `2` → **Website Attack Vectors**
3. `3` → **Credential Harvester Attack Method**
4. `2` → **Site Cloner**
5. *IP address for the POST back in Harvester/Tabnabbing:* `192.168.0.106`
   (the VM's own address)
6. *Enter the URL to clone:* `http://127.0.0.1:4280/login.php`

SET now hosts a look-alike page on `http://192.168.0.106` and waits for input.

📸 **03_set**: screenshot the SET terminal showing the cloner running and the
"credential harvester is running" message (with date/time).

---

## Step 3 — Trigger it (synthetic credentials only)

In the VM browser open `http://192.168.0.106`. You should see a copy of the DVWA
login page. Type **fake** credentials, e.g. `testuser` / `Test123!`, and submit.

SET prints the captured username/password in its terminal. These are synthetic
and will be deleted after grading.

📸 **04_original_vs_clone**: one screenshot (or two side by side) showing the real
DVWA login (`127.0.0.1:4280/login.php`) next to the SET clone (`192.168.0.106`) —
they should look identical.

---

## Step 4 — Document the clone (what makes it a phishing page)

Save the clone's HTML so we can describe it in the report:

```bash
curl -s http://192.168.0.106 -o ~/evidence/clone_source.html
```

Then look for three things (Claude can help read this file and fill the table):

| Signal | What to look for in the clone |
|--------|-------------------------------|
| **Form action** | The `<form action=...>` no longer posts to DVWA; it posts back to the attacker (SET at `192.168.0.106`). |
| **External resources** | CSS/JS/images still loaded from the original origin (`127.0.0.1:4280`) instead of the page's own host — a tell-tale of a clone. |
| **Missing TLS** | The clone is served over plain `http://` with no certificate, while a real login should be `https://`. |

📸 **05_form_action**: screenshot the clone's HTML (e.g. `view-source:` in the
browser, or the file open in an editor) with the `<form action=...>` line visible.

---

## Step 5 — Clean up

```bash
# stop SET with Ctrl+C, then:
sudo docker stop dvwa && sudo docker rm dvwa
```

Keep the screenshots and `clone_source.html` in `~/evidence/`. Destroy the
captured synthetic credentials after grading.
