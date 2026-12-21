# Scope Statement — P2 Phish-Hunter

**Course:** Cyber Attacks and Defences · **Project:** P2 Phish-Hunter
**Team:** 2PAC — Kaldarbekov Emirkhan (240141041), Zhoodarov Azimbai (240141032)
**Date:** 2026-12-20
**Instructor approval:** Verbally approved by the instructor before any attack was
run (scope and the dated-snapshot drift substitute both approved).

## Lab environment

- A single laptop running a **Kali Linux** virtual machine (VirtualBox/VMware).
- Everything runs inside this one VM. No separate physical hosts are involved.

| Component | Detail |
|-----------|--------|
| Attacker / tooling | Kali VM, Social-Engineer Toolkit (SET) |
| Target | DVWA running in a local Docker container, bound to `127.0.0.1` |
| VM address | `192.168.0.107/24` (see note below) |
| OS / tools | Kali Rolling, Docker 28.5.2, Apache 2.4.68, PHP 8.4.24, Python 3.14.7 |

> **Network note.** The VM currently has a bridged address on
> `192.168.0.0/24`. To keep the lab isolated as the rules of engagement require,
> the attack is confined to the VM itself: DVWA is bound to loopback, and the
> cloned page is opened **only from the VM's own browser**. Switching the VM to a
> host-only adapter is recommended and noted as a limitation.

## In scope

- The team's own Kali VM only: `127.0.0.1` and the VM's own address
  `192.168.0.107`.
- The locally hosted DVWA instance (`http://127.0.0.1:4280`).
- Cloning the **DVWA login page** with SET's site cloner, and submitting
  **synthetic test credentials** to the clone from the VM's own browser.

## Out of scope (never touched)

- Any other host on `192.168.0.0/24`, the campus network, or the public internet.
- Any real user account, real password, or personal data.
- Any live third-party website (the phishing feed is only *read* as a URL list;
  pages are fetched read-only, GET-only, throttled to 1 request/second, and no
  form is ever submitted).

## Data handling

- Captured test credentials are synthetic and are **destroyed after grading**.
- Downloaded phishing HTML is kept out of version control and is treated as
  untrusted attacker content.
