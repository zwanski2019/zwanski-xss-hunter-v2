<p align="center"><img src="assets/banner.svg" alt="XSS Hunter Pro v2" width="720"></p>

# XSS Hunter Pro v2

**A Streamlit workbench for authorised web testing: reflected/DOM XSS fuzzing, CORS and security-header audits, password-reset account-takeover checks, a payload lab and report drafts for HackerOne, Bugcrowd and Bug Bounty Switzerland.** Built by a bug bounty hunter for hunters who want one window instead of five scripts.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](requirements.txt)
[![Streamlit](https://img.shields.io/badge/UI-Streamlit-FF4B4B.svg)](https://zwanski-xss-hunter-v2.streamlit.app/)
[![CI](https://github.com/zwanski2019/zwanski-xss-hunter-v2/actions/workflows/ci.yml/badge.svg)](https://github.com/zwanski2019/zwanski-xss-hunter-v2/actions/workflows/ci.yml)
[![Last commit](https://img.shields.io/github/last-commit/zwanski2019/zwanski-xss-hunter-v2)](https://github.com/zwanski2019/zwanski-xss-hunter-v2/commits/main)
[![GitHub stars](https://img.shields.io/github/stars/zwanski2019/zwanski-xss-hunter-v2?style=social)](https://github.com/zwanski2019/zwanski-xss-hunter-v2/stargazers)

[Features](#features) • [Install](#install) • [Usage](#usage) • [How it works](#how-it-works) • [Contributing](#contributing)

**Live app:** [zwanski-xss-hunter-v2.streamlit.app](https://zwanski-xss-hunter-v2.streamlit.app/)

![Scanner engine run against the bundled local fixture](assets/demo.svg)

<sub>Real output of the scanner engine (the same functions the UI calls) against the deliberately vulnerable page in [`examples/fixture_server.py`](examples/fixture_server.py), which binds to 127.0.0.1. Reproduce it with the two commands at the top.</sub>

## Features

**XSS scanner**
- 78 payloads in 9 categories: basic reflected, event handlers, SVG, attribute breakout, DOM probes, WAF bypass, JSON/template breakout, blind XSS (OOB) and polyglots, plus 12 header-injection vectors (User-Agent, Referer, X-Forwarded-*, Origin and more).
- Context-aware reflection check: script, event handler, URL attribute, quoted attribute, HTML body, CSS and comment contexts, with encoded and partial reflections scored lower.
- Baseline response diffing and a confidence score per finding (MEDIUM ≥ 40, HIGH ≥ 70, CRITICAL ≥ 90).
- WAF fingerprinting for 13 vendors (Cloudflare, AWS WAF, Akamai, Imperva, Sucuri, F5 BIG-IP, Fastly, ModSecurity and others); in Stealth mode a mutation engine adds bypass variants for the detected WAF.
- Threaded fuzzing with a configurable delay, a scope allowlist (`target.com, *.target.com`) and extra headers for your program's tracking header.
- DOM XSS source-to-sink analysis (14 sources, 19 sinks) and parameter discovery from inline JavaScript.

**Other checks**
- **Security headers:** CSP (`unsafe-inline`, `unsafe-eval`, `data:`, wildcards), X-Frame-Options, X-Content-Type-Options, HSTS, CORS headers and cookie flags (HttpOnly, Secure, SameSite).
- **CORS:** five active origin tests (arbitrary origin, prefix/suffix tricks, self, `null`), flagged CRITICAL when reflected with credentials.
- **Password-reset ATO:** email parameter manipulation (arrays, separators, CRLF), HTTP parameter pollution, JSON key injection, Host header poisoning, token reuse, IDOR on reset endpoints, rate-limit bypass and email canonicalisation (plus addressing, dots, homoglyphs).

**Workflow**
- **Payload lab:** encoder/decoder (HTML entities, URL, double URL, Base64, Unicode, hex, charcode), blind XSS builder, WAF bypass generator and a searchable payload library.
- **Reports:** HackerOne, Bugcrowd, Bug Bounty Switzerland and generic Markdown templates, Markdown and JSON download.
- **AI assist (optional):** OpenRouter models for finding analysis, payload ideas and report drafts. Bring your own key.
- **Cheatsheet:** context guide, WAF evasion matrix, CSP bypass notes, DOM source/sink reference and a report-quality checklist.

## Install

Python 3.10+.

```bash
git clone https://github.com/zwanski2019/zwanski-xss-hunter-v2.git
cd zwanski-xss-hunter-v2
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
streamlit run xss_hunter_v2.py
```

The app opens at `http://localhost:8501`. No install needed to look around: the [live app](https://zwanski-xss-hunter-v2.streamlit.app/) runs the same code.

**AI (optional).** Set `OPENROUTER_API_KEY` in your environment before starting, or paste a key into the sidebar's password field. The app does not read `.streamlit/secrets.toml`; [`.streamlit/secrets.toml.example`](.streamlit/secrets.toml.example) is only a template, and `.streamlit/secrets.toml` is git-ignored. Never commit keys.

## Usage

**Try it safely first.** Start the bundled fixture and point the scanner at it:

```bash
python examples/fixture_server.py &          # vulnerable test page on 127.0.0.1:8088
streamlit run xss_hunter_v2.py               # then scan http://127.0.0.1:8088/search?q=test
python examples/demo_engine.py "http://127.0.0.1:8088/search?q=test"   # or run the engine headless
```

**XSS scan.** 🎯 Scanner → enter a URL with parameters (`https://target.example/search?q=test`) → pick a mode and payload categories → fill *Scope* and *Extra Headers* → **START SCAN**.

| Mode | What it tests | Speed |
|------|---------------|-------|
| Quick | URL parameters | fast |
| Standard | URL parameters + HTML forms | medium |
| Deep | URL + forms + header injection + crawled links | slow |
| Stealth | Deep + WAF bypass mutations for the detected WAF (raise the delay slider too) | slowest |

Every mode starts with WAF detection and a DOM source/sink pass over the page. The delay slider (0 to 2000 ms) and thread count apply to all modes.

**Password-reset ATO.** 🔐 Reset ATO → reset endpoint URL → victim and attacker emails (your own test accounts) → pick test categories → **RUN TESTS**.

**CORS.** 🔗 CORS Checker → API endpoint → **Test CORS**.

**AI.** 🤖 AI Assist → paste a finding or describe a scenario → analysis, payload suggestions or a report draft.

**Report.** 📋 Findings collects everything from the session; 📊 Report renders it in the template you pick.

## How it works

One Python file (`xss_hunter_v2.py`): a `requests` session with your cookies and headers, a scope check before every target, then per-module test functions (`fuzz_url_params`, `fuzz_forms`, `fuzz_headers`, `check_cors`, `audit_security_headers`, `test_reset_*`). The fuzzer sends a baseline request, injects each payload into each parameter from a thread pool, and scores the response by where and how the payload comes back. Findings live in Streamlit session state, so they stay in the browser session and are never sent anywhere unless you use AI assist, which sends the text you submit to OpenRouter.

Note: requests are sent with TLS verification off (`verify=False`) so self-signed staging hosts work. Keep that in mind on untrusted networks.

## Authorised use only

Scan only applications and accounts you own or are explicitly authorised to test, within the program's scope and rate limits. Run password-reset checks only against your own test accounts, never real users.

<details>
<summary><b>Safety, result quality and report redaction</b></summary>

Confirm the exact in-scope host, paths, test accounts and permitted intensity before scanning. Keep request rates low and stop if the target becomes unstable.

A reflected string, changed response or AI-generated explanation is not by itself proof of exploitable XSS or account takeover. Validate the execution context and impact with a harmless proof on a controlled test account. Review AI output manually and redact session tokens, personal data and response bodies before exporting reports.

The report editor is a drafting aid: edits in that editor do not change the Markdown download. Before sharing, open the downloaded Markdown in a text editor, remove session tokens, personal data, private hostnames, response excerpts and other sensitive evidence, then save and inspect the redacted copy. JSON export serialises the original findings and does not inherit those edits, so redact it separately. Never upload an unreviewed report from a private engagement.

Never commit API keys, cookies or live engagement data. Rotate any credential that has been committed or exposed.

</details>

## Contributing

Issues and PRs are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Include a minimal local reproduction (the fixture server is a good base), sanitized evidence and a test where possible. Security issues in the tool itself go through [private vulnerability reporting](SECURITY.md).

## Author

Mohamed Zwanski ([@zwanski2019](https://github.com/zwanski2019)) · [zwanski.bio](https://zwanski.bio) · [HackerOne](https://hackerone.com/zwanski) · [Bugcrowd](https://bugcrowd.com/zwanski)

## More tools by @zwanski2019

- [huntleash](https://github.com/zwanski2019/huntleash): scope firewall for AI hacking agents: live bug bounty scope enforced at the hook, the proxy and MCP
- [forkgap](https://github.com/zwanski2019/forkgap): find the forks, release branches and vendored copies a security fix never reached
- [patchsiblings](https://github.com/zwanski2019/patchsiblings): learn bug patterns from a repo's own security fixes and find the unfixed siblings at HEAD
- [racepwn](https://github.com/zwanski2019/racepwn): HTTP/2 single-packet race condition harness (last-byte sync)
- [ssrfmap](https://github.com/zwanski2019/ssrfmap): blind SSRF detection with Interactsh out-of-band callback correlation
- [subtak](https://github.com/zwanski2019/subtak): subdomain takeover verification scanner
- [routez](https://github.com/zwanski2019/routez): API route fuzzer with a recon playbook engine and web GUI

## License

MIT © Mohamed Zwanski ([@zwanski2019](https://github.com/zwanski2019))
