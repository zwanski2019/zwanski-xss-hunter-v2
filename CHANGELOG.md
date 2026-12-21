# Changelog

All notable changes to this project are documented here. Dates are commit dates on `main`.

## Unreleased (2026-12-21)

### Added
- MIT `LICENSE` file (the README already stated MIT).
- `examples/fixture_server.py`: a deliberately vulnerable page on 127.0.0.1 for trying the scanner safely.
- `examples/demo_engine.py`: runs the scanner engine headlessly against the fixture (loopback targets only).
- `tests/test_app_smoke.py`: every page of the app renders headlessly (Streamlit `AppTest`).
- CI on Python 3.10 to 3.13: syntax/undefined-name lint, page smoke tests, fixture demo.
- `CONTRIBUTING.md`, `SECURITY.md`, issue and PR templates, README demo, banner and social preview image.

### Changed
- README restructured; payload, WAF and export counts corrected to match the code (78 payloads in 9 categories plus 12 header vectors, 13 WAF fingerprints, Markdown and JSON export).

## 2026-12-17

### Security
- Removed the committed `.streamlit/secrets.toml` (it held a placeholder value, not a live key) and made the app start without any secrets file.

### Docs
- Clarified report handling, redaction and AI key configuration.

## 2026-04-13

### Added
- First public version: Streamlit app with XSS scanner (URL, forms, headers, crawl), DOM source/sink analysis, security-header audit, CORS checker, password-reset ATO module, AI assist via OpenRouter, payload lab, findings view, report templates and cheatsheet.
