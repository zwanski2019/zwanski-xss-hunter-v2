# Contributing

Bug reports, fixes, new payloads and new checks are welcome.

## Dev setup

Python 3.10+.

```bash
git clone https://github.com/zwanski2019/zwanski-xss-hunter-v2
cd zwanski-xss-hunter-v2
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt pytest ruff
streamlit run xss_hunter_v2.py
```

## Before you open a PR

```bash
ruff check --select E9,F63,F7,F82 .
pytest -q tests
python examples/fixture_server.py &
python examples/demo_engine.py "http://127.0.0.1:8088/search?q=test"
```

CI runs the same steps on Python 3.10 to 3.13.

## Guidelines

- Test against `examples/fixture_server.py` or another local target. Extend the fixture when you add a check, so the behaviour is reproducible.
- A new payload or detection rule should come with the context it targets and why it is not already covered.
- No real targets, cookies, tokens or program names in code, tests, issues or screenshots.
- Keep the app a single file unless a split clearly helps; the Streamlit Cloud deployment runs `xss_hunter_v2.py` directly.

## Where things live

| Path | What it is |
|------|------------|
| `xss_hunter_v2.py` | The whole app: payloads, engine functions, Streamlit pages |
| `examples/` | Local fixture server and headless engine demo |
| `tests/` | Headless page smoke tests |
| `.streamlit/` | Streamlit config template (no secrets) |
