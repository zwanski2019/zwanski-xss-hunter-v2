"""Run the scanner engine of xss_hunter_v2.py headlessly against the local fixture.

    python examples/fixture_server.py &
    python examples/demo_engine.py http://127.0.0.1:8088/search?q=test

This is a demo of the same functions the Streamlit UI calls. It only accepts
loopback targets on purpose: use the app itself for authorised testing.
"""
import contextlib
import importlib.util
import io
import logging
import pathlib
import sys
from urllib.parse import urlparse

url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8088/search?q=test"
if urlparse(url).hostname not in ("127.0.0.1", "localhost", "::1"):
    sys.exit("demo_engine.py only runs against a local fixture (127.0.0.1 / localhost)")

logging.disable(logging.CRITICAL)
app = pathlib.Path(__file__).resolve().parent.parent / "xss_hunter_v2.py"
spec = importlib.util.spec_from_file_location("xss_hunter_v2", app)
xh = importlib.util.module_from_spec(spec)
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    spec.loader.exec_module(xh)  # Streamlit runs in bare mode; UI calls are no-ops

s = xh.make_session("", "X-Bug-Bounty: zwanski")
host = urlparse(url).hostname
print("[*] scope check:", "in scope" if xh.validate_scope(url, [host]) else "OUT of scope")
print("[*] WAF:", xh.detect_waf(url, s) or "none detected")
print("[*] security headers")
for status, name, msg in xh.audit_security_headers(url, s):
    print(f"    {status:<5} {name:<26} {msg}")
print("[*] CORS")
for f in xh.check_cors(url, s):
    print(f"    {f['severity']:<8} Origin: {f['origin']:<34} {f['note']}")
flat = [p for k in ("Basic Reflected", "Event Handlers", "SVG") for p in xh.PAYLOADS[k]]
res = xh.fuzz_url_params(url, s, flat, "", 0, 8, "")
res.sort(key=lambda r: (-r["confidence"], r["payload"]))
print(f"[*] fuzzed {len({r['param'] for r in res}) or 0} param(s) with {len(flat)} payloads -> {len(res)} reflections")
for r in res[:5]:
    print(f"[{r['severity']}] {r['param']}  conf={r['confidence']:<3} ctx={r['context']:<12} {r['payload'][:48]}")
