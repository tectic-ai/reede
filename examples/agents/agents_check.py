#!/usr/bin/env python3
"""Run every example agent and check what it did, from its output and its sealed receipts.

    REEDE_BIN=path/to/reede python3 agents_check.py

`tests/example_agents.rs` runs this. No key and no network: the "real model" is a local stub.
"""
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import approval
import governed

HERE = Path(__file__).resolve().parent


def run(script, *args, **env):
    clean = {k: v for k, v in os.environ.items() if not k.startswith("CORTECS_")}
    return subprocess.run([sys.executable, str(HERE / script), *args], env={**clean, **env}, text=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)


def sealed(output):
    """The checks and spans behind the receipts of a run."""
    receipts = Path(re.search(r"^files: (.+)$", output, re.M).group(1))
    assert not (receipts / "signing.key").exists(), "the signing key was left behind"
    return [json.loads(p.read_text()) for p in sorted(receipts.glob("spans/*.json"), key=lambda p: int(p.stem))]


class Agents(unittest.TestCase):
    def passes(self, script, *args, **env):
        done = run(script, *args, **env)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertRegex(done.stdout, r"VERIFIED: \d+ signed receipts")
        return done.stdout

    def test_research_reads_the_allowed_site_only(self):
        out = self.passes("research.py")
        self.assertRegex(out, r'deny +library/read \{"url": "https://forum\.example\.net')
        answer = out.split("\n\n")[1]
        self.assertIn("costs 9 EUR", answer)
        self.assertNotIn("Sundays", answer)

    def test_a_refund_waits_for_a_person(self):
        out = self.passes("approval.py", "--approve", "Anna")
        self.assertRegex(out, r"needs_approval +payments/refund")
        self.assertIn("Refunded 80 EUR.", out)
        self.assertIn('"Anna"', json.dumps(sealed(out)))

    def test_no_refund_without_a_person(self):
        for args in (["--reject"], []):  # [] has no terminal to ask on
            out = self.passes("approval.py", *args)
            self.assertIn("No refund: a person did not approve this call.", out)
            self.assertNotIn("Refunded", out)

    def test_approved_calls_count_against_the_budget(self):
        ran = []
        refund = governed.tool("payments/refund", "", lambda **args: ran.append(args) or {"ok": True},
                               credits=approval.cost, order="string", amount_eur="integer")
        with contextlib.redirect_stdout(io.StringIO()), governed.Reede(approval.POLICY) as reede:
            with reede.span("invoke_agent", "test"):
                results = [governed.call_tool(reede, refund, {"order": order, "amount_eur": 80}, lambda *_: "Anna")
                           for order in ("A-1", "A-2", "A-3")]
                governed.call_tool(reede, refund, {"order": "A-4", "amount_eur": True}, lambda *_: "Anna")
        self.assertEqual([args["order"] for args in ran], ["A-1", "A-2"])  # 200 credits: two of 80 fit
        self.assertIn("over budget", results[2]["error"])

    def test_the_researcher_runs_inside_the_editors_call(self):
        out = self.passes("handoff.py")
        self.assertIn("Good to know: A day ticket for the harbour ferry costs 9 EUR.", out)
        tree = out.split("Who did what\n")[1].split("\n\n")[0]
        self.assertEqual([line.strip() for line in tree.splitlines()], [
            "run: editor", "tool: agents/researcher", "run: researcher",
            "tool: library/search", "tool: library/read"])

    def test_with_a_key_a_real_model_drives_the_same_agent(self):
        seen = []

        class Stub(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append((self.path, self.headers["Authorization"], body))
                calls = [  # one bad argument name, one page off the allowlist, then an answer
                    ("library_search", {"address": "x"}), ("library_read", {"url": "https://forum.example.net/ferry"})]
                message = {"role": "assistant", "content": "done"}
                if len(seen) <= len(calls):
                    name, args = calls[len(seen) - 1]
                    message = {"role": "assistant", "content": None, "tool_calls": [
                        {"id": "c1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}
                reply = json.dumps({"choices": [{"message": message}],
                                    "usage": {"prompt_tokens": 7, "completion_tokens": 3}}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, *_):
                pass

        server = HTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        out = self.passes("research.py", CORTECS_API_KEY="test-key", CORTECS_MODEL="stub-model",
                          CORTECS_BASE_URL=f"http://127.0.0.1:{server.server_port}/v1", NO_PROXY="127.0.0.1")
        path, auth, body = seen[0]
        self.assertEqual((path, auth, body["model"], body["eu_native"]),
                         ("/v1/chat/completions", "Bearer test-key", "stub-model", True))
        self.assertEqual([t["function"]["name"] for t in body["tools"]], ["library_search", "library_read"])
        results = [json.loads(m["content"]) for m in seen[-1][2]["messages"] if m["role"] == "tool"]
        self.assertIn("bad arguments", results[0]["error"])
        self.assertIn("refused", results[1]["error"])
        self.assertNotIn("test-key", json.dumps(sealed(out)))


if __name__ == "__main__":
    unittest.main()
