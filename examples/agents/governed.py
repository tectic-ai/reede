"""What the three example agents share: a local Reede, a model, and one agent loop.

Standard library only. `Reede` starts `reede serve` with a policy, asks it before every model and
tool call, reports every step as an OpenTelemetry span, and checks the signed receipts at the end.

Without CORTECS_API_KEY the model is a script, so nothing leaves this machine. With it, the same
agent runs on a real model at api.cortecs.ai.
"""
import contextlib
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

CHECKOUT = Path(__file__).resolve().parents[2]
MAX_TURNS = 8
# The local server is never reached through a proxy.
LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def post(opener, url, body, headers=None, timeout=30):
    request = urllib.request.Request(
        url, json.dumps(body).encode(), {"Content-Type": "application/json", **(headers or {})})
    with opener.open(request, timeout=timeout) as response:
        return json.load(response)


def build():
    """Build `reede` from this checkout, once, and return its path."""
    print("Building reede (REEDE_BIN skips this) ...", file=sys.stderr)
    done = subprocess.run(
        ["cargo", "build", "--quiet", "--locked", "-p", "reede", "--features", "ingest", "--bin", "reede",
         "--message-format", "json"], cwd=CHECKOUT, check=True, text=True, stdout=subprocess.PIPE)
    built = [json.loads(line).get("executable") for line in done.stdout.splitlines()]
    return next(path for path in built if path)


class Reede:
    """`reede serve` for one run. Leaving the block stops it and verifies the receipts."""

    def __init__(self, policy):
        self.policy = policy
        self.trace = secrets.token_hex(16)
        self.stack = []  # ids of the open spans, outermost first
        self.sealed = 0  # receipts we expect: one for each check and each span
        # `reede serve` counts the calls it allowed, not those a person approved later. So count both here.
        self.budget = int(re.search(r"^budget_credits = (\d+)", policy, re.M).group(1))
        self.spent = 0

    def __enter__(self):
        self.bin = os.environ.get("REEDE_BIN") or build()
        home = Path(tempfile.mkdtemp(prefix="reede-example-"))
        (home / "policy.toml").write_text(self.policy)
        self.out = home / "receipts"
        self.log = home / "serve.log"
        with self.log.open("w") as log:
            self.server = subprocess.Popen(
                [self.bin, "serve", "--listen", "127.0.0.1:0", "--out", str(self.out),
                 "--policy", str(home / "policy.toml")], stdout=log, stderr=subprocess.STDOUT)
        for _ in range(100):
            started = re.search(r"listening on (\S+).*public key: (\S+)", self.log.read_text(), re.S)
            if started:
                self.url, self.pubkey = started.groups()
                return self
            if self.server.poll() is not None:
                break
            time.sleep(0.1)
        self.stop()
        sys.exit(f"reede serve did not start:\n{self.log.read_text()}")

    def stop(self):
        self.server.terminate()
        self.server.wait()
        (self.out / "signing.key").unlink(missing_ok=True)

    def __exit__(self, failed, *_):
        self.stop()
        if not failed:
            self.verify()

    def cli(self, *args):
        return subprocess.run([self.bin, *args], check=True, text=True, stdout=subprocess.PIPE).stdout

    def verify(self):
        """Check the receipts against the key the server printed when it started."""
        print("\nReceipts")
        print(self.cli("ingest", "check", "--out", str(self.out), "--pubkey", self.pubkey), end="")
        print(self.cli("receipt", "verify", "--strict", "--chain", str(self.out / "chain.json"),
                       "--pubkey", self.pubkey, "--expected-tenant", "local", "--require-genesis",
                       "--expected-count", str(self.sealed)), end="")
        print(f"files: {self.out}")

    def check(self, kind, name, args, credits, host=None):
        """Ask before acting. An error here is raised, so an unanswered check stops the run."""
        digest = hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()
        body = {"kind": kind, "name": name, "est_credits": credits, "target_host": host,
                "args_digest": f"sha256:{digest}", "trace_id": self.trace, "span_id": self.stack[-1]}
        answer = post(LOCAL, f"{self.url}/api/v1/reede/check", body)
        self.sealed += 1
        if answer["decision"] != "deny" and self.spent + credits > self.budget:
            return {**answer, "decision": "deny", "reason": "over budget, counting approved calls"}
        if answer["decision"] == "allow":
            self.spent += credits
        return answer

    @contextlib.contextmanager
    def span(self, operation, name, **attributes):
        """Report one step. Yields the attributes; what you add to them is sealed, in clear text."""
        attributes = {"gen_ai.operation.name": operation, **attributes}
        span_id, parent = secrets.token_hex(8), self.stack[-1] if self.stack else ""
        self.stack.append(span_id)
        started = time.time_ns()
        try:
            yield attributes
        finally:
            self.stack.pop()
            encoded = [{"key": k, "value": {"intValue": str(v)} if isinstance(v, int) else {"stringValue": str(v)}}
                       for k, v in attributes.items()]
            post(LOCAL, f"{self.url}/v1/traces", {"resourceSpans": [{"scopeSpans": [{"spans": [{
                "traceId": self.trace, "spanId": span_id, "parentSpanId": parent,
                "name": f"{operation} {name}", "startTimeUnixNano": str(started),
                "endTimeUnixNano": str(time.time_ns()), "attributes": encoded}]}]}]})
            self.sealed += 1


class Script:
    """A stand-in model. Each turn is a tool call `(name, args)`, or a function that writes the answer
    from the tool results so far."""
    name = "scripted"

    def __init__(self, *turns):
        self.turns = iter(turns)

    def reply(self, messages, tools):
        turn = next(self.turns)
        usage = {"prompt_tokens": 0, "completion_tokens": 0}
        if callable(turn):
            results = [json.loads(m["content"]) for m in messages if m["role"] == "tool"]
            return {"role": "assistant", "content": turn(results)}, usage
        name, args = turn
        call = {"id": secrets.token_hex(4), "type": "function",
                "function": {"name": wire(name), "arguments": json.dumps(args)}}
        return {"role": "assistant", "content": None, "tool_calls": [call]}, usage


class Cortecs:
    """A real model behind an OpenAI-style chat endpoint, kept to providers in the EU."""

    def __init__(self, key):
        self.key = key
        self.name = os.environ.get("CORTECS_MODEL", "mistral-medium-3.5")
        self.url = os.environ.get("CORTECS_BASE_URL", "https://api.cortecs.ai/v1") + "/chat/completions"

    def reply(self, messages, tools):
        body = {"model": self.name, "messages": messages, "eu_native": True, "tools": [
            {"type": "function", "function": {"name": wire(t["name"]), "description": t["about"],
                                              "parameters": t["schema"]}} for t in tools]}
        answer = post(urllib.request.build_opener(), self.url, body,
                      {"Authorization": f"Bearer {self.key}"}, timeout=120)
        return answer["choices"][0]["message"], answer.get("usage", {})


def model(*script):
    key = os.environ.get("CORTECS_API_KEY")
    return Cortecs(key) if key else Script(*script)


def wire(name):
    return name.replace("/", "_")  # function names may not hold a slash


def tool(name, about, run, credits=1, host=None, **params):
    """`credits` and `host` are values, or functions of the arguments."""
    schema = {"type": "object", "required": list(params),
              "properties": {k: {"type": t} for k, t in params.items()}}
    return {"name": name, "about": about, "run": run, "credits": credits, "host": host, "schema": schema}


def check_arguments(schema, args):
    """A real model can send arguments that do not fit. JSON true is not a number here."""
    types = {"string": str, "integer": int}
    if set(args) != set(schema["required"]):
        raise ValueError(f"expected exactly {schema['required']}")
    for name, value in args.items():
        if type(value) is not types[schema["properties"][name]["type"]]:
            raise ValueError(f"{name} must be of type {schema['properties'][name]['type']}")


def call_tool(reede, chosen, args, approve):
    """Check, ask a person if the policy says so, run, report. Returns what the model gets to see."""
    known = lambda v: v(**args) if callable(v) else v
    with reede.span("execute_tool", chosen["name"], **{"gen_ai.tool.name": chosen["name"]}) as span:
        try:
            check_arguments(chosen["schema"], args)
            credits, host = known(chosen["credits"]), known(chosen["host"])
        except ValueError as error:
            span["reede.decision"] = "not_checked"
            return {"error": f"bad arguments: {error}"}
        answer = reede.check("tool", chosen["name"], args, credits, host)
        decision = span["reede.decision"] = answer["decision"]
        print(f"  {decision:<14} {chosen['name']} {json.dumps(args)}")
        if decision == "needs_approval":
            person = approve(chosen["name"], args) if approve else None
            span["approval.id"] = answer["approval_id"]
            span["approval.by"] = person or "nobody"
            if not person:
                return {"error": "a person did not approve this call"}
            reede.spent += credits
        elif decision != "allow":
            return {"error": f"refused: {answer['reason']}"}
        return chosen["run"](**args)


def run_agent(reede, name, model, instructions, task, tools, approve=None):
    """One agent: ask the model, run the tool it picks, repeat until it answers in words."""
    by_wire_name = {wire(t["name"]): t for t in tools}
    messages = [{"role": "system", "content": instructions}, {"role": "user", "content": task}]
    print(f"{name}: {task}")
    with reede.span("invoke_agent", name, **{"gen_ai.agent.name": name}):
        for _ in range(MAX_TURNS):
            with reede.span("chat", model.name, **{"gen_ai.request.model": model.name}) as span:
                answer = reede.check("model", model.name, messages, credits=1)
                if answer["decision"] != "allow":
                    raise RuntimeError(f"model call refused: {answer['reason']}")
                message, usage = model.reply(messages, tools)
                span["gen_ai.usage.input_tokens"] = usage.get("prompt_tokens", 0)
                span["gen_ai.usage.output_tokens"] = usage.get("completion_tokens", 0)
            messages.append(message)
            if not message.get("tool_calls"):
                return message["content"]
            for call in message["tool_calls"]:
                chosen = by_wire_name.get(call["function"]["name"])
                try:
                    args = json.loads(call["function"]["arguments"] or "{}")
                except ValueError:
                    args = None
                if chosen and isinstance(args, dict):
                    result = call_tool(reede, chosen, args, approve)
                else:
                    result = {"error": "no such tool, or arguments that are not a JSON object"}
                messages.append({"role": "tool", "tool_call_id": call["id"], "content": json.dumps(result)})
    raise RuntimeError(f"{name} gave no answer after {MAX_TURNS} turns")
