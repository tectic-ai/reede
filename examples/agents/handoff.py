#!/usr/bin/env python3
"""Two agents. The editor may not read the library; it hands that to the researcher.

Both spend from one budget and report into one trace, so the receipts show who did what.

    python3 handoff.py
"""
import json

from governed import Reede, model, run_agent, tool
from library import POLICY, READ, SEARCH

HANDOFF = POLICY + """
[[resource_grants]]
resource = "agents/researcher"
actions = ["invoke"]
"""


def print_tree(node, depth=0):
    if node["kind"] in ("run", "tool"):
        print(f"{'  ' * depth}{node['kind']}: {node.get('agent') or node['name']}")
        depth += 1
    for child in node["children"]:
        print_tree(child, depth)


def main():
    with Reede(HANDOFF) as reede:
        def researcher(question):
            scripted = model(
                ("library/search", {"query": "ferry"}),
                ("library/read", {"url": "https://library.example.com/tickets"}),
                lambda results: results[-1]["text"],
            )
            return {"answer": run_agent(
                reede, "researcher", scripted, "Answer from the library only, in one sentence.",
                question, [SEARCH, READ])}

        scripted = model(
            ("agents/researcher", {"question": "What does the harbour ferry cost?"}),
            lambda results: f"Good to know: {results[-1]['answer']}",
        )
        print("\n" + run_agent(
            reede, "editor", scripted,
            "Write one friendly sentence for a visitor. Ask the researcher for the facts.",
            "Tell visitors what the ferry costs.",
            [tool("agents/researcher", "Ask the researcher one question.", researcher, question="string")]))

        print("\nWho did what")
        report = json.loads(reede.cli("ingest", "runs", "--out", str(reede.out)))
        for run in report["traces"][0]["runs"]:
            print_tree(run, 1)


if __name__ == "__main__":
    main()
