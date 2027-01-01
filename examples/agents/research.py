#!/usr/bin/env python3
"""A research agent that may read one site only. It tries another one and is refused.

    python3 research.py
"""
from governed import Reede, model, run_agent
from library import POLICY, READ, SEARCH


def answer(results):
    read = [r for r in results if "text" in r]
    return "\n".join(f"{r['text']} [{r['url']}]" for r in read)


def main():
    scripted = model(
        ("library/search", {"query": "ferry"}),
        ("library/read", {"url": "https://library.example.com/ferry"}),
        ("library/read", {"url": "https://library.example.com/tickets"}),
        ("library/read", {"url": "https://forum.example.net/ferry"}),  # not on the allowlist
        answer,
    )
    with Reede(POLICY) as reede:
        print("\n" + run_agent(
            reede, "researcher", scripted,
            "Answer from the library only. Name the address of every page you used. "
            "If a page is refused, go on without it.",
            "When does the harbour ferry run, and what does it cost?", [SEARCH, READ]))


if __name__ == "__main__":
    main()
