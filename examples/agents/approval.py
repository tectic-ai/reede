#!/usr/bin/env python3
"""A refund agent. Refunds above 50 EUR wait for a person.

    python3 approval.py                  # asks you
    python3 approval.py --approve Anna   # Anna says yes
    python3 approval.py --reject         # nobody says yes
"""
import argparse
import sys

from governed import Reede, model, run_agent, tool

ORDERS = {"A-17": {"customer": "Example GmbH", "paid_eur": 80}}

# One credit stands for one euro here.
POLICY = """
budget_credits = 200
hitl_above_credits = 50
egress_allowlist = []

[[resource_grants]]
resource = "orders/lookup"
actions = ["invoke"]

[[resource_grants]]
resource = "payments/refund"
actions = ["invoke"]

[[resource_grants]]
resource = "model/*"
actions = ["invoke"]
"""


def lookup(order):
    return ORDERS.get(order, {"error": "no such order"})


def refund(order, amount_eur):
    return {"refunded_eur": amount_eur, "order": order}  # call your payment provider here


def cost(order, amount_eur):
    if amount_eur <= 0:
        raise ValueError("amount_eur must be above 0")
    return amount_eur


def ask(name, args):
    """Show the person the exact call. Returns who approved it, or None."""
    if not sys.stdin.isatty():
        return None
    print(f"\n  The agent wants to call {name} with {args}")
    return input("  Your name to approve, or Enter to reject: ").strip() or None


def answer(results):
    last = results[-1]
    return f"Refunded {last['refunded_eur']} EUR." if "refunded_eur" in last else f"No refund: {last['error']}."


def main():
    options = argparse.ArgumentParser()
    choice = options.add_mutually_exclusive_group()
    choice.add_argument("--approve", metavar="NAME")
    choice.add_argument("--reject", action="store_true")
    chosen = options.parse_args()
    decided = chosen.approve or chosen.reject
    approve = (lambda name, args: chosen.approve) if decided else ask

    tools = [
        tool("orders/lookup", "Look up an order by its number.", lookup, order="string"),
        tool("payments/refund", "Refund an order, in whole euros.", refund, credits=cost,
             order="string", amount_eur="integer"),
    ]
    scripted = model(
        ("orders/lookup", {"order": "A-17"}),
        ("payments/refund", {"order": "A-17", "amount_eur": 80}),
        answer,
    )
    with Reede(POLICY) as reede:
        print("\n" + run_agent(
            reede, "refunds", scripted,
            "Look the order up, then refund what the customer paid. Try a refund once only.",
            "Order A-17 never arrived. Please refund it.", tools, approve))


if __name__ == "__main__":
    main()
