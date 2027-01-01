# Three agents under a policy

Each runs with one command, without a key or a network. You need Python 3.9 or newer and Rust.

```sh
python3 examples/agents/research.py                  # reads the one site it may read
python3 examples/agents/approval.py --approve Anna   # a refund that waits for a person
python3 examples/agents/handoff.py                   # two agents, one budget
```

| Example | What to look for |
|---|---|
| `research.py` | The agent picks a page on another host. The answer is `deny`, and the page is not used. |
| `approval.py` | 80 EUR is above the limit of 50, so the call is `needs_approval`. Leave `--approve` out and it asks you. |
| `handoff.py` | The editor may not read the library. The researcher does, inside the editor's call. |

The first run builds `reede` from this checkout. Every run starts `reede serve` on a free port, asks it
before each model and tool call, reports each step, stops it and verifies the receipts. The files stay in
the temporary directory named in the last line; the signing key is deleted.

## With a real model

Set a [Cortecs](https://cortecs.ai) key. The same agents then run on a real model, and prompts go to
`api.cortecs.ai`.

```text
CORTECS_API_KEY=... python3 examples/agents/research.py
```

The default model is `mistral-medium-3.5`; `CORTECS_MODEL` picks another one. `CORTECS_BASE_URL` points to another
endpoint that speaks the same chat format. A real model chooses its own steps, so the output differs from run to run.

## Make it yours

`governed.py` holds the loop and the calls to Reede, in one file without dependencies. `library.py` is a
made-up library; replace it with your own tools, and widen the policy at the bottom of it to match.

The policy is asked, not enforced: `reede serve` answers, and `call_tool` in `governed.py` obeys. Code that
skips `call_tool` is not stopped. A Rust host can put `reede::approval::ApprovalGateway` around its tools,
and the [sandbox](../../docs/sandbox.md) closes the network. Who approved is what the agent reported.

`reede serve` does not count a call that a person approved, so `governed.py` keeps its own total against the budget.

`agents_check.py` runs all of this and is part of the crate's tests.
