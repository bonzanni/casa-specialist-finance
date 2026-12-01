# tx-classifier

The intelligence half of transaction classification for the finance
specialist. A single skill — no server, no storage, no MCP config. The
deterministic half (rule engine, queue, workflow tags, notes) lives in
the sibling bank-feed plugin, whose primitives hold all of this
workflow's durable state.

## Install

Bundled: this plugin is a `plugin/implementation` dependency of the
finance specialist component (`manifest.json`), installed and upgraded
with the bundle exactly like bank-feed. There is nothing to
`plugin_add`; casa publishes it as an owned registry entry
(`finance.tx-classifier`) locked to `specialist:finance`. bank-feed is
always present by construction (same bundle), and the role's existing
`requires: {plugins: [bank-feed], ...}` launch gate keeps the specialist
from ever running without the substrate.

## Working through the whole queue

The manifest declares nothing to casa. Asked in conversation to classify
everything that is waiting, the specialist starts a helper of its own chat
in the background, with one fixed task that puts the skill in its
whole-queue mode, and ends its turn. The helper works the queue in chunks
of 25 rows until the workable queue is empty, runs the batch-close sweep
and ends with the batch-close report as its result. Where no helper can be
started, the specialist works the first 25 rows inline and says how many
remain. The finance specialist this plugin ships in needs **casa v0.390.0
or later**, for its schedules (`docs/reference/casa-compatibility.md`).

## Role grants it relies on

`role/role.yaml` `tools.allowed` carries `WebSearch` (evidence-ladder
rung 3, counterparty lookups only) and casa's memory reads,
`mcp__casa-framework__search_memory`, `…__open_memory` and
`…__browse_memory_day` (rung 2, casa memory) — shipped in this same
bundle. The memory reads need casa v0.347.0 or later; an older casa
refuses the bundle at inspection. If a tool is missing from a session,
the skill skips that rung.

## Cadence

Neither plugin can schedule. Create a resident reminder; recommended
text is in the skill's "Recommended reminder" section.

## Tests

Part of the repo suite: `tests/test_tx_classifier.py` pins the artifact
shape and the skill's contract seams against shipped bank-feed spellings.
The workflow's real validation is the scenario walkthrough and live use.
