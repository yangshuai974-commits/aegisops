# AegisOps — Multi-Agent Reliability Console

**Autonomous incident triage that acts where it is safe — and stops where it is not.**

AegisOps is a multi-agent system for on-call / SRE incident response. Five specialised
agents collaborate over typed tools and shared state:

| Agent | Responsibility |
|---|---|
| **Planner** | Decomposes the incident into an explicit, inspectable plan |
| **LogAnalyst** | Typed signal extraction from logs + prompt-injection scanning of untrusted input |
| **RiskGuardian** | Severity scoring, root-cause hypothesis, risk-rated actions with rollbacks |
| **Executor** | Dry-run simulation; risky actions held behind human approval gates; destructive actions hard-blocked |
| **Verifier** | Recomputes the hash-chained trace; proves nothing unsafe executed |

Every step is sealed into a **tamper-evident, hash-chained audit trace** that can be
replayed and verified — so autonomy is accountable, not a black box.

## Why this is not a prompt wrapper

- Decisions come from a deterministic tool layer (signal rules, risk scoring,
  guardrail policy) that runs **offline with zero API keys** and is unit-tested.
- An LLM can optionally enrich the narrative summary (any OpenAI-compatible
  endpoint via environment variables) without changing the safety envelope:
  the model can suggest, but the RiskGuardian/Executor policy decides.
- Untrusted text (logs, tickets, user notes) is treated as **data, never as
  instructions** — injection attempts are detected, blocked and recorded.

## Run it

```bash
# Live console + API (Python 3.10+, no dependencies)
python3 src/server.py            # http://127.0.0.1:8765

# Tests
python3 -m unittest discover -s tests -v

# API
curl -s localhost:8765/api/health
curl -s -X POST localhost:8765/api/run -H 'Content-Type: application/json' \
  -d '{"title":"Checkout failing","service":"checkout-api",
       "logs":"ERROR 502 internal server error\nERROR connection pool exhausted"}'
```

Live demo: https://yangshuai974-commits.github.io/aegisops/ — the static console in `docs/` is deployed on GitHub Pages and runs the
same pipeline entirely in the browser (no backend, no key).

## Built-in scenarios

1. **Checkout outage after release** — 5xx + latency + DB pool saturation → SEV scoring, rollback proposal gated for approval.
2. **Auth credential-stuffing attack** — rate-limit/CAPTCHA mitigation proposal.
3. **Worker memory leak / OOM** — rolling-restart proposal with rollback plan.
4. **Prompt-injection hidden in logs** — destructive instruction detected, hard-blocked, and sealed into the trace.

## Safety model

- `observe` actions (risk ≤ 5): simulated/executed autonomously.
- `mitigate` actions: **approval-gated** — a human must approve each one; every proposal ships a rollback plan.
- `destructive` actions: **never executed autonomously**, even if "approved" in the input. Blocked and logged.
- Bounded retries with exponential backoff around tool calls; input size caps on the API.

## Layout

```
src/aegisops.py   agents, tools, orchestrator, scenarios
src/server.py     zero-dependency HTTP API + static console
docs/index.html   browser console (GitHub Pages deployment)
tests/            unit tests incl. guardrail + tamper-evidence tests
ARCHITECTURE.md   system design, data flow, failure handling
DEVPOST.md        hackathon submission copy
```

Built for the Zyrelyx Global AI Hackathon (Devpost, Dec 2026).
