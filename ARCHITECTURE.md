# AegisOps Architecture

## Pipeline

```
Incident (title, service, logs — untrusted)
   │
   ▼
Planner ──► LogAnalyst ──► RiskGuardian ──► Executor ──► Verifier
 plan        signals +      severity,        simulate /   hash-chain
             injection      hypothesis,      gate /       re-computation
             scan           actions+rollback block
   │              │              │              │              │
   └──────────────┴────── hash-chained trace (shared state) ─┘
```

## Design decisions

1. **Typed tools, not free text.** Log analysis returns `Signal{kind, evidence,
   weight}` objects. Severity is a deterministic function of signal weights, so
   the same input always yields the same score — testable and auditable.
2. **Policy separate from intelligence.** The RiskGuardian proposes; the
   Executor enforces policy (`observe` → simulate, `mitigate` → approval gate,
   `destructive` → hard block). An optional LLM may enrich explanations but
   cannot widen the action envelope.
3. **Untrusted input boundary.** Logs/tickets are scanned for instruction-like
   patterns (prompt injection, destructive commands, secret exfiltration).
   Matches are recorded as guardrail notes and the associated destructive
   action is blocked — the system demonstrates the attack in its own trace
   instead of obeying it.
4. **Tamper-evident trace.** Each step stores `prev_hash` and a SHA-256 hash of
   its canonical JSON. The Verifier recomputes the chain; any edited step
   invalidates verification (covered by a unit test).
5. **Failure handling.** Tool calls run through bounded retry with exponential
   backoff; the HTTP API caps payload sizes; the engine keeps an in-memory run
   history (state layer) and every report is exportable JSON.
6. **Two deployments, one logic.** `src/` is the Python engine + API server;
   `docs/index.html` is a dependency-free browser port deployed on GitHub
   Pages so judges can run the full pipeline with no setup or API key.

## Scaling path

- Swap the rule-based analyst for streaming log ingestion (Kafka/OTel) — the
  `Signal` interface stays the same.
- Persist traces to append-only storage; anchor periodic trace roots externally
  for third-party verifiability.
- Connect approved mitigations to real runbook executors (Kubernetes, cloud
  APIs) behind the same approval gate; keep destructive actions out of the
  autonomous envelope permanently.
- Multi-tenant: per-service policy profiles (risk thresholds, approvers).

## Testing

`python3 -m unittest discover -s tests -v` — severity scoring, approval gates,
destructive-action blocking (including when "approved"), injection scanning,
hash-chain tamper detection, retry recovery, empty-input behaviour.
