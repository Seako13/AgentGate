# AgentGate — Technical Implementation Document

**Version:** 2.0
**Purpose:** Bridge between the Requirements & Business Rules specification and actual code, organized by build phase.
**Status:** Corrections from v1.0 applied — see Section 1 before writing any code that touches risk scoring.

---

## 1. Corrections Applied From v1.0 (read this first)

### 1.1 The score-fusion gap (the big one)

v1.0's pipeline was `classify → correlate → risk → threat intel → honeypot → enforce → alert` — but two different modules each produce something called `risk_score` (the correlation engine's arithmetic score, and the LLM's own 0–100 output field), and nothing said which one `risk_bands.get_band()` actually receives.

**Resolution:** the **correlation engine's score is authoritative**. It already needs to exceed 100 (the Critical band is defined as "80–100+"), which the LLM's own bounded 0–100 field can't do, so it's the only one that fits the band definitions as written. The LLM's `risk_score` field is retained for the audit trail and reasoning trace, and is **not** passed to `get_band()`. Its actual job: the feedback loop (`feedback_loop.py`) compares it against the correlation score, and flags the incident for human review if they diverge by more than a configurable margin. That gives the LLM's own score a real purpose — catching cases where the LLM's contextual read of an event disagrees sharply with the mechanical correlation math — instead of it being an orphaned, unused field.

Corrected pipeline: `classify → correlate (→ risk_score) → threat_intel (→ known_malicious) → apply floor rule → get_band(risk_score) → llm_reasoner (advisory + divergence check) → honeypot_router (if Critical) → enforcement → alert`.

### 1.2 New rule formalized: known-malicious floor

v1.0 introduced `KNOWN_MALICIOUS_FLOOR = 50` in a config default without adding the rule anywhere in the Requirements & Business Rules spec. It's a good rule — it stops a confirmed-malicious IP with a low local correlation score from being waved through as Informational — so it's kept, but it's now explicit: **if `threat_intel.known_malicious` is true, floor the correlation score to 50 (the bottom of Contain) before calling `get_band()`.** This needs to be added to the business-rules markdown doc as an amendment to Section 4/8 — flagging that as an action item, not doing it silently in code.

### 1.3 Honeypot data retention — decision made, not defaulted

The business-rules doc explicitly left honeypot retention as an open question. v1.0's `RETENTION_DAYS = 30` picked a number without flagging it as a decision. It's kept as the working default here, but **this is a placeholder pending an actual legal-compliance answer in Section 8 of the proposal** — don't treat the number in `config.py` as a settled decision just because it's typed into a dataclass.

### 1.4 Accuracy-improvement threshold — comparison made explicit

v1.0's `REQUIRED_ACCURACY_IMPROVEMENT: float = 0.0` didn't say whether a tied model deploys. **Fixed: strictly greater-than.** A retrained model deploys only if `new_accuracy > current_accuracy`; an exact tie does not deploy. This matches the spec's "never deploy a regression" — a tie isn't an improvement, so it doesn't count as one.

### 1.5 Mobile alert boundary — fixed to match the Critical band definition

The Critical band is inclusive of 80 ("80–100+"). v1.0's `MobileAlertConfig.MIN_RISK_SCORE = 80` didn't say whether the check was `>` or `>=`, meaning a score of exactly 80 was Critical but silently didn't trigger a text. **Fixed: the check is `risk_score >= 80`,** consistent with the band's own inclusive boundary.

### 1.6 Threat intel outage handling — no longer silently caches a false negative

v1.0's fallback, on total API failure, cached `ThreatIntelResult(False, ...)` for the full 24-hour TTL — meaning a real intelligence outage would mark an IP "confirmed clean" for a full day, even after the feeds recovered. **Fixed:** on total failure, return an `intel-unavailable` result, log it as such in the audit trail, and do **not** cache it — the next event from that IP re-queries the feeds rather than trusting a stale failure.

---

## 2. Project Structure

```
agentgate/
├── src/
│   ├── __init__.py
│   ├── event_severity.py      # Phase 2 — event classification & severity
│   ├── correlation_engine.py  # Phase 2 — multi-vector correlation
│   ├── risk_bands.py          # Phase 3 — risk → action mapping
│   ├── threat_intel.py        # Phase 3 — VirusTotal/AbuseIPDB/Shodan
│   ├── llm_reasoner.py        # Phase 3 — Groq integration
│   ├── honeypot_router.py     # Phase 4 — honeypot decision table
│   ├── enforcement_engine.py  # Phase 4 — action execution
│   ├── feedback_loop.py       # Phase 5 — retraining logic
│   ├── mobile_alerts.py       # Phase 5 — Telegram alerts
│   ├── config.py              # All thresholds in one place
│   └── main.py                # Orchestrator
├── dashboard/
│   ├── app.py                 # Phase 5 — Flask server
│   ├── static/
│   └── templates/
├── honeypot/
│   └── cowrie/                # Phase 4 — Cowrie configuration
├── simulator/
│   └── attack_scripts/        # Phase 2 — synthetic attack generators
├── tests/
│   ├── test_event_severity.py
│   ├── test_correlation.py
│   ├── test_risk_bands.py
│   ├── test_honeypot_router.py
│   ├── test_threat_intel.py
│   └── test_feedback_loop.py
├── data/
│   ├── mitre_mapping.json
│   └── model.pkl
├── docker-compose.yml
├── Dockerfile
└── requirements.txt
```

### Dependency graph (unchanged from v1.0, still the build order within a phase)

```
event_severity.py
       ↓
correlation_engine.py
       ↓
threat_intel.py ──→ (known-malicious floor applied) ──→ risk_bands.py
       ↓                                                      ↓
llm_reasoner.py (advisory + divergence check)         honeypot_router.py
       ↓                                                      ↓
                    enforcement_engine.py
                           ↓
       mobile_alerts.py ←── feedback_loop.py
                           ↓
              main.py + dashboard/app.py
```

**Rule, unchanged:** never implement a module until its dependencies are done and tested.

---

## 3. Build Phases

This is the section that answers "what is Phase 2" — each phase below matches the timeline already committed to in the proposal (Section 6), broken into concrete build activities.

### Phase 1 — Research & Design (Months 1–2)

No code yet. This phase produces the documents and decisions everything else depends on.

- [ ] Finalize the Requirements & Business Rules spec (done) and amend it with the known-malicious floor rule (Section 1.2 above)
- [ ] Resolve the honeypot retention-period question for real (Section 1.3) — check whether the Data Protection Act (2024) implies a number, or set one deliberately
- [ ] Acquire and inspect the CICIDS 2017 dataset; confirm feature columns match what `event_severity.py` will need to produce
- [ ] Set up the GitHub repository, branch strategy, and CI skeleton (even just "run pytest on push")
- [ ] Register for Groq, VirusTotal, AbuseIPDB, and Shodan API keys; confirm free-tier rate limits against expected event volume
- [ ] Legal/compliance mapping: honeypot passive-only conduct rules reviewed against the Cybercrime Act — document the "no specific Botswana jurisprudence" hedge from the proposal's Section 8 as a formal note, not just prose
- [ ] Deliverable: System Architecture Document (already drafted in the proposal; finalize it)

### Phase 2 — Data Pipeline, Correlation & Attack Simulation (Months 3–4)

Everything needed to turn raw logs into scored, correlated events — nothing downstream of this exists yet, so there's nothing to wire this into except tests.

- [ ] Write `config.py` with every threshold from the business-rules spec (Section 2.1 of this doc)
- [ ] Write `event_severity.py`:
  - `Event` dataclass and `EventType` enum
  - `parse_auth_log()` — SSH authentication log parser
  - `parse_nginx_log()` — web access log parser, including SQL-injection signature matching
  - `parse_network_traffic()` — Scapy-based packet parser
  - `classify_event()` as the single entry point all three parsers feed into
  - Unit tests for each parser against sample log fixtures
- [ ] Write `correlation_engine.py`:
  - Group-by-IP, 5-minute rolling window (per IP, not global)
  - Coordinated-attack detection (≥2 distinct event types)
  - Single-vector escalation detection (≥3 same-type events, no second type)
  - Apply the ×1.5 / ×1.2 / ×1.0 multiplier per Section 1.1 of the business-rules spec, mutually exclusive
  - Unit tests covering all three scenarios from the proposal's worked example table (coordinated, single-vector, isolated)
- [ ] Write attack simulation scripts (`simulator/attack_scripts/`): SSH brute-force, port scan, SQL injection, low-rate DoS, and a coordinated multi-vector scenario combining the first three against one source IP
- [ ] Integration test: run each simulation script through ingestion + correlation end-to-end and confirm the resulting score matches hand-calculated expectations
- [ ] **Deliverable:** log ingestion pipeline, correlation engine, and attack simulation scripts — all independently unit-tested and integration-tested against each other before Phase 3 starts

### Phase 3 — AI/ML Core & Threat Intelligence (Months 5–6)

Everything that decides *how dangerous* a correlated event is, and *how much is already known about it*.

- [ ] Train the ML anomaly detector (Random Forest + Isolation Forest) on CICIDS 2017; hold out 20% for testing
- [ ] Write `threat_intel.py`: VirusTotal/AbuseIPDB/Shodan lookups in order, 24-hour per-IP cache, short-circuit on first positive match, and the corrected outage behavior from Section 1.6 above (no caching a failure as a false negative)
- [ ] Write `risk_bands.py`: `get_band()` taking the correlation engine's score (per the fusion rule in Section 1.1), applying the known-malicious floor (Section 1.2) before banding
- [ ] Write `llm_reasoner.py`: prompt construction, Groq API call, output-contract validation (`classification`, `mitre_tactic`, `mitre_technique`, `risk_score`, `reasoning`, `recommended_action`), fallback to ML-only scoring on validation failure, and the divergence check against the correlation score (Section 1.1)
- [ ] Unit tests: `risk_bands.py` against known scores at each boundary (19/20, 49/50, 79/80); `threat_intel.py` cache-hit, cache-miss, and outage paths; `llm_reasoner.py` against both valid and deliberately malformed mock LLM responses
- [ ] **Deliverable:** trained model, Groq integration with a validated output contract, and threat intelligence integration with correct caching and outage behavior

### Phase 4 — Zero-Trust Engine, MITRE Mapping & Honeypot (Months 7–8)

Everything that decides *what to do* about a scored event, including the honeypot's override of the standard enforcement ladder.

- [ ] Write `honeypot_router.py` as a full decision table (all four risk/known-malicious combinations, no if/elif silent fallthrough) per Section 5 of the business-rules spec
- [ ] Write `enforcement_engine.py`: `block_ip()`, `revoke_jwt()`, `micro_segmentation()`, `interface_shutdown()`, each logged with timestamp and reasoning; human-approval stub (a dashboard button) for Critical-band shutdown/segmentation actions in the lab environment
- [ ] Wire the Section 4-vs-Section 5 precedence rule explicitly: for Critical-band events, call `honeypot_router` first; only fall through to the standard enforcement ladder if it returns "no honeypot"
- [ ] Deploy Cowrie honeypot: fake credentials, fake files, passive-only configuration (no active enticement), session auto-termination at 30 minutes or first privilege-escalation/exfiltration attempt
- [ ] Build the MITRE ATT&CK JSON mapping file covering every simulated attack type from Phase 2, including the coordinated multi-vector scenario
- [ ] Integration test: feed each Phase 2 simulation through the full risk → threat-intel → band → honeypot-or-enforcement path and confirm the action taken matches the decision tables by hand
- [ ] **Deliverable:** enforcement engine, honeypot deployment and routing logic, and complete MITRE mapping — all integrated and tested against the Phase 2 attack scenarios

### Phase 5 — Feedback Loop, Dashboard & Alerts (Months 9–10)

Everything that closes the loop and makes the system observable.

- [ ] Write `feedback_loop.py`: incident labeling (TP/FP/FN), the LLM-vs-correlation divergence flag from Section 1.1, retrain trigger at ≥50 validated incidents, and the corrected strictly-greater-than deployment check from Section 1.4
- [ ] Write `mobile_alerts.py`: Telegram Bot API integration, the corrected `>= 80` boundary from Section 1.5, fixed-format message content, delivery-time logging
- [ ] Build the Flask + Socket.IO dashboard: live threat feed, MITRE mapping view, AI reasoning traces (including flagged LLM/correlation divergences), enforcement history, honeypot activity log, full audit log, one-click PDF report generation
- [ ] Write `main.py`: wire every module from Phases 2–5 into the corrected pipeline order from Section 1.1
- [ ] End-to-end test: run all Phase 2 attack simulations through the complete system and confirm dashboard, alerts, and audit log all reflect the correct outcome
- [ ] **Deliverable:** feedback loop, mobile alerting, real-time dashboard, and full end-to-end orchestration

### Phase 6 — Dockerization, Testing & Submission (Months 11–12)

- [ ] Write `Dockerfile`(s) and `docker-compose.yml` covering backend, dashboard, and honeypot containers
- [ ] Run the full test suite and the success metrics from the proposal's Section 9 (detection accuracy, false positive rate, latency, MITRE mapping accuracy, honeypot TTP capture rate, feedback loop improvement, mobile alert latency, uptime) against a sustained test run
- [ ] Light penetration testing against the lab deployment (not production, per the proposal's scope)
- [ ] Write the final technical report, record the demo video, clean up and publish the GitHub repository
- [ ] **Deliverable:** Dockerized system, full evaluation results, final report, demo video, public repository

---

## 4. Module Specifications (reference — corrected from v1.0)

*(Same module-by-module detail as v1.0 — `config.py`, `event_severity.py`, `correlation_engine.py`, `risk_bands.py`, `honeypot_router.py`, `llm_reasoner.py`, `threat_intel.py`, `enforcement_engine.py`, `feedback_loop.py`, `mobile_alerts.py`, `main.py` — with the six corrections from Section 1 applied throughout. Ask if you want this section fully re-expanded with corrected code skeletons inline; it's kept as a reference pointer here to avoid duplicating the phase breakdown above.)*

---

## 5. Verification Checklist

| Module | Test | How to Verify |
|---|---|---|
| `event_severity.py` | Parse auth.log, Nginx logs | Run test file with sample logs |
| `correlation_engine.py` | 5-min window, coordinated + single-vector detection | Run with synthetic events; check against worked-example table |
| `threat_intel.py` | Cache hit/miss/outage behavior | Query known IPs; force an API failure and confirm no false-negative caching |
| `risk_bands.py` | Band mapping incl. known-malicious floor | Feed known scores at each boundary; feed a low score with `known_malicious=True` |
| `llm_reasoner.py` | Output contract validation + divergence flag | Call with valid and malformed mock responses; compare against a correlation score |
| `honeypot_router.py` | Full decision table | Test all four risk/known-malicious combinations |
| `enforcement_engine.py` | Action execution + Section 5 precedence | Test in lab environment only |
| `feedback_loop.py` | Retrain trigger + strict-improvement deploy gate | Simulate 50 incidents; simulate a tied-accuracy retrain and confirm it does not deploy |
| `mobile_alerts.py` | Telegram sends at correct boundary | Send test alerts at risk_score 79, 80, 81 |
| `main.py` | End-to-end | Run full flow with all Phase 2 synthetic attack simulations |

---

## 6. Quick Start Commands

```bash
mkdir -p agentgate/{src,dashboard,data,tests,simulator/attack_scripts,honeypot/cowrie}
cd agentgate
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```
