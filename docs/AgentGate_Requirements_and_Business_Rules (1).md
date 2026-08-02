# AgentGate — Requirements & Business Rules Specification

This document is the single source of truth for how AgentGate decides things. If code and this document disagree, the code is wrong. Every threshold below is a *starting* value — tune it during evaluation (Ch. 5), but change it here first, then in code, never the other way around.

---

## 1. Scope

AgentGate ingests three log sources (`auth.log`, Nginx access logs, network traffic/PCAP) plus a synthetic attack simulator, and for each detected event decides one of five outcomes: **log only, alert only, block, isolate, or honeypot-route**. Everything below defines exactly how that decision gets made.

Out of scope for the rules in this doc: dashboard UI, Docker packaging, PDF report formatting. Those are presentation concerns, not decision logic.

---

## 2. Event Severity (input to everything else)

Every raw event gets a base severity score before correlation or AI reasoning touches it.

| Event type | Base severity |
|---|---|
| Single failed login | 5 |
| SSH brute force (≥10 failed logins/2 min from one IP) | 40 |
| Port scan (≥5 ports/1 min from one IP) | 30 |
| SQL injection attempt | 45 |
| Known malicious-signature web request | 35 |
| Generic anomalous traffic (ML-flagged, no signature match) | 20 |
| Repeated access to honeypot fake credentials | 25 |

Severities are additive within a correlation window (Rule 3.3) — they are not averaged or capped per-event.

---

## 3. Multi-Vector Correlation Rules

### 3.1 Correlation window
Events from the same source IP within a **5-minute rolling window** are eligible for correlation. Window boundaries slide per-IP, not globally.

### 3.2 What counts as "coordinated"
A set of events from one IP within the window is **coordinated** if it contains **2 or more distinct event types** drawn from this set:
`{SSH_brute_force, port_scan, sql_injection_attempt, malicious_web_request}`

Two occurrences of the *same* event type (e.g., two brute-force bursts) do **not** count as coordinated on their own — that's handled as elevated single-vector severity instead (Rule 3.4), not correlation.

### 3.3 Correlated scoring
```
base_score = sum(severity of every event in the window)
if coordinated (per 3.2):
    risk_score = base_score * 1.5        # flat multiplier — not exponential
else:
    risk_score = base_score              # events scored individually, no bonus
```
Worked example: SSH brute force (40) + port scan (30) + SQL injection (45) in one window from IP X → `base_score = 115`, coordinated → `risk_score = 172.5`.

*(Rule kept deliberately flat, not exponential per event-type count — an exponential multiplier made the risk score hypersensitive to event-type diversity and produced unstable numbers during design review. Revisit only with evaluation data backing a change.)*

### 3.4 Single-vector escalation
If the same event type recurs 3+ times in the window **and no second event type appears** (i.e., 3.2's coordinated condition is not met), apply a smaller fixed bonus: `risk_score = base_score * 1.2`. This catches sustained single-technique attacks without inflating them to full "coordinated" status.

**3.3 and 3.4 are mutually exclusive — never stack.** A window is scored by exactly one of: coordinated (3.3, ×1.5), single-vector escalation (3.4, ×1.2), or neither (base score, ×1). Precedence: check 3.2's coordinated condition first; only fall through to 3.4 if it fails.

- Example: 3× SSH brute force, no other event type → 3.4 applies, ×1.2.
- Example: 3× SSH brute force + 1× port scan → 3.2's condition is met (2+ distinct types) → 3.3 applies, ×1.5. The ×1.2 does **not** additionally apply — coordination supersedes single-vector escalation entirely, it isn't layered on top of it.

---

## 4. Risk Score Bands → Action Bands

These bands are the contract between the AI Reasoning Engine and the Zero-Trust Enforcement Engine. The reasoning engine outputs a `risk_score`; everything downstream only looks at which band it falls in.

| Band | Risk score | Action | Human approval required? |
|---|---|---|---|
| Informational | 0–19 | Log only, no alert | No |
| Watch | 20–49 | Log + dashboard alert, no enforcement | No |
| Contain | 50–79 | IP block and/or JWT revocation | No |
| Critical | 80–100+ | Micro-segmentation, honeypot routing decision, or interface shutdown | **Yes, for shutdown and micro-segmentation** |

Enforcement priority within a band always follows least-to-most intrusive:
`JWT revocation → IP block → micro-segmentation → interface shutdown (last resort only)`

**Section 4 vs. Section 5 precedence:** the Critical band lists micro-segmentation, honeypot routing, or shutdown as its possible actions — but it does not decide *which one*. That choice belongs entirely to Section 5. Concretely: once an event lands in the Critical band, first run the Section 5 honeypot table; if it returns "route to honeypot," that's the action, full stop — the least-to-most-intrusive escalation above does not apply, because honeypot routing isn't a point on that intrusiveness scale, it's an alternative to it. Only if Section 5 returns "no honeypot" does the engine fall through to the standard escalation (micro-segmentation, then shutdown as last resort). Section 5 always runs first for any Critical-band event; Section 4's escalation ladder is the fallback path, not a parallel option.

---

## 5. Honeypot Routing Rules

Routing is decided **after** the risk band and **only** for events scored 30 or above (below that, it's not worth the operational overhead of a honeypot session).

| Risk score | Known malicious (threat intel)? | Route to honeypot? | Rationale |
|---|---|---|---|
| < 30 | — | No — log/alert only | Too low-value to spend a honeypot session on |
| 30–60 | No | **Yes** | Medium-risk unknowns are exactly the intelligence-gathering sweet spot |
| 30–60 | Yes | No — block directly | Already known; nothing new to learn |
| > 60 | Yes | No — block directly | Too dangerous/confirmed to risk exposing honeypot fidelity |
| > 60 | No | **Yes** | High-risk unknown attacker — highest intelligence value, and not yet confirmed dangerous enough to block blind |

This is a full decision table (not an if/elif chain with a silent fallthrough) specifically so every combination is accounted for and none defaults to an unintended branch.

### 5.1 Honeypot conduct rules (legal/ethical constraint, not just engineering)
- Honeypot may **offer** services, fake credentials, and fake files. It may **never** send unsolicited messages, emails, or prompts to a target inducing them to attack — passive only.
- No real personal data is ever placed in the honeypot environment.
- Session auto-terminates once a TTP capture is judged complete (predefined: attacker has attempted ≥1 privilege escalation or exfiltration action, or 30 minutes elapsed).

---

## 6. AI Reasoning Engine — Output Contract

Every call to the LLM reasoning step must return exactly these fields, or the output is rejected and the event falls back to ML-only scoring:

| Field | Type | Constraint |
|---|---|---|
| `classification` | enum | `MALICIOUS` \| `SUSPICIOUS` \| `BENIGN` |
| `mitre_tactic` | string | Must match a valid MITRE ATT&CK tactic name |
| `mitre_technique` | string | Must match a valid technique ID (e.g., `T1110`) |
| `risk_score` | int | 0–100 inclusive |
| `reasoning` | string | Non-empty, plain language |
| `recommended_action` | enum | `LOG` \| `ALERT` \| `BLOCK_IP` \| `REVOKE_JWT` \| `ISOLATE` \| `HONEYPOT` |

The enforcement engine treats `recommended_action` as **advisory** — the risk-band table in Section 4 is authoritative. If the LLM's recommendation conflicts with the band the numeric score falls into, the band wins and the conflict is logged for the feedback loop to review.

---

## 7. Feedback Loop Rules

| Outcome label | Trigger | Effect on model |
|---|---|---|
| True Positive | Enforcement action confirmed correct (human or automated validation) | Reinforce — no change needed |
| False Positive | Action taken but event was benign | Flag for retraining; reduce sensitivity for this event signature |
| False Negative | Threat missed, discovered later (e.g., via honeypot capture or downstream incident) | Flag for retraining; increase sensitivity for this pattern |

**Retrain trigger:** batch retrain runs only when ≥50 validated incidents have accumulated since the last retrain. A retrained model is only deployed if its held-out test accuracy exceeds the currently deployed model's accuracy — never deploy a regression.

---

## 8. Threat Intelligence Integration Rules

- Every event with `risk_score ≥ 30` triggers a lookup against VirusTotal, AbuseIPDB, and Shodan (in that order, first hit short-circuits further lookups to conserve API quota).
- Results are cached per-IP for 24 hours to respect rate limits.
- A `known_malicious` flag is set `true` if **any** feed returns a positive match — this flag feeds directly into Section 5's honeypot table.
- If all three feeds are unreachable (API failure), proceed using local ML/LLM scoring alone and flag the event as "intel-unavailable" in the audit log — never block silently on an API outage.

---

## 9. Mobile Alert Rules

- Alert fires **only** for `risk_score > 80` (Critical band, Section 4).
- Delivery target: under 5 seconds from decision to message sent.
- Alert content is fixed-format: classification, risk score, source IP, MITRE mapping, action taken, timestamp, one-line reasoning excerpt. No raw honeypot session data goes in mobile alerts (privacy/length).

---

## 10. Non-Functional Requirements

| Requirement | Target |
|---|---|
| End-to-end response time (ingestion → enforcement) | < 10 seconds |
| Detection accuracy (vs. CICIDS 2017 labels) | > 90% |
| False positive rate | < 5% |
| MITRE mapping accuracy | > 85% |
| System uptime during test period | > 99% |

---

## 11. Open Decisions (flag before implementation)

These are rules that still need an explicit answer — don't let code silently pick a default:

1. What happens when correlation window and threat-intel lookup disagree (e.g., low correlated score but IP is on a known-malicious feed)? *(Suggested default: known-malicious always forces at minimum the Contain band, regardless of correlation score — confirm before coding.)*
2. Who provides human approval for Critical-band shutdown/isolation actions in a demo/lab context where no real SOC operator is on call? *(Suggested default: a manual approval stub in the dashboard that requires a click — document this as a lab-only simulation of the real workflow.)*
3. Retention period for honeypot-captured data — not yet fixed. Needs a number for the compliance chapter regardless of build status.
