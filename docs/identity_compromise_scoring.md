# Identity‑Compromise Risk Scoring (MITRE T1078)

How HUNTER scores **`identity_compromise`** correlation findings — the
per‑user account‑takeover findings you see in the Correlation table
(e.g. `mike / zte / identity:zte / 90 / 85% / Critical`).

> These findings are produced by `_correlate_identity_alerts()` in
> [`backend/correlation/engine.py`](../backend/correlation/engine.py).
> They are **independent** of the IoC risk scorer in
> `backend/services/risk_scoring.py` — don't confuse the two.

---

## 1. What a finding is

Secureworks reports identity anomalies (stolen credential, impossible travel,
unseen‑IP login, MFA abuse…) as separate low‑context alerts. HUNTER **groups
them per user account** over a 30‑day window and raises **one finding per
account**, tagged **MITRE T1078 (Valid Accounts)**.

A finding is only created when the account shows at least one **strong** signal
(an unseen‑IP login *alone* is treated as noise and produces nothing).

---

## 2. The three inputs (all read from the finding's `evidence`)

| Symbol | Meaning | Source |
|---|---|---|
| **S** | Number of **distinct strong signal types** present, from `{stolen_credential, impossible_travel, account_takeover, mfa_abuse}` (1–4) | `evidence.signal_types` |
| **A** | Number of grouped identity alerts for the user (the **HITS** column) | `evidence.alert_count` |
| **U** | `1` if an `unseen_ip` signal is also present (weak supporting), else `0` | `evidence.signal_types` |

**Why "distinct types" and not raw count?** Two *independent* kinds of evidence
agreeing (e.g. *stolen credential* **and** *impossible travel*) is far stronger
proof than the same alert firing many times. So corroboration (S) drives the
verdict; volume (A) only tunes it.

---

## 3. Risk score (0–100)

Corroboration sets the **band**; volume and the supporting signal tune **within**
the band.

```text
if S >= 2:        # corroborated → CRITICAL band (85–100)
    risk = min(100, 85 + 5*(S-2) + min(10, 2*(A-S)) + 3*U)
elif S == 1:      # single strong signal → HIGH band (65–80)
    risk = min(80,  65 + min(13, 2*(A-1)) + 3*U)
```

- A **single** strong signal can never reach Critical (hard‑capped at 80), even
  with high alert volume — one anomaly is suspicious, not confirmed.
- Each **additional** distinct strong signal type adds +5 in the critical band.
- **Volume** (`A`) adds up to +10 (critical) / +13 (high), with diminishing return.
- An **unseen‑IP** context adds +3.

### Severity label
Derived directly from corroboration, kept consistent with the score:

```text
S >= 2  → critical
S == 1  → high
```

---

## 4. Confidence (0–100)

How sure we are this is a *true positive* — driven by independent corroboration
and observation volume, clamped to `[60, 99]`.

```text
confidence = clamp( 60 + 12*(S-1) + min(12, 3*A) + 3*U , 60, 99 )
```

- **60** base for a single Secureworks identity detection.
- **+12** for each *additional* distinct strong signal type (independent corroboration).
- **+ up to 12** for alert volume (`A`).
- **+3** if an unseen‑IP signal supports it.

This replaces the previous hard‑coded `confidence = 85`, which was the same for
every finding regardless of evidence.

---

## 5. Worked examples (real findings)

| User | signal types | A | S | U | Old (score/conf) | **New (score/conf/sev)** |
|---|---|--:|--:|--:|---|---|
| zte | stolen_credential, impossible_travel, unseen_ip | 10 | 2 | 1 | 90 / 85% | **98 / 87% / critical** |
| abdelwedoud.abeidna | stolen_credential, impossible_travel, unseen_ip | 8 | 2 | 1 | 90 / 85% | **98 / 87% / critical** |
| kaedi | stolen_credential, impossible_travel, unseen_ip | 6 | 2 | 1 | 90 / 85% | **96 / 87% / critical** |
| djemila.moctar | stolen_credential, impossible_travel, unseen_ip | 5 | 2 | 1 | 90 / 85% | **94 / 87% / critical** |
| aminetou.elyaghouby | stolen_credential, impossible_travel, unseen_ip | 4 | 2 | 1 | 90 / 85% | **92 / 87% / critical** |
| 28nov | impossible_travel | 1 | 1 | 0 | 90 / 85% | **65 / 63% / high** |

Key effects:
- Volume now separates corroborated users (zte @10 → 98 vs aminetou @4 → 92)
  instead of everyone being a flat 90.
- The weak single‑signal case (`28nov`, one impossible‑travel alert) drops from a
  misleading **90/85% Critical** to an honest **65/63% High**.
- Confidence is **87%** for two corroborating signals and rises toward **96–99%**
  only when a **third** distinct signal type (account takeover / MFA abuse)
  appears.

---

## 6. Where it lives / how to tune

- Implementation: `_correlate_identity_alerts()` in
  [`backend/correlation/engine.py`](../backend/correlation/engine.py)
  (the `S / A / U` block and the `risk_score` / `confidence` formulas).
- Strong‑signal set: `_HIGH_VALUE_IDENTITY_SIGNALS`.
- Signal classification from alert titles: `_identity_signal()`.

To change behaviour, adjust the weights in the two formulas (e.g. raise the
volume term `min(12, 3*A)` if you want confidence to spread more on alert count,
or add a recency factor using `first_seen` / `last_seen`).

> Re‑runs are idempotent: an existing finding for the same user+hunt is updated
> in place (severity, risk_score, **confidence**, frequency, evidence) rather
> than duplicated.

---

## 7. Scope note

This scoring is **deterministic** — pure code, no LLM. The local LLM only
*describes* findings in the report narrative; it never sets or alters risk
scores, confidence, severity, or which accounts are flagged.
