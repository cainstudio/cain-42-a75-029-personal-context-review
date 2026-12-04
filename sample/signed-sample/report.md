# CAIN-A75-029 Personal Context Review

**Verdict:** VERIFIED

> Recomputes personal-context use: per-class live purpose-bound consent, prohibited classes, exact necessity, retention, record/access purpose and claim honesty. It does not read the user's device.

| Record | Verdict | Classes | Failed checks |
|---|---|---|---|
| 0 | COMPLIANT | ['location', 'preferences'] |  |

## What this proves and what it does not
- Proves: each requested class has a live consent with the same purpose and scope, no prohibited class is used, the request is not broader than necessary, retention is bounded, and every record and access uses that purpose.
- Does not prove: that the user understood the consent, that the app respects it, or that the context is accurate. It is a record review.
- Verify offline: `python3 verify_offline.py run.json --pinned-key PZk9EHUIk9JuwkHxit5eFJl7TydRigtl4YHu8N1j13E=`
