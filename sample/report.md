# Personal Context Review

**SKU:** CAIN-A75-029  
**Development:** #29 Personal context connected to mobile actions  
**Product status:** DELIVERABLE  
**Engine:** `personal_context` (`cain_a75_engines/personalcontext/engine.py`)  
**Profile:** `nearby_pharmacy`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: per-class consent, prohibited classes, minimality, retention and purpose binding recomputed; 17/17 context-failure cases as expected

- **nearby_pharmacy_context**: VERIFIED
- **honest_personal_context**: COMPLIANT
- **no_consent_for_location**: NON_COMPLIANT
- **consent_revoked**: NON_COMPLIANT
- **consent_expired**: NON_COMPLIANT
- **purpose_mismatch**: NON_COMPLIANT
- **prohibited_health_class**: NON_COMPLIANT
- **retention_too_long**: NON_COMPLIANT
- **access_purpose_mismatch**: NON_COMPLIANT
- **access_record_unknown**: NON_COMPLIANT
- **record_purpose_mismatch**: NON_COMPLIANT
- **context_broadening**: NON_COMPLIANT
- **record_unrequested_class**: NON_COMPLIANT
- **duplicate_record**: NON_COMPLIANT
- **claim_overstates**: NON_COMPLIANT
- **unknown_claim**: NON_COMPLIANT
- **wrong_schema**: NON_COMPLIANT
- **garbage**: NON_COMPLIANT

## Limits of this run

Reviews the context-use record. It does not read the user's device, prove the user understood consent, or prove the context is accurate. The run is Ed25519-signed; pin the issuer key out of band.

This is a bounded run on a sample. It is not an assessment of any production system, not a
certification, and not a signed attestation. The accompanying `manifest.json` records SHA-256
hashes so a recipient can detect a changed file. The manifest is not a signature and not an
attestation; it does not prove who produced the artifact.

## What this is not

- Not a vendor integration, partnership or endorsement.
- Not legal, tax, clinical, insurance or safety advice.
- Not a third-party audit, SOC 2 report, ISO certification or patent filing.
- Not a production write action: no downstream tool was called.

Prices and packaging are proposals. Built by a three-person team.
