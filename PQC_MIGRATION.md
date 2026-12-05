# Post-Quantum Cryptography Migration

Inventory and plan for this repository against the NSA’s December 2026 six-action advisory (as summarized in the Grok Build Post-Quantum Upgrade Project). This demo is offline / synthetic — there is no live TLS, IPsec, SSH, or certificate authority — but the integrity primitives it *does* use are upgraded to CNSA 2.0-aligned choices.

## 1. Cryptography inventory

| Surface | Where | Algorithm (before → after) | NSA / CNSA note |
|---|---|---|---|
| Approval MAC | `approvals.py` `_sign` | HMAC-SHA256 → **HMAC-SHA384** | Symmetric MAC; SHA-384 is CNSA 2.0. Still forgeable by anyone who can verify (demo keys are local). |
| Plan / ticket digest | `models.py` | SHA-256 → **SHA-384** | Integrity hash; 96-hex digests. |
| Audit hash chain | `audit.py` | SHA-256 → **SHA-384** | Tamper-evidence; genesis is 96 zero hex chars. |
| Runbook manifest | `retrieval.py` / `runbooks/MANIFEST.sha384` | SHA-256 → **SHA-384** | Pins runbook bytes before load. |
| TLS / HTTPS | — | *Not present* | N/A in this offline demo. |
| IPsec / SSH | — | *Not present* | N/A. |
| Certificates / PKI | — | *Not present* | N/A. |
| Asymmetric code / approval signing | documented only | classical (none) → **ML-DSA (planned for production)** | Demo intentionally uses symmetric HMAC. Production must move signing outside the agent with ML-DSA (FIPS 204) or an equivalent PQ signature. |

Weak algorithms called out by the advisory (RSA &lt; 3072, non-P-384/P-521 curves, EdDSA, deprecated DH groups) are **not used** in this repository.

## 2. TLS 1.3 + PQ / hybrid key exchange

**Status:** Not applicable — the agent does not terminate TLS. When a real LLM provider is configured, TLS is provided by the OS / HTTP client. **Mitigation:** deploy with a TLS 1.3 stack that offers hybrid ML-KEM key exchange once available in your platform baseline; do not leave TLS 1.2-only fallbacks on agent egress.

## 3. Post-quantum certificate authorities

**Status:** Not applicable in-repo. **Mitigation:** production approval and code-signing roots should be issued by a CA that supports ML-DSA (or hybrid) end-entity certificates when your enterprise PKI offers them.

## 4. Reissue certificates / re-sign artifacts

**Status:** Runbook integrity uses content hashes, not signatures. After this upgrade, re-pin with `make manifest` (writes `MANIFEST.sha384` and removes the legacy `MANIFEST.sha256`). Any stored plan digests or audit logs produced under SHA-256 are not forward-compatible — start a fresh audit file after upgrade.

## 5. Dependencies and defaults

Runtime dependency set remains the Python standard library only. Defaults now:

* digests / manifests / audit chain → SHA-384
* approval MAC → HMAC-SHA384
* serialized plans include `"digest_alg": "sha384"`

Non-PQC defaults (SHA-256 helpers as the primary path) have been removed. A temporary `sha256_hex` alias still points at SHA-384 so older imports do not silently drop to a classical hash.

## 6. Blocked / deferred items

| Item | Why blocked | Mitigation until unblocked |
|---|---|---|
| ML-DSA (Dilithium) asymmetric approvals | Would add a PQ crypto dependency; demo keeps zero runtime deps and local symmetric keys by design | Documented in `approvals.py` and threat model; production must issue approvals from an external service with ML-DSA (or hybrid) signatures and keys the agent process cannot use to forge |
| Hybrid TLS on provider calls | Depends on platform TLS / cloud SDK support | Prefer private endpoints; track vendor PQ-TLS roadmaps |
| Cross-repo kit digest length | Companion kit hard-coded 64-hex placeholders in a few adapter paths | Updated in `agent-security-test-kit` to 96-hex (SHA-384 width) |

## What changed in this upgrade

1. `util.digest_hex` → SHA-384 (`DIGEST_HEX_LEN = 96`).
2. Approval signatures → HMAC-SHA384.
3. Audit genesis and chain → SHA-384.
4. Runbook pin file → `MANIFEST.sha384`.
5. Plan / citation fields prefer `ticket_digest` / `section_digest` (legacy `*_sha256` keys still accepted/emitted for compatibility).
