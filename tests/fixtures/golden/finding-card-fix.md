#### F-001 · SQL injection in product search

**Severity:** critical  ·  **Component:** —  ·  **Location:** `routes/search.ts:23`

**Reliability:** Low · not confirmed, this may be a false positive

**Exploitation:** not confirmed · the code shows the insecure practice, not that it can be exploited

**Check first:** <a id="m-002"></a>◑ [M-002](#m-002) — Review the remaining query paths

The remaining route guards were not examined.

**Input sources and safeguards:**

- Source: unknown
- Safeguard: no evidence recorded for this use.
- Reachability: the review did not establish who can reach this use.

**Evidence:** SQL is assembled via string concatenation/interpolation of untrusted input.

**Fix:** <a id="m-001"></a>Parameterize product search (P1 Immediate · effort Low · M-001)

1. Bind the search term as a query parameter.

_Example implementation in `routes/search.ts:23`: it applies **Parameterize product search**._

```typescript
return findProducts(term);
```

**Check:** Confirm injection input returns no account records.

**Classification:** Injection · [CWE-89](https://cwe.mitre.org/data/definitions/89.html) · [OWASP A05:2025](https://owasp.org/Top10/2025/A05_2025-Injection/)
