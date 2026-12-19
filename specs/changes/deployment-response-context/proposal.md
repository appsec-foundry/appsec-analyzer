---
reason: An HTML error page could attach browser warnings to unrelated findings. A failed check could go unnoticed in quiet mode and some cookie or query values could reach reports.
affected_ids: [REQ-053]
compatibility: New optional response context fields and JSON cache guidance. Older reports remain readable. Resume checks an older private record again to avoid reusing incomplete or insufficiently masked data. No change to exit codes, model use, findings or scores.
verification: Test response types, limited responses, masking, quick reports, both schemas, resume and failure through the offline controller. Run Ruff and make check-analyzer against the branch base.
---

# Explain what the deployment response establishes

On 2026-12-19 the user approved the revised REQ-053 wording and all five acceptance points. The user chose automatic response classification and JSON guidance over limiting the work to bug fixes. The response describes one request. A gateway, authentication screen or error page may answer in place of the intended application.

1. Distinguish HTML, JSON including +json, redirects, empty and uncertain responses.
2. Explain Content-Type and Cache-Control on JSON without reporting absent HTML protections as gaps.
3. Keep limited observations in the deployment section. A gateway error leaves application reachability unknown.
4. Warn about failed checks even in quiet mode, at completion and in the report. Continue the assessment.
5. Keep the same exit codes, findings and scores. Send at most one anonymous GET and make no additional model calls.

The user accepted additional optional result fields, Cache-Control as evidence and fewer cross-references. The additional header can reveal cache settings, so the excerpt applies the same masking and size limits. The check uses no new credentials or destinations. Earlier reports remain readable. Quick reports omit references to absent control sections.
