## Summary
Describe the change and reference the relevant phase/task in `TODO.md`.

## Safety & Verification Checklist
- [ ] All scanner network requests route through `SafeHttpClient` and `ScopePolicy`.
- [ ] No destructive payloads, brute force, or WAF evasion introduced.
- [ ] No secrets, `.env`, DB files, or real target URLs committed.
- [ ] `pytest` passes.
- [ ] `ruff check` and `bandit -r app` pass.
- [ ] Documentation / limitations updated where applicable.
