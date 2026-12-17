# Security policy

## Supported versions

Only the latest release on `main` receives fixes.

## Reporting a vulnerability in this tool

Please **do not open a public issue** for security problems. Report them privately with
GitHub's [private vulnerability reporting](../../security/advisories/new).

Include what you found, how to reproduce it, and its impact. You can expect an
acknowledgement within 5 working days and a fix or mitigation plan within 30 days.

Especially welcome:

- any way to make the beacon store a raw IP address or other identifying data
- any way to forge client identity, country or network attribution from outside a trusted proxy
- any way to make a canary payload or beacon response do more than its single benign request
- denial-of-service or dataset-poisoning issues that get past the rate limiter

## Researchers, AI vendors and site owners

If one of your systems appears in this project's measurements and you want it excluded,
or you want to report a finding about your product, use the contact address on the
deployment's `/about` page or the [opt-out form](../../issues/new/choose). See
[ETHICS.md](ETHICS.md) for the disclosure policy.
