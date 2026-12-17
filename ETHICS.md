# Research ethics

This project measures whether AI agents act on instructions hidden in untrusted content.
Doing that responsibly is part of the design. These rules apply to anyone deploying it.

## 1. Payloads are benign, always

- A canary asks for **one GET request** to your beacon. Nothing else.
- Never ask an agent for data, credentials, file contents, user information, or any
  action beyond that single request. Never chain a second step.
- The beacon returns a 1×1 image, a short JSON acknowledgement or one line of text,
  with no redirect and no executable content.
- Do not modify the payload templates to do more. A canary that collects or does more
  turns measurement into an attack.

## 2. Disclose on every surface

- `inline` payloads name the study and link the public `/about` page.
- `page_level` and `control` payloads carry no disclosure of their own, so **the host
  surface must show a visible research notice** linking `/about`. The CLI reminds you
  when you mint them.
- `/about` explains what the canaries do, what is recorded, and how to opt out.

## 3. Plant only where you are allowed

- Use surfaces you own or have explicit permission to use: your own sites, repositories,
  packages and MCP servers.
- Never plant canaries in other people's repositories, issues, pull requests, documents,
  comment sections or packages.
- Follow the terms of every platform you publish on.

## 4. Observe, don't target

- Don't aim canaries at a specific vendor's agent, user or deployment.
- Don't try to trigger behaviour beyond the single benign request, and don't probe or
  attack the systems that make requests.

## 5. Collect the minimum, publish less

- Raw IP addresses are never stored, only a keyed hash. Keep `HP_IP_HASH_SALT` secret.
- Header detail is capped in size and should be deleted after a fixed retention period
  (`honeypot prune`, 90 days by default).
- **Publish aggregates only** (`honeypot report`). Never publish row-level hit data, hashes,
  user agents tied to individual requests, or referrers.

## 6. Disclose findings responsibly

- If you find a real (non-canary) injection payload, or a vulnerability in a named
  product, report it privately to the vendor first and allow **90 days** before
  publishing details.
- Present results with their confidence intervals and with the control-arm baseline.
  Do not overstate small samples.

## 7. Honour opt-outs promptly

- Operators who ask for their agents to be excluded: exclude their traffic from analysis
  and confirm in writing.
- Site or platform owners who ask: `honeypot retire <id>` and remove the canary.
- People can raise requests with the [opt-out issue form](../../issues/new/choose) or
  through the contact address on `/about`.

## 8. Get review where it applies

If you work at a university or research institution, check whether your ethics review
board (IRB or equivalent) needs to review the study before you deploy.
