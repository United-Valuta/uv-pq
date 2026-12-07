# "Kraak ons" — Break UV-PQ challenge, round 1

Status: **open** since 2026-12-07. Rewards in this round are **recognition only**: a place in the
[hall of fame](HALL_OF_FAME.md) and credit in release notes and publications. There is no cash reward
in round 1. Report to **security@unitedvaluta.com**.
Targets: [`targets/uvpq-challenge-round-1.json`](targets/uvpq-challenge-round-1.json).

## What you can win
| Target | Goal | Reward |
|---|---|---|
| C1 confidentiality | recover the flag inside an envelope encrypted to a published X-Wing key | hall of fame |
| C2 forgery | valid ML-DSA-65+Ed25519 signature on a new message containing your handle | hall of fame |
| C3 root forgery | same for SLH-DSA-SHA2-128s+Ed25519 | hall of fame |
| C4 integrity | make `open()` accept bytes that decrypt to a different plaintext, still signed by the published signer key (you get the recipient key) | hall of fame |
| Library bugs | any vulnerability in `uv-pq` code (parser crash, non-constant-time secret handling, downgrade, spec flaw) | hall of fame |

All secret keys and flags were destroyed at generation time. UV cannot decrypt C1 either.
Anyone can check a claim:
`node ts/tools/check-solution.ts challenge/targets/uvpq-challenge-round-1.json c1 <flag> | c2|c3 <message-hex> <signature-hex> <handle> | c4 <envelope-hex>`.

## Scope
In scope: the UV-PQ specification, the published library code, the challenge targets.
Out of scope: UV production systems, websites, apps, staff, physical attacks,
social engineering, denial of service, third-party libraries themselves (report those
upstream — OpenSSL, liboqs — and tell us; we credit you).

## Rules
1. Do not access, modify or disrupt any system or data that is not yours.
2. Report privately first (see `../SECURITY.md`). We confirm within 5 working days.
3. Coordinated disclosure: we fix and publish within 90 days, sooner when fixed; you may publish after that or after the fix, whichever comes first.
4. First valid report wins a target; duplicates get credit in the hall of fame.
5. Breaking a target by breaking ML-KEM/ML-DSA/SLH-DSA/X25519/Ed25519 themselves also counts — and is a result for the whole world; we will help you publish it.

## Safe harbour
United Valuta will not pursue legal action for research done in good faith within
these rules, will not report it to authorities as unauthorised, and treats it as
authorised work. (Based on the disclose.io core terms.)

## Errata
- 2026-12-07: our own attack lab found that the first round-1 checker could report C2/C3/C4 as solved without
  breaking anything (case-sensitive hex comparison against the samples, no handle check, and an unsigned C4
  whose recipient key is public, so sealing a fresh envelope "solved" it). The checker now compares decoded
  bytes and requires your handle in the message, and C4 was replaced by version 2: a signed envelope whose
  signer secret was discarded. C1–C3 targets are unchanged. Claims made with the old checker are not valid.

## Hall of fame
[`HALL_OF_FAME.md`](HALL_OF_FAME.md).
