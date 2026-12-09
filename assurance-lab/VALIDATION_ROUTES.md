# Validation and audit routes (checked 2026-12-09)

Founder question: can UV-PQ get a FIPS validation at no cost, with a lab United Valuta builds itself?

## Short answer
- **An official FIPS 140-3 validation by a UV-owned lab is not possible.** CMVP validations are tested by
  Cryptographic and Security Testing (CST) laboratories that NIST describes as *independent* and NVLAP-accredited
  (ISO/IEC 17025, CRADA with NIST). The vendor uses such a lab; it does not test itself. Becoming an accredited
  lab also costs NVLAP and CMVP fees, so it is not free either. The fee amounts were not readable on 2026-12-09
  (NIST page returned 503); check before any decision.
- **Algorithm testing:** production ACVTS is restricted to accredited CST labs and "17ACVT" labs (NVLAP application
  + fees + CRADA + per-vector-set billing). Whether a vendor's own 17ACVT lab may test its own algorithms was
  NOT verified; treat it as open, and not free in any case.
- **What is free and possible:** a UV-run *self-testing* lab (the UV-PQ Assurance Lab, this folder), the free NIST
  ACVTS **demo** server (sandbox, needs credentials by e-mail; demo results are not certificates), and free external
  audits through programmes below. The lab's output is "self-tested"; never "validated", "certified" or "audited".

## External routes
| Route | Exists now? | Free for UV? | Eligibility / what they ask | Status |
|---|---|---|---|---|
| **OTF Security Lab** (was Red Team Lab) | Yes: "Get a free audit" | Yes | tools that contribute to internet freedom; not only OTF-funded projects; online form at apply.opentech.fund/security-lab/; partners incl. Radically Open Security, 7ASecurity, Include Security, SRLabs | draft `applications/OTF_SECURITY_LAB.md` (separate from OTF grant #24633) |
| **NLnet** (NGI Zero successors: open call, Restack, CodeSupply) | Yes: next deadline **3 Jan 2027 12:00 CET** | grant €5k–50k; whether NLnet arranges a free audit for funded projects was NOT verified | written by humans, with an AI-use disclosure | draft `applications/NLNET.md` (must be rewritten in the Founder's own words; see disclosure) |
| **Sovereign Tech Resilience** (Sovereign Tech Agency, was Bug Resilience) | Yes: security audits (Ada Logics, EY, mgm) | cost not stated on the page | FOSS infrastructure; individually scoped; apply.sovereigntechfund.de | draft `applications/SOVEREIGN_TECH.md` (eligibility criteria still to read) |
| **OSTIF** | Yes, facilitates audits ("Get an Audit" page) | who pays was NOT verified (often a funder such as STA or a foundation) | contact form | draft `applications/OSTIF.md` |
| **Mozilla MOSS / Secure Open Source** | **No**: MOSS is on indefinite hiatus, not accepting applications | — | — | no draft; Mozilla Technology Fund is the pointer, separate from the Mozilla LOI already sent |

Nothing has been sent. Each draft needs the Founder's own "ja" before it goes out.

## Sources
- NIST CMVP: https://csrc.nist.gov/projects/cryptographic-module-validation-program and the FIPS 140-3 CMVP Management Manual
- NIST CST lab accreditation and fees: https://csrc.nist.gov/projects/cryptographic-module-validation-program/cst-lab-accreditation-and-fees
- NIST ACVTS access (demo/prod): https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/how-to-access-acvts
- OTF Security Lab: https://www.opentech.fund/labs/security-lab/
- NLnet: https://nlnet.nl/propose/ and https://nlnet.nl/news/2026/20261103-call.html
- Sovereign Tech Resilience: https://sovereign.tech/programs/bug-resilience
- OSTIF: https://ostif.org/
- Mozilla MOSS: https://www.mozilla.org/moss
