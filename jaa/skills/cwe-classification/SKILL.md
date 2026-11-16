---
name: cwe-classification
description: How to pick the most specific CWE for a weakness you verified, with a decision procedure per weakness family. Covers authorization (CWE-306, 862, 863, 639, 285, 915).
agents: [reviewer]
---
# CWE classification

Sources: see each file under references/.

## When to use

You are about to call `approve` and must give `cwe`. Read this before you choose.

## Procedure

1. Name the family from what your run showed, not from the README's wording:
   - Who may do what, on which object (login, role, ownership, tenant): `references/authz.md`
2. Answer that file's decision procedure in order, using the requests and responses of your own run.
3. Choose the most specific id the evidence supports. Use a parent (such as CWE-285) only when no child fits.
4. If no file covers the family, choose from your own knowledge of CWE, again the most specific id that fits.

## Rules

- These files describe CWE in general. They say nothing about the target. Never cite them as evidence.
- Classify the weakness you verified. If the run proved less than the README claims, classify what it proved.
