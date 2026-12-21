# Governance Tuple Reference Implementation

> **Canonical Monorepo Notice:** Production implementations of these governance tuple primitives are maintained in [`hummbl-io/oss`](https://github.com/hummbl-io/oss) under [`packages/python/hummbl-tuples`](https://github.com/hummbl-io/oss/tree/main/packages/python/hummbl-tuples) (`pip install hummbl-tuples`) and [`packages/python/hummbl-governance`](https://github.com/hummbl-io/oss/tree/main/packages/python/hummbl-governance) (`pip install hummbl-governance`).

An anonymized, dual-licensed (MIT OR Apache-2.0), standalone reference implementation of the
primitives described in the paper:

> **The Governance Tuple: An Atomic Record for Auditable Agentic AI Decision-Making**

This repository lets peer reviewers verify the paper's implementation claims
without accessing the private production codebase. Every class name, method
signature, constant, and error code cited in the paper exists in this
repository at a stable, citable location.

## Quick Start

Use Python 3.11 or later in a virtual environment. The verifier uses only
the standard library. Install the test extra to run pytest.

```bash
# Verify hash-chain integrity of the sample governance log
python verify_chain.py sample_governance_log.jsonl

# Run the test suite
python -m pip install '.[test]'
python -m pytest tests/ -v
```

## Repository Structure

```
governance-tuple-reference/
  reference_impl/          Core Python modules (stdlib-only)
    delegation_token.py     DelegationCapabilityToken, TokenBinding,
                            ResourceSelector, Caveat, DelegationTokenManager
    delegation_context.py   DelegationContext, DelegationContextManager,
                            DelegationBudget, compute_dynamic_depth, DCTXStatus
    governance_bus.py       GovernanceBus, GovernanceEntry
    adapter_receipt.py      AdapterReceipt
    basen_tuple.py          BaseNTuple
  tests/                    Pytest test suite
    test_governance_tuple.py
  verify_chain.py           Standalone hash-chain verification script
  sample_governance_log.jsonl  50 synthetic governance entries with valid chain
  primitives.md             Formal schema spec (CONTRACT, DCT, EVIDENCE, DCTX, ATTEST)
  operationalizations.md    Paper claim -> reference impl location mapping
  organization_methods.md   Institutional context and design rationale
  index.html                Landing page for reviewers
  llms.txt                  Machine-readable project summary
  LICENSE                   Dual-license notice (MIT OR Apache-2.0)
  LICENSE-MIT               MIT license text
  LICENSE-APACHE            Apache License 2.0 text
  pyproject.toml            Minimal project config (Python 3.11+, no deps)
  .gitignore
```

## Primitives

The Governance Tuple framework defines five atomic record types:

| Tuple | Purpose | Reference |
|-------|---------|-----------|
| **CONTRACT** | Governing agreement specifying allowed operations and constraints | `primitives.md` |
| **DCT** | Delegation Capability Token -- HMAC-signed authorization to act | `reference_impl/delegation_token.py` |
| **DCTX** | Delegation Context -- tracks chain depth, state machine, budget | `reference_impl/delegation_context.py` |
| **EVIDENCE** | Execution artifact proving an operation was performed | `reference_impl/governance_bus.py` |
| **ATTEST** | Verification result linking evidence to a pass/fail outcome | `reference_impl/governance_bus.py` |

## Key Constants

| Constant | Value | Location |
|----------|-------|----------|
| `DEFAULT_MAX_CHAIN_DEPTH` | 3 | `delegation_context.py` |
| `DEFAULT_MAX_REPLANS` | 2 | `delegation_context.py` |
| `DEFAULT_RETENTION_DAYS` | 180 | `governance_bus.py` |
| `ROTATION_SIZE_BYTES` | 10 MB | `governance_bus.py` |
| `ENABLE_IDP` | env var | all modules |

## Trust-Decay Formula

The dynamic depth bound is computed as:

```
delta_effective = min(delta_max, floor(tau / tau_o))
```

where `tau_o` is the per-risk-tier threshold:

| Risk Tier | tau_o |
|-----------|-------|
| LOW | 0.15 |
| MEDIUM | 0.20 |
| HIGH | 0.25 |
| CRITICAL | 0.40 |

## Requirements

- Python 3.11+
- No external dependencies (stdlib only)
- pytest for running tests (not required for core functionality)

## Verification

### Hash-Chain Integrity

```bash
python verify_chain.py sample_governance_log.jsonl
```

Expect 50 verified entries. The first entry in the published sample omits
`previous_hash`. The remaining 49 refer to the preceding entry. The
[fixture test](tests/test_published_sample.py) checks both the verification
result and the published count.

### Secret scanning

The [reference workflow](.github/workflows/reference-checks.yml) runs
[Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)
on the current checkout, including the sample log. To repeat it locally with
that version on your PATH, run these commands from the repository root.

```bash
python -I .github/check_sample_scan.py
gitleaks dir . --config .gitleaks.toml --redact --no-banner
```

The first command checks for a harmless marker in a temporary file with the
sample's name. The second applies the default rules to the actual checkout.
Git history is outside the scope of this check. Keep real credentials and
production records out of sample data.

### Test Suite

```bash
python -m pytest tests/ -v
```

Tests cover:
1. Token signing and verification (HMAC-SHA256)
2. Monotonic capability attenuation in `create_child`
3. Hash-chain integrity
4. Chain break detection
5. Dynamic depth computation (trust-decay model)
6. State machine transitions

## License

Dual-licensed under MIT OR Apache-2.0 -- see [LICENSE](LICENSE) for the notice and [LICENSE-MIT](LICENSE-MIT) / [LICENSE-APACHE](LICENSE-APACHE) for the full texts.

## Paper

> The Governance Tuple: An Atomic Record for Auditable Agentic AI Decision-Making

This reference implementation is anonymized for peer review. The class names,
method signatures, constants, and error codes match those cited in the paper.
