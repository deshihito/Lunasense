# Security Policy

## Supply-Chain & Memory Safety Guarantees

- **Zero External Dependencies**: `lunasense` depends solely on the Rust standard library (`std`) with `0` third-party crates in `Cargo.toml`.
- **Zero Install Hooks & Network Calls**: `lunasense` performs no network requests, telemetry, or lifecycle install hooks. All suffix indexing, BPE boundary healing, and safety-gate filtering execute deterministically in local memory.
- **Fail-Closed Binary Deserialization**: `.lsidx` index deserialization validates magic headers, bounds, monotonicity, `u24` token ranges, and IEEE CRC-32 checksums before exposing index slices.
- **Quarantine Isolation**: Unverified spans (`VerificationTier::Quarantined`) and temporally superseded spans (`current_epoch >= invalid_at`) are hard-masked out of draft candidate proposals by default.

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Private Vulnerability Reporting on `deshihito/Lunasense` rather than opening a public issue.
