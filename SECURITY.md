# Security Policy

## Supply-Chain & Memory Safety Guarantees

- **Zero External Dependencies**: `lunasense` depends solely on the Rust standard library (`std`) with `0` third-party crates in `Cargo.toml`.
- **Zero Outbound Network Calls & Install Hooks**: `lunasense` performs zero outbound network requests, telemetry, or lifecycle install hooks.
- **Loopback-Only Resident Daemon (`127.0.0.1`)**: `lunasense daemon` / `lunasense serve` binds strictly to loopback (`127.0.0.1:18765` by default), refuses non-loopback interfaces unless explicitly overridden, enforces a `256 KiB` request cap, and sets `2s` socket read/write timeouts.
- **Fail-Closed Binary Deserialization**: `.lsidx` index deserialization validates magic headers, bounds, monotonicity, `u24` token ranges, and IEEE CRC-32 checksums before exposing index slices.
- **Quarantine Isolation**: Unverified spans (`VerificationTier::Quarantined`) and temporally superseded spans (`current_epoch >= invalid_at`) are hard-masked out of draft candidate proposals by default.

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Private Vulnerability Reporting on `deshihito/Lunasense` rather than opening a public issue.
