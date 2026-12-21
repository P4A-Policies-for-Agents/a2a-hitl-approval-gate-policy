# a2a-hitl-approval-gate-flex

Rust implementation of the A2A HITL Approval Gate policy. Behaviour, configuration and the error table are
documented in the [policy README](../README.md) and [spec](../docs/spec.md).

```bash
export RUSTUP_TOOLCHAIN=1.97.0   # PDK 1.11 needs rustc 1.97
make build
make test-unit   # no Docker
make test        # Docker, Flex Gateway
```
