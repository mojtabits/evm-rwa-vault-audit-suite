# EVM RWA Vault & Merkle Payroll Security Audit Suite (Solidity 0.8.24 + Foundry)

[![Foundry Solidity 0.8.24 Exploit PoC & Fuzz Suite](https://github.com/mojtabits/evm-rwa-vault-audit-suite/actions/workflows/foundry-ci.yml/badge.svg)](https://github.com/mojtabits/evm-rwa-vault-audit-suite/actions/workflows/foundry-ci.yml)

End-to-end **Solidity `0.8.24` (`cancun`) Smart Contract Audit & Hardened Reference Implementation** demonstrating executable **Foundry Exploit PoCs**, **256-run Stateful Fuzzing**, **EIP-1153 Yul Transient Storage Reentrancy Locks**, **ERC-4626 Inflation Defense**, and **Compliant RWA Merkle Payroll/Dividend Distribution**.

## Contents

- **[`python_indexer/`](python_indexer/) (`rwa_attestation_etl.py` + `schema.sql` + `test_etl.py`)** — Multi-Tenant **RWA Compliance Ingestion & Reorg-Safe On-Chain Attestation Reconciler (Python + PostgreSQL 16)** validating ISO-17442 LEI checksums (MOD 97-10), versioned regulatory taxonomies, deterministic canonical SHA-256 digests, idempotent `(chain_id, tx_hash, log_index)` anchoring, and automatic shallow-reorg rollback (`REORG_ORPHANED`).
- **[`src/EncryptedDataAccessProtocol.sol`](src/EncryptedDataAccessProtocol.sol) + [`test/EncryptedDataAccessProtocol.t.sol`](test/EncryptedDataAccessProtocol.t.sol)** — User-Owned **Encrypted Financial Data Exchange & Access-Control Protocol (`EIP-712` + Selective Merkle Disclosure)** storing zero plaintext on-chain, enforcing monotonic multi-device sync versions, scoped/time-bounded DEK capability grants with EIP-2 signature malleability & replay protection, `O(1)` `keyEpoch` mass revocation, and 256-run Foundry stateful fuzzing.
- **[`src/AllocatedGoldToken.sol`](src/AllocatedGoldToken.sol) + [`test/AllocatedGoldToken.t.sol`](test/AllocatedGoldToken.t.sol)** — Permissioned **Allocated Physical Gold RWA Token (`1 XAUg = 1g Gold`)** for EVM Base enforcing strict Proof-of-Reserve custody invariants (`totalSupply <= confirmedAllocatedGoldUnits`), idempotent off-chain ledger `allocationRefId` / `redemptionRefId` reconciliation, role-separated governance, allowlist/denylist transfer restrictions, emergency pause, and 256-run Foundry supply-conservation fuzzing.
- **[`docs/AUDIT_REPORT_RWA_VAULT.md`](docs/AUDIT_REPORT_RWA_VAULT.md)** — Full vulnerability advisory (`[C-01]` Share Inflation Theft, `[H-01]` Read-Only Oracle Reentrancy, `[H-02]` Cross-Chain/Cross-Epoch Merkle Replay).
- **[`src/VulnerableRwaVault.sol`](src/VulnerableRwaVault.sol)** — Vulnerable RWA vault target reproducing real-world DeFi accounting & callback flaws.
- **[`src/HardenedRwaVault.sol`](src/HardenedRwaVault.sol)** — Remediated institutional RWA vault featuring virtual share offsets, inline Yul `tload`/`tstore` `nonReadReentrant` view locks, `ERC-3643`-style investor compliance registry checks, and 256-bit bitmap-nullified Merkle payouts.
- **[`test/RwaVaultAuditPoC.t.sol`](test/RwaVaultAuditPoC.t.sol)** — Self-contained Foundry exploit & mitigation suite (`forge test -vvv`).
