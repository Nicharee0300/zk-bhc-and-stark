# ZK-AuthaaS STARK Implementation

STARK prover and verifier for ZK-AuthaaS authentication circuit
built on Winterfell v0.7.

## Components
- Rescue-Prime Hash (PseudoID, SessionNullifier)
- Pedersen-style Commitment
- EdDSA complexity simulation

## Run
```bash
cargo build --release
node run_stark.js
```