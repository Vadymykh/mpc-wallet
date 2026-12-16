# CGGMP24 browser benchmark

This local experiment runs the workspace's `signer-wasm` crate in three module workers. It has no coordinator connection, wallet storage or access to the app's unlocked identity. Each run discards all shares. Never send funds to the displayed test key.

## Run

Install the Rust target and matching bindings generator once. Run these commands from the workspace root with Rust and Node.js 24 available.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cd apps/web
npm ci
npm run benchmark
```

Open the local preview URL in a browser with Web Crypto Ed25519 and X25519 support. Keep the tab in the foreground. **Stop** terminates all workers. Running more than one experiment at once can affect timings.

- **Benchmark primes** launches three workers in parallel. Each generates four independent 1536-bit safe primes using CGGMP24 0.7.0 at SecurityLevel128, matching the CLI. The timer wraps only the WASM `generate_primes` call, excluding WASM initialization.
- **Run 2-of-3 creation** generates fresh ephemeral identities, verifies all membership consents and repeats the prime measurement. After all three sets are ready the workers run auxiliary generation and threshold key generation. TypeScript signs the envelopes and encrypts private rounds with HPKE. The page routes the resulting envelopes in memory. Success requires three validated local shares, matching compressed public keys and both broadcast and private traffic.

The per-worker memory figure is allocated WASM linear memory at the measurement point. It excludes JS objects, browser overhead and compiled code. The median describes three parallel samples. Wall time includes startup, the slowest prime search, cryptography and message delivery. The benchmark imposes no coordinator deadline.

## Checks

From `apps/web`, run `npm run benchmark:build` to compile release WASM, generate the bindings and type-check and bundle the benchmark. The generated files are ignored. Run `node --test tests/wasm.integration.ts` after building to verify that an unavailable Web Crypto randomness source aborts generation. From the root, run `cargo clippy -p signer-wasm --target wasm32-unknown-unknown` to check the target-specific implementation.

## Feasibility results

Measured with release WASM in headless Chromium 158.0.8127.0 on Linux x86-64, with an AMD Ryzen 9 7900X reported by the VM. Three signers ran concurrently on one machine. Another benchmark overlapped part of the prime search. These are exploratory measurements, not latency guarantees.

| Browser measurement | Completed 2-of-3 run |
| --- | ---: |
| Worker 1, four safe primes | 175.440 s |
| Worker 2, four safe primes | 227.293 s |
| Worker 3, four safe primes | 134.119 s |
| Median per signer | 175.440 s |
| Auxiliary generation after all workers were ready | 59.969 s |
| Threshold key generation and share validation | 15.3 ms |
| Total from button click to agreement | 287.32 s |

Each worker reported 1,245,184 bytes of WASM memory after prime generation and 2,818,048 bytes at completion. The instance validated its share using `KeyShare::from_parts` before discarding it. All three public keys agreed. The test exchanged 12 HPKE-encrypted private messages and 21 signed broadcasts. The release WASM artifact was 948,265 bytes (about 315 kB gzip).

An earlier run measured complete prime sets at 75.092, 139.298 and 155.877 seconds before the automation deadline interrupted the auxiliary phase. An initial prime-only experiment yielded one result at 162.113 seconds before its automation timeout. These partial runs are excluded from the table.

The completed run used `performance.now()` in Chromium. The automation host recorded about 305 seconds between the first and last console events. Treat the difference between clocks as measurement uncertainty. Even the browser timing leaves less than 13 seconds of the coordinator's 300-second budget for network, storage, receipts and variability. For integration, prepare fresh single-use primes in the worker before sending the readiness-signaling `JoinWallet` command. Discard them on cancellation or lock. Measure the remaining phases with the live coordinator before relying on that budget.

## Live coordinator check

A separate Chromium run used the wallet UI, three identities in three tabs and the local Rust coordinator. The creator prepared first, then the other two signers prepared concurrently using the wallet ID. Preparation took about seven minutes in total. From the final join to key generation took about 64 seconds, within the existing five-minute session timeout. All three dashboards displayed the same Ethereum address. Reloading and unlocking the first identity restored that address from IndexedDB.
