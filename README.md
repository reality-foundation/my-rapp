# my-rapp

A starter project for Reality's zk execution proofs of WASM. One proof binds three things: the
WASM module (by its digest), the inputs, and the output. This project shows that in two ways:

1. **A test with only the prover** (`src/test/scala/ProofBindingSuite.scala`): make a real
   proof, then verify it. The same proof passes with the correct output and fails when only the
   claimed output is flipped. No cluster is needed.
2. **An rApp on a local three-node cluster** (`src/main/scala/MyRapp.scala`): the nodes host the
   module, prove each requested execution and put the proofs on chain, and a requester verifies
   them (`src/main/scala/MyClient.scala`).

## What is here

| Path | What it is |
|---|---|
| `lib/reality-combined-assembly-0.45.0+17-0eac290a.jar` | Reality, built from commit `0eac290a` of branch `zk-sidecar-fixes`. The node, the rApp base classes and the client library. |
| `prover-sidecar/` | Source of the prover and verifier (Rust, RISC Zero), from the same commit. Its `README.md` is the full documentation. |
| `wasm/my_policy.wasm` | The module: a small eligibility policy with `eligible(age, score)` and `in_region(country)`. Its source is `prover-sidecar/wasm-exec/policies/eligibility.wat`. |
| `src/test/scala/ProofBindingSuite.scala` | The prove-then-verify tests. |
| `src/main/scala/MyRapp.scala`, `MyClient.scala` | The rApp and a requester. |
| `Dockerfile`, `docker-compose.yml` | The node image and the three-node cluster. |
| `keys/` | Development keystores and genesis for the local cluster (password `password`). Not for anything else. |

## Tools

- A JDK (17 or later) and sbt.
- Rust and the RISC Zero toolchain: `curl -L https://risczero.com/install | bash && rzup install`.
- Docker, for the cluster only.

## 1. Prove, then verify (no cluster)

```bash
# terminal 1: the prover and verifier, on 127.0.0.1:9020 (the first build takes a few minutes)
cd prover-sidecar && cargo run --release

# terminal 2
sbt test
```

```
+ a claim is three commitments: the module's digest, the function with its inputs, and the outputs
+ integers: the proof of eligible(25, 700) passes for output 1 and fails when only the output is flipped to 0
+ a string: the proof of in_region("DE") passes for output 1 and fails when only the output is flipped to 0
Passed: Total 3, Failed 0, Errors 0, Passed 3
```

Each proving test takes about half a minute on an Apple silicon laptop. Without a sidecar
running they are reported as ignored, and say so.

Read `ProofBindingSuite.scala` top to bottom: it computes the module's digest, builds a claim
from a digest, inputs and outputs, asks the sidecar for a proof (`POST /jobs`), and asks it to
verify that proof against several claims (`POST /verify`).

The sidecar has the same check as a test of its own, with no JVM involved:

```bash
cd prover-sidecar && cargo test --release -p prover-sidecar prove_then_verify -- --test-threads=1
```

## 2. The rApp on a cluster

```bash
# terminal 1: the sidecar, reachable from the containers
cd prover-sidecar && CL_PROVER_BIND=0.0.0.0:9020 cargo run --release

# terminal 2
sbt package
docker compose up --build -d
curl localhost:9010/execute-wasm/terms        # answers when the cluster is ready
java -cp "lib/*:target/scala-3.10.1/my-rapp_3-0.1.0.jar" MyClient in_region DE
```

```
in_region("DE") = List(1), answer {"inRegion":true}
record true, claimed output accepted true, another output accepted false
```

Stop with `docker compose down`.

## Use your own WASM

1. Replace `wasm/my_policy.wasm` with your binary.
2. Describe its exported functions in `src/main/scala/MyRapp.scala`, and change the function
   names and inputs in the test and in `MyClient.scala`.
3. `sbt test` for the proof alone; `sbt package` and `docker compose up --build -d` for the cluster.

What a module has to satisfy, the three ways a function can take its input (integer arguments,
a list of integers, or bytes such as a string), and how every part works are in
`prover-sidecar/README.md`, sections "Calling conventions", "The template rApp" and "From your
own project".

## Limits

- Run on Apple silicon so far. On x86 Linux the same steps are expected to work but have not
  been run.
- A function's inputs are integers or bytes, and its outputs are integers.
- The inputs and outputs are public; the proof shows the module was run on them and hides nothing.
- Verify with the same sidecar build that proved. The id of the zkVM program is part of what
  is verified, and it differs between builds and machines.
