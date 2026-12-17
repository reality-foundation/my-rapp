# prover-sidecar

ZK prover sidecar for Reality L1 nodes. See `doc/zk-prover-sidecar-design.md` for the full
design (§5 sidecar, §6 proof lifecycle).

A separate OS process deployed next to the JVM validator. The node registers hosted WASM
images and submits proving jobs for executions; the sidecar proves them asynchronously; the
node polls, signs the resulting `ProofRecord`, and feeds it into block consensus. The sidecar
is never on the consensus liveness path.

## Architecture (Option B)

The prover is a **general zkVM (RISC Zero) whose guest is the wasmi WASM interpreter** —
so *any* WASM, compiled from any source language, is provable with **no ABI constraints** on
hosted apps. The proof statement is:

> the canonical interpreter (pinned `WASM_INTERP_ID`), given WASM whose bytes hash to
> `imageHash`, executed `functionName` on `values` and produced outputs committing to
> `outputCommitment`.

```
wasm-exec/       shared execution + commitment conventions (wasmi) — compiled natively into
                 the sidecar AND to riscv into the guest, so both paths run identical code
sidecar/         axum service: image store, job queue, /verify; risc0 backend (the only one)
methods/         RISC Zero methods crate (excluded from default workspace; needs risc0 toolchain)
methods/guest/   the guest program: env::read(GuestInput) → execute_and_commit → env::commit
```

Everything committed to the journal is computed **inside the proven execution** — the guest
hashes the wasm bytes it actually ran and the outputs it actually computed. Nothing claimed by
the job submitter survives into the journal unchecked.

### Commitment conventions

Mirrored in `org.reality.dag.l1.zk.Commitments` (JVM) and pinned by tests on both sides
(`SidecarWireFormatSuite`, `wasm-exec` tests). Change in lockstep or all proofs stop verifying.

```
imageHash        = sha256Hex(wasmBytes)
inputCommitment  = sha256Hex("zk-input-v1:" + functionName + ":" + values.join(","))                input that is i64 values
                 = sha256Hex("zk-input-bytes-v1:" + functionName + ":" + sha256Hex(inputBytes))    input that is bytes
outputCommitment = sha256Hex("zk-output-v1:" + outputs.join(","))
```

Commitments are over what crosses the WASM boundary (never JSON): it is the only encoding the
JVM and the in-circuit interpreter can hash identically.

### Calling conventions

A job gives the function its input in one of three ways. The commitment says which values or
which bytes; the two tags keep a proof of a call with bytes from being a proof of a call with
values.

| Convention | Job | The function | What it is given |
|---|---|---|---|
| arguments | `values`, `memoryArgs` false | `f(i32\|i64, ...)` | one value for each parameter |
| values in memory | `values`, `memoryArgs` true | `f(ptr: i32, len: i32)`, exported `memory` | the values as little-endian i64s at `ptr`; `len` is their number |
| bytes in memory | `inputBytes` (hex), `values` empty | `f(ptr: i32, len: i32)`, exported `memory` | the bytes at `ptr`; `len` is their number |

Results are i32 or i64 values in all three. A string is passed as bytes, its UTF-8 encoding.
`deploy/README.md`, "Passing input to a function", has an example of each from a node's and a
requester's side.

## Backend

There is exactly one backend: **risc0**. It proves the execution in the RISC Zero zkVM;
`proofBytes` = hex(bincode(receipt)); `/verify` checks the receipt cryptographically against
`WASM_INTERP_ID` and compares the journal. The former `dev` backend (placeholder proof bytes)
was removed — the sidecar refuses to start with `CL_PROVER_BACKEND` set to anything else, and
also refuses `RISC0_DEV_MODE` (risc0's fake-receipt mode) outright.

## API

| Method | Path | Body / Response |
|---|---|---|
| PUT | `/images/:hash` | raw wasm bytes; 400 unless body hashes to `:hash` (idempotent) |
| POST | `/jobs` | `{"imageHash","functionName","values":[i64...],"executionRef","memoryArgs"?,"inputBytes"?}` → `{"jobId"}` (idempotent; 400 if image unregistered or `inputBytes` is not hex) |
| GET | `/jobs/:id` | `{"Queued":{}}` \| `{"Proving":{"progressPercent":n}}` \| `{"Done":{}}` \| `{"Failed":{"reason":".."}}` |
| GET | `/jobs/:id/proof` | `{"publicValues":{...},"proofBytes":".."}` or 404 |
| GET | `/jobs/:id/metrics` | `{"segments","totalCycles","userCycles","pagingCycles","reservedCycles","queueWaitMs","provingWallMs","provingCpuMs","estimatedEnergyJoules"}` or 404 until Done |
| POST | `/verify` | `{"publicValues":{...},"proofBytes":"..","guestImageId":".."}` → `{"valid":bool,"verifyWallMs":n}`, or 409 `{"imageId":".."}` when asked about another guest than this build's — used by JVM validators (`ProofBackend.sidecarRemote`) |
| GET | `/guest` | `{"imageId":".."}` — the image id of the guest this build proves with and verifies receipts of, 64 hex digits |
| GET | `/health` | `ok` |

Status JSON uses circe's derived ADT encoding (`{"Variant":{...}}`) so the Scala codecs decode
it directly.

### Cost metrics

`/jobs/:id/metrics` is advisory data for node provisioning and energy analysis — it is never
part of the proof statement or any signed payload. `segments` is the number of zkVM segments
the execution split into: a sustained value above 1 is the signal that segment-level
distribution (design §8 Milestone 2) would have parallelism to exploit. `totalCycles` is the
canonical computational cost of proving; `queueWaitMs` (acceptance → proving start, including
lock contention) is the signal for "too few provers". Direct energy metering is not portably
possible: measure the host's average package power while proving once (macOS `powermetrics`,
linux RAPL) and set `CL_PROVER_WATTS` — the sidecar then reports
`estimatedEnergyJoules = provingWallMs × watts / 1000` per job. `provingCpuMs` is process-wide
(getrusage) and accurate at the default `CL_PROVER_MAX_CONCURRENT=1`.

The JVM aggregates these with its own wasm-execution and verification timings per execution at
`GET /wasm-metrics` on the L1 public port (`ZkMetricsRegistry`; node-side joules estimates via
`CL_NODE_WATTS`).

## Build & run

```bash
# install the risc0 toolchain once (required — the guest ELF is part of the build)
curl -L https://risczero.com/install | bash && rzup install
cargo run --release
```

### Prove, then verify

Two tests prove and verify with no node and no cluster (about half a minute each on an Apple
silicon laptop). Run them one at a time: two provers at once are far slower than one after the
other.

```bash
cargo test --release -p prover-sidecar prove_then_verify -- --test-threads=1
```

- `prove_then_verify_binds_the_binary_the_inputs_and_the_output` makes a real zkVM proof of
  `add(10, 20)` in `keys/wasm_ops.wasm`. It checks that the proof verifies for the binary's
  digest, those inputs and the output 30, and that the same proof bytes are rejected when only
  the output is claimed to be 31, when only the inputs or only the binary are claimed to be
  others, and when the receipt is truncated or has one digit changed.
- `prove_then_verify_binds_a_string_input` does the same for a function that takes a string,
  `in_region("DE")` in `keys/eligibility.wasm`. The proof is rejected for another string, for
  the same bytes claimed as integer values, and for the other result.

Both are skipped by a plain `cargo test`, because an unoptimised prover is too slow.

For the same check against a cluster, with a binary of your own, see "The template rApp" below.

`WASM_INTERP_ID` (the interpreter guest's image ID) is the trust anchor of every proof:
validators only accept receipts from that exact guest build. It comes out of the build, and two
builds of these sources need not agree on it (the toolchain and the paths it is built under go
into the ELF), so nothing in this directory states it. What states it:

- **The sidecar**, at `GET /guest` and in its startup log line.
- **Every proof**: a node writes the guest its sidecar proves with into the `ProofRecord` it
  signs (`guestImageId`), which goes on chain with the proof.
- **The chain**: a network fixes the guest it accepts proofs of when its genesis is created
  (`CL_ZK_GUEST_IMAGE_ID`, the id itself, or `from-sidecar` to take it from the genesis node's
  sidecar) and carries it in every later state. A chain created without it has the proof rule
  off; one created with it rejects a proof that states another guest, on every node.

A sidecar asked to verify a receipt of another guest than its own answers 409, never
`valid: false`: it cannot judge that receipt, and a verdict has to be the same on every node.
A node whose sidecar is not a build of its chain's guest therefore cannot validate the chain's
proofs, and it does not ask that sidecar to prove. Run every node of a network on one sidecar
build, and coordinate a guest upgrade like a protocol change: it needs a new genesis.

## The template rApp

A small application that hosts a WASM policy on a three-node cluster. Each node executes the
policy on request, its sidecar proves the execution, the proof goes on chain, and the requester
verifies it. It is meant to be reproduced as it is and then changed to host your own WASM.

The sources below are copied from the repository so they can be read in one place. The files
are what is built; if the two differ, the files are right.

### 1. The WASM

`prover-sidecar/wasm-exec/policies/eligibility.wat`, compiled to `keys/eligibility.wasm`:

```wat
(module
  ;; a function that takes bytes reads them from the memory exported under this name
  (memory (export "memory") 1)

  (func (export "eligible") (param $age i32) (param $score i32) (result i32)
    (i32.and
      (i32.ge_s (local.get $age) (i32.const 18))
      (i32.ge_s (local.get $score) (i32.const 650))))

  (func (export "in_region") (param $ptr i32) (param $len i32) (result i32)
    (local $code i32)
    (if (i32.ne (local.get $len) (i32.const 2)) (then (return (i32.const 0))))
    ;; the two bytes as one little-endian number: "DE" is 0x44 0x45, read as 0x4544
    (local.set $code (i32.load16_u (local.get $ptr)))
    (i32.or
      (i32.or
        (i32.eq (local.get $code) (i32.const 0x4544))    ;; DE
        (i32.eq (local.get $code) (i32.const 0x5246)))   ;; FR
      (i32.eq (local.get $code) (i32.const 0x4c4e)))))   ;; NL
```

- `eligible(age, score)` takes two integers as its arguments and returns 1 when the applicant
  is at least 18 and scores at least 650.
- `in_region(ptr, len)` takes a string. The node writes the string's bytes into the module's
  memory and passes where they are and how many there are. It returns 1 for `DE`, `FR` or `NL`.

The module has no imports. That is a requirement: the prover runs the module on its own, with
nothing to link it to.

### 2. The rApp

`modules/combined/src/main/scala/org/reality/combined/examples/WasmRappTemplate.scala`. This is
the whole application; it is the file you copy.

```scala
package org.reality.combined.examples

import org.reality.dag.l1.WasmExecutionParams

import io.circe.{Decoder, Json}
import io.github.kawamuray.wasmtime.Val

object WasmRappTemplatePrograms {

  private val wasmPath: String = sys.env.getOrElse("CL_WASM_PATH", "keys/eligibility.wasm")

  /** i32 eligible(i32 age, i32 score). `params` is the JSON array `[age, score]`. */
  val eligible: WasmExecutionParams[(Int, Int), Int] = WasmExecutionParams(
    wasmPath = wasmPath,
    functionName = "eligible",
    paramsConverter = (p: (Int, Int)) => Array(Val.fromI32(p._1), Val.fromI32(p._2)),
    resultConverter = (vals: Array[Val]) => vals(0).i32(),
    serializeToJson = (decision: Int) => Json.obj("eligible" -> Json.fromBoolean(decision == 1)),
    paramsDecoder = summon[Decoder[(Int, Int)]]
  )

  /** i32 in_region(i32 ptr, i32 len). `params` is a JSON string, passed as its UTF-8 bytes. */
  val inRegion: WasmExecutionParams[String, Int] = WasmExecutionParams.ofText(
    wasmPath = wasmPath,
    functionName = "in_region",
    resultConverter = (vals: Array[Val]) => vals(0).i32(),
    serializeToJson = (decision: Int) => Json.obj("inRegion" -> Json.fromBoolean(decision == 1))
  )

  val all: List[WasmExecutionParams[?, ?]] = List(eligible, inRegion)
}

object WasmRappTemplateApp extends WasmZkApp(WasmRappTemplatePrograms.all)
```

What each part does:

- **`wasmPath`** is the binary the node hosts. Every function names the same file: a node hosts
  one binary, and every proof commits to that binary's digest.
- **One `WasmExecutionParams` for each exported function** tells the node how to call it:
  - `functionName` is the export. A request names it and a proof commits to it.
  - `paramsDecoder` reads the request's JSON `params`; here a pair of numbers for `eligible`
    and a string for `in_region`.
  - `paramsConverter` turns the decoded value into the function's integer arguments.
    `ofText` is used instead for a function that takes a string: the node passes the string's
    bytes in memory. "Calling conventions" above lists the three ways.
  - `resultConverter` reads the function's integer result, and `serializeToJson` shapes the
    answer the requester sees. The proof commits to the integer, not to the JSON.
- **`WasmRappTemplateApp`** is the program each node runs. All it adds to `WasmZkApp` is the
  list of functions.

### 3. What `WasmZkApp` does for you

`WasmZkApp` is in `examples/WasmZkExample.scala`, next to the template. It is a `BabelApp`: a
pipeline of typed nodes. The part that defines the application:

```scala
open class WasmZkApp(programs: List[WasmExecutionParams[?, ?]]) extends BabelApp[L0InputState, Ω] {

  private val stateChannel: MkStateChannel = new WasmZkChannel(programs)

  // which node of the cluster this process is comes from NODE_TYPE: genesis, validator1 or validator2
  private val (l0Config, l1Config) = ...

  /** POST /execute-wasm on the L1 public port. */
  private val wasmRoutes: HttpApi[IO] => AdditionalRoutes[IO] = { api =>
    val signedValidator = SignedValidator.make[IO]
    val transactionValidator = TransactionValidator.make[IO](signedValidator, SwapTransactionValidator.make[IO])
    new WasmExecutorRoutes[IO](api, transactionValidator)
  }

  val l0Node: TypedCoCellNode[L0InputState, L0OutputState] =
    BabelApp.node(CombinedL0Typed.withConfig(l0Config), config = Some(l0Config))

  val l1Node: TypedCoCellNode[L0OutputState, StateChannelState] =
    BabelApp.node(
      L1TypedForward.withConfig(l1Config),
      config = Some(l1Config),
      stateChannel = Some(stateChannel),
      customRoutes = List(wasmRoutes)
    )

  val leftAdjoint = l0Node >>> l1Node >>> BabelApp.pureNode(
    TypedCoCell.lift[StateChannelState, Ω]("StateChannelToOmega")(identity)
  )

  val pipelines = leftAdjoint :: Nil
}
```

- **`l0Node`** is the settlement layer (L0): it orders blocks into global snapshots and applies
  the chain's rules, the proof rule among them.
- **`l1Node`** is the application layer (L1). Two things are attached to it:
  - `stateChannel`, a `WasmZkChannel` over your functions. It executes requests, sends each
    execution to the sidecar at `CL_PROVER_URL` to be proven, verifies the proof that comes
    back, and puts it in a block.
  - `wasmRoutes`, the HTTP API requesters use (`/execute-wasm` and the routes under it).
- **`l0Node >>> l1Node >>> ...`** composes them into one pipeline: what L0 settles feeds L1, and
  the L1 state channel's output ends the pipeline.

One process runs both layers. The cluster is three such processes, each with a sidecar.

### 4. What happens to one request

1. The requester reads the node's terms (`GET /execute-wasm/terms`): the digest of the binary
   it hosts, its address and its price.
2. The requester signs a request that names the function, the binary's digest and a commitment
   to the input, and attaches a payment of the price to the node (`POST /execute-wasm`).
3. The node runs the function and publishes the result at once
   (`GET /execute-wasm/results/{key}`). Until there is a proof, the result is the node's word.
4. The node's sidecar proves the execution in the zkVM. The proof commits to the binary's
   digest, the function with its input, and the output.
5. The node verifies the proof, signs it, adds it to the published result, and submits it on
   chain with the request it answers.
6. Every L0 validator checks it before it can enter a snapshot: the proof is of the guest the
   chain pins, it is of the binary, the input and the node the requester signed for, and the
   receipt verifies.
7. The requester verifies the proof with a sidecar it trusts, for the output it was told. The
   same proof is rejected for any other output, input or binary.

`WasmProofClient` (`examples/WasmProofClient.scala`) does steps 1, 2, 3 and 7 for a requester.

### 5. Reproduce it

Needed: a JDK and sbt, Docker, and Rust with the risc0 toolchain (`rzup install`).

```bash
# the node jar; exactly one assembly jar may sit in target/out/jvm/scala-3*/reality-combined/
sbt "combinedJVM / assembly"

# x86_64 Linux: the cluster runs its own three sidecars
MAIN_CLASS=org.reality.combined.examples.WasmRappTemplateApp CL_WASM_PATH=keys/eligibility.wasm \
  docker compose -f deploy/compose/wasmzk.yml up --build

# Apple silicon: the sidecar does not prove under emulation, so run one on the host instead
(cd prover-sidecar && CL_PROVER_BIND=0.0.0.0:9020 cargo run --release) &
CL_PROVER_URL_OVERRIDE=http://host.docker.internal:9020 \
  MAIN_CLASS=org.reality.combined.examples.WasmRappTemplateApp CL_WASM_PATH=keys/eligibility.wasm \
  docker compose -f deploy/compose/wasmzk.yml up --build genesis validator1 validator2
```

Wait until `curl localhost:9010/execute-wasm/terms` answers, then ask for a decision. The
verifier is `http://localhost:9021` on Linux (the default) and `http://localhost:9020` with a
host sidecar.

```bash
JAR=$(ls target/out/jvm/scala-3*/reality-combined/reality-combined-assembly-*.jar)
TEMPLATE_VERIFIER=http://localhost:9020 java -cp $JAR org.reality.combined.examples.WasmRappTemplateClient 25 700
TEMPLATE_VERIFIER=http://localhost:9020 java -cp $JAR org.reality.combined.examples.WasmRappTemplateClient DE
```

The first asks `eligible(25, 700)` and prints:

```
answer   {"eligible":true}, outputs [1]
proof    223634 bytes, by node fbf91bc197ece694…
verify   the node's signed record of this execution: accepted
verify   eligible(25, 700) = [1]: accepted
verify   the same proof, eligible(25, 700) = [0]: rejected
```

The second asks `in_region("DE")` and prints:

```
request  in_region("DE") of localhost:9010, as NET7QrKeoHbYezJ6YHUCt7PJDixWgxM4vfKz8qVT
answer   {"inRegion":true}, outputs [1]
proof    223634 bytes, by node fbf91bc197ece694…
verify   the node's signed record of this execution: accepted
verify   in_region("DE") = [1]: accepted
verify   the same proof, in_region("DE") = [0]: rejected
```

The client exits 0 only when the proof is accepted for the answer given and rejected for the
opposite one.

The whole flow also runs as one test, which starts and stops the cluster itself:

```bash
sbt 'integration/testOnly org.reality.combined.ClusterIntegrationSuite -- -o "*WasmZk template*"'
```

### 6. Add your own WASM

1. **Build your module** to a `.wasm` file and put it in `keys/` (every node image copies that
   directory). What it has to satisfy:
   - No imports: no WASI, no host functions.
   - Each function takes its input in one of the three ways under "Calling conventions", and
     returns `i32` or `i64` values.
   - A function that reads its input from memory exports the memory as `memory`. The node
     writes the input at address 0, so the module must keep nothing of its own there. A
     hand-written module like the one above has nothing there. A module compiled from Rust or
     C may keep its data or stack at low addresses; link it so that region is free.
   - It is deterministic: the node and the prover each run it, and their results must agree.
2. **Copy `WasmRappTemplate.scala`** to a file of your own, rename the two objects, set
   `wasmPath` to your file and write one `WasmExecutionParams` for each function.
3. **Rebuild and start** the cluster with your object as `MAIN_CLASS` and your file as
   `CL_WASM_PATH`:

   ```bash
   sbt "combinedJVM / assembly"
   MAIN_CLASS=org.reality.combined.examples.MyRappApp CL_WASM_PATH=keys/my_policy.wasm \
     docker compose -f deploy/compose/wasmzk.yml up --build
   ```
4. **Call it.** From Scala:

   ```scala
   val image = Commitments.ofImage(Files.readAllBytes(Paths.get("keys/my_policy.wasm")))
   val backend = ProofBackend.sidecarRemote[IO](client, verifierUri)
   for {
     guest     <- backend.guestImageId
     requester <- WasmProofClient.make[IO](client, "localhost:9010", key, image)
     proven    <- requester.request("my_function", List(1L, 2L))       // or requestText("my_function", "text")
     record    <- WasmProofClient.verify[IO](backend, guest, image, proven)
     claim     <- WasmProofClient.verifyClaim[IO](backend, guest, image, "my_function", proven.input, proven.outputs, proven)
   } yield record.isRight && claim
   ```

   `key` signs the requests and pays for them, so its address has to hold the node's price for
   each one. The development clusters fund `keys/genesis-keys/key-0.p12` (alias `alias`,
   password `password`).

What the template does not do:

- It does not tie the binary to a deployed rApp. A node hosts the file it is started with, and
  nothing on chain says which binary an rApp runs.
- The input and the output are public: they go on chain with the proof.
- The guest id a sidecar reports is not reproducible across machines, so every sidecar of a
  cluster, and the one you verify with, has to be the same build.

`deploy/README.md`, "Passing input to a function", has a worked example of each calling
convention from the node's and the requester's side.

## From your own project

The template can also be built outside this repository: your project takes the Reality jar as a
dependency, defines the rApp, and brings its own Dockerfile and compose file. Every file below
was built and run as shown, on Apple silicon, with one sidecar on the host.

### What you need

| What | From | Goes in |
|---|---|---|
| `reality-combined-assembly-<version>.jar` | sent to you | `lib/` |
| The `prover-sidecar/` source directory | sent to you | anywhere; it is built and run on its own |
| The `keys/` directory (node keystores, `genesis.csv`, `genesis-keys/`) | sent to you | `keys/` |
| Your WASM binary | you (`eligibility.wasm` to start with) | `wasm/my_policy.wasm` |

The keys are development keys with the password `password`. They are for a local cluster only.

Tools: a JDK (17 or later), sbt, Docker, and Rust with the RISC Zero toolchain for the sidecar
(`curl -L https://risczero.com/install | bash && rzup install`).

### The project

```
my-rapp/
  build.sbt
  project/build.properties
  lib/reality-combined-assembly-<version>.jar
  keys/...
  wasm/my_policy.wasm
  src/main/scala/MyRapp.scala
  src/main/scala/MyClient.scala
  Dockerfile
  docker-compose.yml
```

`project/build.properties`:

```
sbt.version=1.11.6
```

`build.sbt`. sbt treats every jar in `lib/` as a dependency, so nothing else is declared. The
Scala version has to be the one Reality is built with.

```scala
ThisBuild / scalaVersion := "3.10.1"

lazy val root = (project in file("."))
  .settings(
    name := "my-rapp",
    version := "0.1.0",
    // the Reality jar in lib/ is picked up as an unmanaged dependency; it brings every library the node needs
    Compile / mainClass := Some("MyRappApp")
  )
```

`src/main/scala/MyRapp.scala`, the rApp. It is the template with your names; "The template
rApp" above explains each part.

```scala
import org.reality.combined.examples.WasmZkApp
import org.reality.dag.l1.WasmExecutionParams

import io.circe.{Decoder, Json}
import io.github.kawamuray.wasmtime.Val

object MyRappPrograms {

  // the path of the binary inside the node's container
  private val wasmPath: String = sys.env.getOrElse("CL_WASM_PATH", "wasm/my_policy.wasm")

  val eligible: WasmExecutionParams[(Int, Int), Int] = WasmExecutionParams(
    wasmPath = wasmPath,
    functionName = "eligible",
    paramsConverter = (p: (Int, Int)) => Array(Val.fromI32(p._1), Val.fromI32(p._2)),
    resultConverter = (vals: Array[Val]) => vals(0).i32(),
    serializeToJson = (decision: Int) => Json.obj("eligible" -> Json.fromBoolean(decision == 1)),
    paramsDecoder = summon[Decoder[(Int, Int)]]
  )

  val inRegion: WasmExecutionParams[String, Int] = WasmExecutionParams.ofText(
    wasmPath = wasmPath,
    functionName = "in_region",
    resultConverter = (vals: Array[Val]) => vals(0).i32(),
    serializeToJson = (decision: Int) => Json.obj("inRegion" -> Json.fromBoolean(decision == 1))
  )

  val all: List[WasmExecutionParams[?, ?]] = List(eligible, inRegion)
}

object MyRappApp extends WasmZkApp(MyRappPrograms.all)
```

`Dockerfile`, the node image. The WASM binary is not inside either jar: the node reads it from
the path in `CL_WASM_PATH` when it starts, so the image copies it.

```dockerfile
# The node: the Reality jar, this project's jar, the keys and the WASM binary.
# amazoncorretto is glibc-based, which the WASM runtime's native library needs.
FROM amazoncorretto:17
RUN yum install -y -q curl && yum clean all || true
WORKDIR /app
COPY keys/ keys/
COPY wasm/ wasm/
COPY lib/reality-combined-assembly-*.jar reality.jar
COPY target/scala-3.10.1/my-rapp_3-0.1.0.jar my-rapp.jar
CMD ["java", "-cp", "reality.jar:my-rapp.jar", "MyRappApp"]
```

`docker-compose.yml`, three nodes that all use the sidecar on the host:

```yaml
# Three nodes, each an L0 and an L1 in one process. Every node sends its proof jobs to the
# prover sidecar running on the host at port 9020.
x-node: &node
  build: .
  extra_hosts:
    - "host.docker.internal:host-gateway"
  networks:
    - rapp

x-env: &env
  GENESIS_HOST: genesis
  CL_WASM_PATH: wasm/my_policy.wasm
  CL_PROVER_URL: http://host.docker.internal:9020
  CL_PROVER_DEADLINE_SECONDS: 1800

services:
  genesis:
    <<: *node
    environment:
      <<: *env
      NODE_TYPE: genesis
      SELF_HOST: genesis
      # the chain accepts proofs of one zk guest, fixed when the chain is created: the one the sidecar reports
      CL_ZK_GUEST_IMAGE_ID: from-sidecar
    ports: ["9000:9000", "9010:9010"]
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:9000/cluster/info"]
      interval: 5s
      timeout: 10s
      retries: 30
      start_period: 30s

  validator1:
    <<: *node
    environment:
      <<: *env
      NODE_TYPE: validator1
      SELF_HOST: validator1
    depends_on:
      genesis:
        condition: service_healthy
    ports: ["9040:9040", "9050:9050"]

  validator2:
    <<: *node
    environment:
      <<: *env
      NODE_TYPE: validator2
      SELF_HOST: validator2
    depends_on:
      genesis:
        condition: service_healthy
    ports: ["9060:9060", "9070:9070"]

networks:
  rapp:
```

`src/main/scala/MyClient.scala`, a requester for your own functions:

```scala
import java.nio.file.{Files, Paths}

import cats.effect.{ExitCode, IO, IOApp}
import cats.syntax.all.*

import org.reality.combined.examples.WasmProofClient
import org.reality.dag.l1.zk.{Commitments, ProofBackend}
import org.reality.keytool.{KeyStoreLoadFailure, KeyStoreUtils}
import org.reality.security.SecurityProvider

import org.http4s.Uri
import org.http4s.ember.client.EmberClientBuilder

// Asks a node to run one hosted function on a string, waits for the proof and verifies it.
//   java -cp "lib/*:target/scala-3.10.1/my-rapp_3-0.1.0.jar" MyClient in_region DE
object MyClient extends IOApp {

  def run(args: List[String]): IO[ExitCode] = {
    val function = args.headOption.getOrElse("in_region")
    val text = args.drop(1).headOption.getOrElse("DE")
    val node = sys.env.getOrElse("NODE", "localhost:9010")
    val verifier = Uri.unsafeFromString(sys.env.getOrElse("VERIFIER", "http://localhost:9020"))

    SecurityProvider.forAsync[IO].use { sp =>
      given SecurityProvider[IO] = sp
      EmberClientBuilder.default[IO].build.use { client =>
        for {
          // the digest of your own copy of the binary: the node must host exactly this file
          image <- IO.blocking(Files.readAllBytes(Paths.get("wasm/my_policy.wasm"))).map(Commitments.ofImage)
          // the key that signs the request and pays for it
          key <- KeyStoreUtils
            .loadKeyPair[IO]("keys/genesis-keys/key-0.p12", "alias", "password".toCharArray)
            .flatMap(_.leftMap(KeyStoreLoadFailure.apply).liftTo[IO])
          backend = ProofBackend.sidecarRemote[IO](client, verifier)
          guest <- backend.guestImageId

          requester <- WasmProofClient.make[IO](client, node, key, image)
          proven <- requester.requestText(function, text) // integers: requester.request(function, List(25L, 700L))
          _ <- IO.println(s"$function(\"$text\") = ${proven.outputs}, answer ${proven.execution.result.noSpaces}")

          // the node's signed record: who proved it, and that it is a proof of this execution
          record <- WasmProofClient.verify[IO](backend, guest, image, proven)
          // the claim itself, from the proof bytes alone: this binary, this function and input, these outputs
          claimed <- WasmProofClient.verifyClaim[IO](backend, guest, image, function, proven.input, proven.outputs, proven)
          // the same proof must not support any other output
          other <- WasmProofClient.verifyClaim[IO](backend, guest, image, function, proven.input, proven.outputs.map(_ + 1), proven)
          _ <- IO.println(s"record ${record.isRight}, claimed output accepted $claimed, another output accepted $other")
        } yield if record.isRight && claimed && !other then ExitCode.Success else ExitCode.Error
      }
    }
  }
}
```

### Run it

```bash
# 1. the sidecar, on the host, in its own terminal (the first build takes several minutes)
cd prover-sidecar && CL_PROVER_BIND=0.0.0.0:9020 cargo run --release

# 2. your project's jar, then the cluster
cd my-rapp
sbt package
docker compose up --build -d

# 3. wait until this answers with the node's terms
curl localhost:9010/execute-wasm/terms

# 4. ask for a decision on a string and verify the proof
java -cp "lib/*:target/scala-3.10.1/my-rapp_3-0.1.0.jar" MyClient in_region DE
```

Step 4 prints, after about half a minute:

```
in_region("DE") = List(1), answer {"inRegion":true}
record true, claimed output accepted true, another output accepted false
```

The client that ships in the Reality jar works here too, for the two functions of the template
policy:

```bash
CL_WASM_PATH=wasm/my_policy.wasm TEMPLATE_VERIFIER=http://localhost:9020 \
  java -cp "lib/*" org.reality.combined.examples.WasmRappTemplateClient DE
```

Stop with `docker compose down` and by ending the sidecar.

### Make it yours

1. Replace `wasm/my_policy.wasm` with your binary ("Add your own WASM" above lists what a
   module has to satisfy).
2. In `MyRapp.scala`, describe each function your binary exports.
3. `sbt package`, then `docker compose up --build -d` again. The chain is created anew each
   time the cluster starts.
4. Call your functions from `MyClient` with `requestText` for a string or `request` for
   integers.

### What to expect elsewhere

- **x86 Linux:** the same steps should work; the compose file's `extra_hosts` entry is what lets
  the containers reach a sidecar on the host. This path has not been run.
- **The sidecar needs the RISC Zero toolchain at run time too.** It hands proving to the `r0vm`
  program that `rzup install` puts on your `PATH`, at the version the sidecar is built against
  (1.2.6).
- **Use one sidecar build throughout.** The chain pins the guest id of the sidecar it starts
  with, and that id differs between machines and builds. Verify with the same sidecar.
- **Proving time** is about half a minute for a request on an Apple silicon laptop and can be
  minutes on a CPU without acceleration.

## Configuration

| Env var | Default | Meaning |
|---|---|---|
| `CL_PROVER_BIND` | `127.0.0.1:9020` | Listen address (keep on loopback / pod-internal) |
| `CL_PROVER_BACKEND` | `risc0` | Only `risc0` is accepted; anything else aborts startup |
| `CL_PROVER_MAX_CONCURRENT` | `1` | Maximum proving jobs in flight; excess jobs wait as `Queued`. Concurrent r0vm sessions contend for memory/GPU so hard that N parallel jobs finish *later* than N serial ones on a single machine — raise only when the host is sized for multiple provers |
| `CL_PROVER_LOCK_FILE` | unset | Path to a shared lock file; when set, an exclusive flock is held around each proving run. `CL_PROVER_MAX_CONCURRENT` only throttles within one process — set this (to the same path) on every sidecar when several share a host, so proving is serialized across all of them |
| `CL_PROVER_WATTS` | unset | Operator-measured average package power (W) of this host while proving; enables `estimatedEnergyJoules` in job metrics |
| `RISC0_DEV_MODE` | unset | Must stay unset/0 — the sidecar refuses to start if enabled (fake receipts are not proofs) |

JVM side (`ZkProverConfig.fromEnv`): `CL_PROVER_ENABLED`, `CL_PROVER_URL`,
`CL_PROVER_POLL_INTERVAL_SECONDS`, `CL_PROVER_DEADLINE_SECONDS`. A node's calls to `/verify`
are made from block acceptance and are bounded (`ProofBackend.VerifierLimits`):
`CL_PROVER_VERIFY_TIMEOUT_SECONDS` (default 20) for one call and `CL_PROVER_VERIFY_ATTEMPTS`
(default 3) before the node gives up on a verdict. `CL_ZK_GUEST_IMAGE_ID` is read once, by the
node that creates a genesis.

Deployment (design §5.1): a second container in the L1 pod with hard CPU/memory limits so
proving can never starve consensus. risc0 backend sizing: tens of GB RAM; GPU acceleration
supported by the zkVM for serious throughput.
