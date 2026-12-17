import java.nio.file.{Files, Paths}

import cats.effect.{IO, Resource}
import cats.syntax.all.*

import scala.concurrent.duration.*

import org.reality.dag.l1.zk.{Commitments, JobStatus, ProofBackend, ProofJob, PublicValues, SidecarProof, ZkProver}
import org.reality.security.hash.Hash

import io.circe.Json
import org.http4s.Uri
import org.http4s.client.Client
import org.http4s.ember.client.EmberClientBuilder
import weaver.*

// One execution proof binds three things: the WASM module (by its digest), the inputs, and the
// output. These tests make a real proof with the prover sidecar and then ask its verifier about
// several claims. The same proof passes for the true claim and fails when only the claimed
// output is flipped, and likewise when only the inputs or only the module are changed.
//
// Nothing here needs a cluster. It needs the prover sidecar running:
//
//   cd prover-sidecar && cargo run --release        (listens on 127.0.0.1:9020)
//   sbt test
//
// SIDECAR=http://host:port points the tests at a sidecar somewhere else. Without a sidecar the
// two proving tests are reported as ignored, and only the first test runs.
object ProofBindingSuite extends IOSuite {

  private val sidecar = Uri.unsafeFromString(sys.env.getOrElse("SIDECAR", "http://localhost:9020"))

  // The module under test: wasm/my_policy.wasm, the binary the rApp hosts.
  private val wasm: Array[Byte] = Files.readAllBytes(Paths.get("wasm/my_policy.wasm"))

  // 1. The module's digest: sha256 of the file. A proof is of this exact binary.
  private val moduleDigest: Hash = Commitments.ofImage(wasm)

  override type Res = Client[IO]
  override def sharedResource: Resource[IO, Client[IO]] = EmberClientBuilder.default[IO].build

  // A claim: "the function `function` of the module with digest `module`, called with these inputs, returned `outputs`".
  // Its three commitments are computed here, from the claim alone, and are what a verifier is asked about.
  private def claimOfIntegers(module: Hash, function: String, inputs: List[Long], outputs: List[Long]): PublicValues =
    PublicValues(module, Commitments.inputCommitment(function, inputs), Commitments.outputCommitment(outputs))

  private def claimOfText(module: Hash, function: String, input: String, outputs: List[Long]): PublicValues =
    PublicValues(module, Commitments.inputCommitmentOfText(function, input), Commitments.outputCommitment(outputs))

  pureTest("a claim is three commitments: the module's digest, the function with its inputs, and the outputs") {
    val granted = claimOfIntegers(moduleDigest, "eligible", List(25L, 700L), List(1L))
    val denied = claimOfIntegers(moduleDigest, "eligible", List(25L, 700L), List(0L))
    expect(moduleDigest.value.length == 64)
      // flipping the claimed output changes the output commitment and nothing else
      .and(expect(granted.imageHash == denied.imageHash))
      .and(expect(granted.inputCommitment == denied.inputCommitment))
      .and(expect(granted.outputCommitment != denied.outputCommitment))
      // a string input and integer inputs never commit alike, even for the same bytes
      .and(
        expect(
          Commitments.inputCommitmentOfText("in_region", "DE") != Commitments.inputCommitment("in_region", List(0x44L, 0x45L))
        )
      )
  }

  test("integers: the proof of eligible(25, 700) passes for output 1 and fails when only the output is flipped to 0") { client =>
    withSidecar(client) { (prover, verifier, guest) =>
      for {
        // prove: the sidecar runs eligible(25, 700) inside the zkVM and returns a proof
        proof <- prove(prover, ProofJob(moduleDigest, "eligible", List(25L, 700L), jobRef("eligible-25-700")))
        accepts = (claim: PublicValues) => verifier.verify(proof.proofBytes, claim, guest)

        // verify: the same proof bytes, against one claim after another
        correct <- accepts(claimOfIntegers(moduleDigest, "eligible", List(25L, 700L), List(1L)))
        outputFlipped <- accepts(claimOfIntegers(moduleDigest, "eligible", List(25L, 700L), List(0L)))
        otherInputs <- accepts(claimOfIntegers(moduleDigest, "eligible", List(17L, 700L), List(1L)))
        otherFunction <- accepts(claimOfIntegers(moduleDigest, "in_region", List(25L, 700L), List(1L)))
        otherModule <- accepts(claimOfIntegers(Commitments.ofImage("another module".getBytes), "eligible", List(25L, 700L), List(1L)))
        // and proof bytes that are not this proof
        tampered <- verifier.verify(proof.proofBytes.dropRight(64), claimOfIntegers(moduleDigest, "eligible", List(25L, 700L), List(1L)), guest)
      } yield expect(correct, "the proof must pass with the correct output")
        .and(expect(!outputFlipped, "the proof must fail when only the claimed output is flipped"))
        .and(expect(!otherInputs, "the proof must fail for other inputs"))
        .and(expect(!otherFunction, "the proof must fail for another function"))
        .and(expect(!otherModule, "the proof must fail for another module"))
        .and(expect(!tampered, "truncated proof bytes must fail"))
        // what the prover itself reported is the correct claim
        .and(expect(proof.publicValues == claimOfIntegers(moduleDigest, "eligible", List(25L, 700L), List(1L))))
    }
  }

  test("a string: the proof of in_region(\"DE\") passes for output 1 and fails when only the output is flipped to 0") { client =>
    withSidecar(client) { (prover, verifier, guest) =>
      for {
        // a string is passed to the function as its UTF-8 bytes, given to the prover as hex
        proof <- prove(
          prover,
          ProofJob(moduleDigest, "in_region", Nil, jobRef("in_region-DE"), inputBytes = Some(hex("DE".getBytes("UTF-8"))))
        )
        accepts = (claim: PublicValues) => verifier.verify(proof.proofBytes, claim, guest)

        correct <- accepts(claimOfText(moduleDigest, "in_region", "DE", List(1L)))
        outputFlipped <- accepts(claimOfText(moduleDigest, "in_region", "DE", List(0L)))
        otherString <- accepts(claimOfText(moduleDigest, "in_region", "US", List(1L)))
        sameBytesAsIntegers <- accepts(claimOfIntegers(moduleDigest, "in_region", List(0x44L, 0x45L), List(1L)))
      } yield expect(correct, "the proof must pass with the correct output")
        .and(expect(!outputFlipped, "the proof must fail when only the claimed output is flipped"))
        .and(expect(!otherString, "the proof must fail for another string"))
        .and(expect(!sameBytesAsIntegers, "the proof must fail when the same bytes are claimed as integers"))
    }
  }

  // ---- plumbing ----

  private def hex(bytes: Array[Byte]): String = bytes.map("%02x".format(_)).mkString

  // A label for the job. On a cluster it ties a proof to one request; here it only names the job.
  private def jobRef(name: String): Hash = Commitments.ofJson(Json.fromString(s"my-rapp-test:$name"))

  // The prover and the verifier are the same sidecar: POST /jobs proves, POST /verify verifies. `guest` is the id of the
  // zkVM program the sidecar proves with; a verifier is asked about a proof of that program.
  private def withSidecar(client: Client[IO])(use: (ZkProver[IO], ProofBackend[IO], String) => IO[Expectations]): IO[Expectations] = {
    val prover = ZkProver.http[IO](client, sidecar)
    val verifier = ProofBackend.sidecarRemote[IO](client, sidecar)
    prover.guestImageId.attempt.flatMap {
      case Left(_) =>
        ignore(s"no prover sidecar at $sidecar: start one with `cd prover-sidecar && cargo run --release`")
      case Right(guest) =>
        // the sidecar is given the module once, under its digest; jobs then name the digest
        prover.registerImage(moduleDigest, wasm) >> use(prover, verifier, guest)
    }
  }

  // Submit the job and wait for its proof. Proving is real: about half a minute on an Apple silicon laptop.
  private def prove(prover: ZkProver[IO], job: ProofJob): IO[SidecarProof] = {
    def await(id: Hash, remaining: FiniteDuration): IO[SidecarProof] =
      prover.status(id).flatMap {
        case JobStatus.Done =>
          prover.fetch(id).flatMap(_.liftTo[IO](new Exception("the sidecar reports the job done and has no proof")))
        case JobStatus.Failed(reason)        => IO.raiseError(new Exception(s"proving failed: $reason"))
        case _ if remaining <= Duration.Zero => IO.raiseError(new Exception("no proof within 30 minutes"))
        case _                               => IO.sleep(2.seconds) >> await(id, remaining - 2.seconds)
      }
    IO.println(s"proving ${job.functionName} ...") >> prover.submit(job).flatMap(await(_, 30.minutes))
  }
}
