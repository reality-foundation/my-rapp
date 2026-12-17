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
