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
