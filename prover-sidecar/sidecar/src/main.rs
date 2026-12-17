//! ZK prover sidecar for Reality L1 nodes.
//!
//! A separate OS process next to the JVM validator (doc/zk-prover-sidecar-design.md §5):
//! it accepts proving jobs over loopback HTTP, proves them asynchronously, and serves the
//! finished proofs. It never talks to peers, never signs with the node key, and never touches
//! consensus state — if it dies, only proof latency suffers.
//!
//! Design (Option B): the proving backend runs the wasmi WASM interpreter inside a RISC Zero
//! guest, so ANY wasm — whatever source language it was compiled from — is provable with no
//! ABI constraints. WASM images are registered once by hash (`PUT /images/:hash`); jobs
//! reference them by hash. See `backend.rs` for the risc0 backend and `wasm-exec` for the
//! execution + commitment code shared with the guest.
//!
//! Jobs are idempotent: JobId is the sha256 of the job's canonical JSON, so resubmission after
//! a crash returns the same id (and reuses the finished proof if one exists).

mod backend;

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use wasm_exec::{GuestInput, PublicValues};

use backend::ProverBackend;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProofJob {
    image_hash: String,
    function_name: String,
    values: Vec<i64>,
    execution_ref: String,
    // Calling convention (see wasm_exec::GuestInput.memory_args). Defaults false so existing
    // args-based jobs (add) are unaffected; true routes values through linear memory (variadic sum).
    #[serde(default)]
    memory_args: bool,
    // Input that is bytes, as hex (see wasm_exec::GuestInput.bytes): the bytes are written into
    // linear memory and the function is called as f(ptr, len). Absent for a job with values, and
    // left out of the job's canonical form then, so such a job keeps the id it always had.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input_bytes: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SidecarProof {
    public_values: PublicValues,
    proof_bytes: String,
}

/// Per-job cost metrics for node provisioning and energy analysis. Advisory only — never
/// part of the proof statement or any signed payload, so nodes may disagree freely.
///
/// Energy: there is no portable way to meter joules directly, so the sidecar reports the
/// primary cost drivers (cycles, segments, wall/CPU time) and, when the operator supplies
/// `CL_PROVER_WATTS` (average package power while proving, measured once with e.g.
/// `powermetrics` on macOS or RAPL on linux), an estimated `provingWallMs * watts / 1000`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobMetrics {
    /// zkVM segments the execution split into (1 = nothing for segment-level distribution to parallelize).
    segments: u64,
    /// Total proven cycles — the canonical computational cost of the job.
    total_cycles: u64,
    user_cycles: u64,
    paging_cycles: u64,
    reserved_cycles: u64,
    /// Time from job acceptance to proving start (queueing + semaphore + cross-process flock contention).
    queue_wait_ms: u64,
    proving_wall_ms: u64,
    /// Process-wide CPU time consumed during the prove call. Accurate when
    /// CL_PROVER_MAX_CONCURRENT=1 (the default); approximate otherwise.
    proving_cpu_ms: Option<u64>,
    /// `provingWallMs * CL_PROVER_WATTS / 1000`; absent when CL_PROVER_WATTS is unset.
    estimated_energy_joules: Option<f64>,
}

/// Process-wide CPU time (user + system) in milliseconds, via getrusage(RUSAGE_SELF).
fn process_cpu_ms() -> Option<u64> {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return None;
    }
    let to_ms = |tv: libc::timeval| tv.tv_sec as u64 * 1000 + tv.tv_usec as u64 / 1000;
    Some(to_ms(usage.ru_utime) + to_ms(usage.ru_stime))
}

fn prover_watts() -> Option<f64> {
    std::env::var("CL_PROVER_WATTS").ok().and_then(|v| v.parse::<f64>().ok()).filter(|w| *w > 0.0)
}

/// Wire format matches circe's derived ADT encoding on the JVM side:
/// `{"Queued":{}}`, `{"Proving":{"progressPercent":50}}`, `{"Done":{}}`, `{"Failed":{"reason":".."}}`.
/// Struct variants (not unit variants) are required so serde emits the `{"Variant":{}}` shape.
#[derive(Clone, Debug, Serialize, Deserialize)]
enum JobStatus {
    Queued {},
    #[serde(rename_all = "camelCase")]
    Proving {
        progress_percent: i32,
    },
    Done {},
    #[serde(rename_all = "camelCase")]
    Failed {
        reason: String,
    },
}

#[derive(Clone)]
struct JobEntry {
    status: JobStatus,
    proof: Option<SidecarProof>,
    metrics: Option<JobMetrics>,
    accepted_at: std::time::Instant,
}

#[derive(Clone)]
struct AppState {
    jobs: Arc<RwLock<HashMap<String, JobEntry>>>,
    images: Arc<RwLock<HashMap<String, Arc<Vec<u8>>>>>,
    backend: Arc<dyn ProverBackend>,
    // Concurrent r0vm sessions contend for memory/GPU hard enough that N jobs in parallel
    // finish later than N jobs in series; permits keep excess jobs Queued instead.
    prove_permits: Arc<tokio::sync::Semaphore>,
    // The semaphore only throttles within one process; when several sidecars share a host
    // (one per node), an exclusive flock on this file serializes proving across all of them.
    prove_lock: Option<Arc<std::path::PathBuf>>,
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn job_id(job: &ProofJob) -> String {
    // Canonical serialization of the parsed struct, not raw body bytes, so equivalent
    // submissions (whitespace, header differences) map to the same job.
    sha256_hex(serde_json::to_string(job).expect("job serializes").as_bytes())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SubmitResponse {
    job_id: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

fn bad_request(message: impl Into<String>) -> Response {
    (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: message.into() })).into_response()
}

/// Register a WASM image so jobs can reference it by hash. Idempotent; the body must hash to
/// the path segment, so an image can never be silently swapped.
async fn put_image(State(state): State<AppState>, Path(hash): Path<String>, body: Bytes) -> Response {
    let actual = sha256_hex(&body);
    if actual != hash.to_lowercase() {
        return bad_request(format!("image body hashes to {actual}, not {hash}"));
    }
    state.images.write().await.insert(actual.clone(), Arc::new(body.to_vec()));
    tracing::info!(image = %actual, size = body.len(), "image registered");
    StatusCode::OK.into_response()
}

async fn submit_job(State(state): State<AppState>, Json(job): Json<ProofJob>) -> Response {
    let id = job_id(&job);

    let input_bytes = match job.input_bytes.as_deref().map(hex::decode) {
        None => None,
        Some(Ok(bytes)) => Some(bytes),
        Some(Err(_)) => return bad_request("inputBytes is not hex"),
    };

    let wasm = match state.images.read().await.get(&job.image_hash) {
        Some(wasm) => wasm.clone(),
        None => {
            // The JVM registers the image before submitting; a miss means out-of-order startup.
            // Reject so the node's poll loop resubmits after registration.
            return bad_request(format!("image {} not registered", job.image_hash));
        }
    };

    {
        let jobs = state.jobs.read().await;
        if jobs.contains_key(&id) {
            // Idempotent resubmission: same job, same id, existing status/proof stand.
            return (StatusCode::OK, Json(SubmitResponse { job_id: id })).into_response();
        }
    }

    state.jobs.write().await.insert(
        id.clone(),
        JobEntry {
            status: JobStatus::Queued {},
            proof: None,
            metrics: None,
            accepted_at: std::time::Instant::now(),
        },
    );

    let worker_state = state.clone();
    let worker_id = id.clone();
    tokio::spawn(async move {
        let _permit = worker_state
            .prove_permits
            .clone()
            .acquire_owned()
            .await
            .expect("prover semaphore closed");

        {
            let mut jobs = worker_state.jobs.write().await;
            if let Some(entry) = jobs.get_mut(&worker_id) {
                entry.status = JobStatus::Proving { progress_percent: 0 };
            }
        }

        let guest_input = GuestInput {
            wasm: wasm.as_ref().clone(),
            function: job.function_name.clone(),
            values: job.values.clone(),
            memory_args: job.memory_args,
            bytes: input_bytes,
        };
        let backend = worker_state.backend.clone();
        let lock_path = worker_state.prove_lock.clone();
        let accepted_at = worker_state.jobs.read().await.get(&worker_id).map(|e| e.accepted_at);
        // Proving is CPU-bound (minutes on the risc0 backend); keep it off the async runtime.
        // Timing happens inside the closure so queue_wait includes flock contention and
        // proving_wall covers only the prove call itself.
        let outcome = tokio::task::spawn_blocking(move || {
            let _lock = match &lock_path {
                Some(path) => {
                    let file = std::fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .open(path.as_ref())
                        .map_err(|e| format!("open prove lock {}: {e}", path.display()))
                        .map_err(|e| (e, None))?;
                    // Held until `file` drops at the end of this closure.
                    file.lock()
                        .map_err(|e| format!("acquire prove lock {}: {e}", path.display()))
                        .map_err(|e| (e, None))?;
                    Some(file)
                }
                None => None,
            };
            let prove_started = std::time::Instant::now();
            let queue_wait_ms = accepted_at.map(|t| prove_started.duration_since(t).as_millis() as u64).unwrap_or(0);
            let cpu_before = process_cpu_ms();
            let result = backend.prove(&guest_input);
            let proving_wall_ms = prove_started.elapsed().as_millis() as u64;
            let proving_cpu_ms = match (cpu_before, process_cpu_ms()) {
                (Some(before), Some(after)) => Some(after.saturating_sub(before)),
                _ => None,
            };
            match result {
                Ok(outcome) => {
                    let metrics = JobMetrics {
                        segments: outcome.segments,
                        total_cycles: outcome.total_cycles,
                        user_cycles: outcome.user_cycles,
                        paging_cycles: outcome.paging_cycles,
                        reserved_cycles: outcome.reserved_cycles,
                        queue_wait_ms,
                        proving_wall_ms,
                        proving_cpu_ms,
                        estimated_energy_joules: prover_watts().map(|w| w * proving_wall_ms as f64 / 1000.0),
                    };
                    Ok((outcome, metrics))
                }
                Err(reason) => Err((reason, Some(proving_wall_ms))),
            }
        })
        .await
        .unwrap_or_else(|e| Err((format!("prover task panicked: {e}"), None)));

        let mut jobs = worker_state.jobs.write().await;
        if let Some(entry) = jobs.get_mut(&worker_id) {
            match outcome {
                Ok((outcome, metrics)) => {
                    entry.proof = Some(SidecarProof {
                        public_values: outcome.public_values,
                        proof_bytes: outcome.proof_bytes,
                    });
                    tracing::info!(
                        job_id = %worker_id,
                        execution_ref = %job.execution_ref,
                        segments = metrics.segments,
                        total_cycles = metrics.total_cycles,
                        user_cycles = metrics.user_cycles,
                        queue_wait_ms = metrics.queue_wait_ms,
                        proving_wall_ms = metrics.proving_wall_ms,
                        proving_cpu_ms = ?metrics.proving_cpu_ms,
                        "job proven"
                    );
                    entry.metrics = Some(metrics);
                    entry.status = JobStatus::Done {};
                }
                Err((reason, wall_ms)) => {
                    tracing::warn!(job_id = %worker_id, execution_ref = %job.execution_ref, %reason, proving_wall_ms = ?wall_ms, "job failed");
                    entry.status = JobStatus::Failed { reason };
                }
            }
        }
    });

    tracing::info!(job_id = %id, "job accepted");
    (StatusCode::OK, Json(SubmitResponse { job_id: id })).into_response()
}

async fn job_status(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.jobs.read().await.get(&id) {
        Some(entry) => (StatusCode::OK, Json(entry.status.clone())).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn job_proof(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.jobs.read().await.get(&id).and_then(|entry| entry.proof.clone()) {
        Some(proof) => (StatusCode::OK, Json(proof)).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Cost metrics for a completed job (404 until proving finishes). Advisory data for
/// provisioning/energy analysis; never part of the proof statement.
async fn job_metrics(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.jobs.read().await.get(&id).and_then(|entry| entry.metrics.clone()) {
        Some(metrics) => (StatusCode::OK, Json(metrics)).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyRequest {
    public_values: PublicValues,
    proof_bytes: String,
    /// The guest the caller wants the receipt judged against. This sidecar can only judge
    /// receipts of its own guest, so any other id is answered 409 and never `valid: false`:
    /// a verdict has to be the same on every node, and "not my guest" is not a verdict.
    #[serde(default)]
    guest_image_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifyResponse {
    valid: bool,
    /// Wall time of the receipt verification itself, for provisioning analysis. Additive
    /// field — the JVM's derived decoder tolerates it and older clients ignore it.
    verify_wall_ms: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GuestResponse {
    image_id: String,
}

/// The guest this sidecar proves with and verifies receipts of.
async fn guest(State(state): State<AppState>) -> Response {
    (StatusCode::OK, Json(GuestResponse { image_id: state.backend.guest_image_id() })).into_response()
}

/// Verify proof bytes against public values. On the risc0 backend this checks the receipt
/// cryptographically against this build's interpreter image ID and compares the journal; the
/// JVM's `ProofBackend.sidecarRemote` delegates here during consensus validation.
async fn verify(State(state): State<AppState>, Json(request): Json<VerifyRequest>) -> Response {
    let own = state.backend.guest_image_id();
    if let Some(asked) = &request.guest_image_id {
        if !asked.eq_ignore_ascii_case(&own) {
            return (StatusCode::CONFLICT, Json(GuestResponse { image_id: own })).into_response();
        }
    }
    let backend = state.backend.clone();
    let started = std::time::Instant::now();
    let outcome = tokio::task::spawn_blocking(move || backend.verify(&request.proof_bytes, &request.public_values))
        .await
        .unwrap_or_else(|e| Err(format!("verify task panicked: {e}")));
    let verify_wall_ms = started.elapsed().as_millis() as u64;
    match outcome {
        Ok(valid) => (StatusCode::OK, Json(VerifyResponse { valid, verify_wall_ms })).into_response(),
        Err(reason) => (StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse { error: reason })).into_response(),
    }
}

async fn health() -> &'static str {
    "ok"
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().init();

    let bind = std::env::var("CL_PROVER_BIND").unwrap_or_else(|_| "127.0.0.1:9020".to_string());

    let backend = backend::from_env().unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });

    let max_concurrent = std::env::var("CL_PROVER_MAX_CONCURRENT")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n >= 1)
        .unwrap_or(1);

    let prove_lock = std::env::var("CL_PROVER_LOCK_FILE").ok().map(|p| Arc::new(std::path::PathBuf::from(p)));
    let prove_lock_display = prove_lock.clone();

    let backend_name = backend.name();
    let guest_image_id = backend.guest_image_id();
    let state = AppState {
        jobs: Arc::new(RwLock::new(HashMap::new())),
        images: Arc::new(RwLock::new(HashMap::new())),
        backend: Arc::from(backend),
        prove_permits: Arc::new(tokio::sync::Semaphore::new(max_concurrent)),
        prove_lock,
    };

    let app = Router::new()
        .route("/health", get(health))
        .route("/guest", get(guest))
        .route("/images/:hash", put(put_image))
        .route("/jobs", post(submit_job))
        .route("/jobs/:id", get(job_status))
        .route("/jobs/:id/proof", get(job_proof))
        .route("/jobs/:id/metrics", get(job_metrics))
        .route("/verify", post(verify))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&bind).await.expect("bind prover sidecar");
    tracing::info!(%bind, backend = %backend_name, %guest_image_id, max_concurrent, prove_lock = ?prove_lock_display, "prover-sidecar listening");
    axum::serve(listener, app).await.expect("serve");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins the metrics wire format the JVM decodes (SidecarWireFormatSuite mirrors these
    /// literals). Field names must stay camelCase and stable.
    #[test]
    fn job_metrics_serializes_camel_case() {
        let metrics = JobMetrics {
            segments: 1,
            total_cycles: 4_194_304,
            user_cycles: 1_500_000,
            paging_cycles: 300_000,
            reserved_cycles: 100_000,
            queue_wait_ms: 25,
            proving_wall_ms: 31_000,
            proving_cpu_ms: Some(29_500),
            estimated_energy_joules: Some(1240.0),
        };
        let json = serde_json::to_value(&metrics).expect("serializes");
        let expected: serde_json::Value = serde_json::from_str(
            r#"{"segments":1,"totalCycles":4194304,"userCycles":1500000,"pagingCycles":300000,"reservedCycles":100000,"queueWaitMs":25,"provingWallMs":31000,"provingCpuMs":29500,"estimatedEnergyJoules":1240.0}"#,
        )
        .expect("expected json");
        assert_eq!(json, expected);
    }

    #[test]
    fn job_metrics_optional_fields_serialize_as_null() {
        let metrics = JobMetrics {
            segments: 2,
            total_cycles: 1,
            user_cycles: 1,
            paging_cycles: 0,
            reserved_cycles: 0,
            queue_wait_ms: 0,
            proving_wall_ms: 1,
            proving_cpu_ms: None,
            estimated_energy_joules: None,
        };
        let json = serde_json::to_value(&metrics).expect("serializes");
        assert_eq!(json["provingCpuMs"], serde_json::Value::Null);
        assert_eq!(json["estimatedEnergyJoules"], serde_json::Value::Null);
    }

    #[test]
    fn verify_response_serializes_camel_case() {
        let response = VerifyResponse {
            valid: true,
            verify_wall_ms: 120,
        };
        let json = serde_json::to_value(&response).expect("serializes");
        assert_eq!(json, serde_json::json!({"valid": true, "verifyWallMs": 120}));
    }

    #[test]
    fn guest_image_id_is_64_lowercase_hex_digits() {
        let id = backend::Risc0Backend.guest_image_id();
        assert_eq!(id.len(), 64);
        assert!(id.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)), "not lowercase hex: {id}");
    }

    #[test]
    fn guest_response_serializes_camel_case() {
        let json = serde_json::to_value(GuestResponse { image_id: "ab".repeat(32) }).unwrap();
        assert_eq!(json, serde_json::json!({"imageId": "ab".repeat(32)}));
    }

    #[test]
    fn verify_request_reads_the_guest_asked_about_and_tolerates_its_absence() {
        let public_values = serde_json::json!({"imageHash": "aa", "inputCommitment": "bb", "outputCommitment": "cc"});
        let asked: VerifyRequest = serde_json::from_value(serde_json::json!({
            "publicValues": public_values, "proofBytes": "00", "guestImageId": "ab".repeat(32)
        }))
        .unwrap();
        assert_eq!(asked.guest_image_id, Some("ab".repeat(32)));
        let unasked: VerifyRequest =
            serde_json::from_value(serde_json::json!({"publicValues": public_values, "proofBytes": "00"})).unwrap();
        assert_eq!(unasked.guest_image_id, None);
    }

    /// A job with values keeps the canonical form, and so the id, it had before jobs could carry
    /// bytes; a job with bytes reads them from `inputBytes` (SidecarWireFormatSuite mirrors this).
    #[test]
    fn proof_job_reads_input_bytes_and_leaves_them_out_when_absent() {
        let with_values: ProofJob =
            serde_json::from_str(r#"{"imageHash":"aa","functionName":"sum","values":[10,20],"executionRef":"dd","memoryArgs":true}"#)
                .expect("job with values");
        assert_eq!(with_values.input_bytes, None);
        assert_eq!(
            serde_json::to_string(&with_values).unwrap(),
            r#"{"imageHash":"aa","functionName":"sum","values":[10,20],"executionRef":"dd","memoryArgs":true}"#
        );

        let with_bytes: ProofJob = serde_json::from_str(
            r#"{"imageHash":"aa","functionName":"in_region","values":[],"executionRef":"dd","memoryArgs":false,"inputBytes":"4445"}"#,
        )
        .expect("job with bytes");
        assert_eq!(with_bytes.input_bytes.as_deref(), Some("4445"));
        assert_ne!(job_id(&with_bytes), job_id(&ProofJob { input_bytes: Some("5553".to_string()), ..with_bytes.clone() }));
    }

    #[test]
    fn process_cpu_ms_reports() {
        // Smoke: getrusage works on the platforms we build for and is monotone-ish.
        let cpu = process_cpu_ms();
        assert!(cpu.is_some());
    }
}
