;; The policy the WASM rApp template hosts (modules/combined/.../examples/WasmRappTemplate.scala).
;;
;; Two functions, one for each kind of input a proof can commit to:
;;
;; eligible(age, score) takes integers as its arguments. It is 1 when the applicant is at least
;; 18 and scores at least 650, and 0 otherwise.
;;
;; in_region(ptr, len) takes a string. The node writes the string's bytes into this module's
;; memory and calls the function with where they are and how many there are. It is 1 when the
;; string is one of the two-letter country codes DE, FR and NL, and 0 otherwise.
;;
;; Results are integers in both: a proof commits to a function's results as integers.
;;
;; keys/eligibility.wasm is this file compiled; regenerate it after an edit with
;;   cd prover-sidecar && cargo test -p wasm-exec emit_eligibility -- --ignored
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
