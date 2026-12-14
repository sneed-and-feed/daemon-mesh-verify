import DaemonSpec.Types
import DaemonSpec.DolevYao
import DaemonSpec.PolicyKernel

/-!
# DaemonSpec.ExportVectors — Phase 0 Minimal Executable Stub

Phase 1 (`lean-prover`) will expand this executable to emit >=500 deterministic
golden vectors (250 structured boundary + 250 seeded PRNG with seed 20261214)
conforming strictly to `vectors/vector_schema.json`.
-/

open DaemonSpec

def main (args : List String) : IO Unit := do
  let outPath := args.head?.getD "../vectors/lean_golden_vectors.json"
  IO.println s!"DaemonSpec export_vectors Phase 0 stub (target: {outPath})"
