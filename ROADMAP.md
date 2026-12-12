# Roadmap

Goals, not guarantees. Status reflects the repository today.

| # | Milestone | Measurable outcome | Status |
|---|-----------|--------------------|--------|
| 1 | Baseline scanner | Detects RSA, ECDSA, ECDH, EdDSA, DH, DSA in source and manifests; unit-tested | Done (heuristic) |
| 2 | Baseline benchmarks | ML-KEM-768, ML-DSA-65, SLH-DSA-SHA2-128f timing and sizes via CLI | Done |
| 3 | Scanner evaluation | Precision/recall published on a labeled set of public repositories | Planned |
| 4 | Known-answer tests | Verify implementations against NIST ACVP/KAT vectors | In progress (ML-KEM and ML-DSA keyGen: 30 vectors pass) |
| 5 | Benchmark expansion | More parameter sets, BenchmarkDotNet memory profiling, documented environment | Planned |
| 6 | Migration guide | Documented guidance for .NET and JavaScript projects, citing FIPS 203/204/205 | Planned |
| 7 | Research (optional) | Native `liboqs` comparison; GPU/FPGA only if suitable libraries and hardware are available | Exploratory |
