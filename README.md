# QuantumShield

**Practical, reproducible tools for post-quantum cryptography migration.**

QuantumShield is an early-stage open-source research project built in C# (.NET) for developers and researchers evaluating the transition to post-quantum cryptography (PQC). It aims to make cryptographic inventory, migration experiments, and performance measurements easier to reproduce.

> **Status:** experimental prototype. The scanner is heuristic, can miss cryptographic use, and can report false positives. It is not a security audit and does not provide migration or compliance decisions.

## Project goals

- Inventory likely uses of quantum-vulnerable public-key algorithms (RSA, ECDSA, ECDH, EdDSA, DH, DSA) in source code and dependency manifests.
- Benchmark standardized NIST PQC algorithms (`ML-KEM`, `ML-DSA`, `SLH-DSA`) using established implementations (`BouncyCastle.Cryptography`).
- Document practical migration patterns, compatibility considerations, and reproducible experiments.
- Explore CPU and memory performance characteristics across platforms without inventing cryptographic primitives.

## Quick start

Requires the .NET SDK (11.0 or later). From the repository root:

```powershell
dotnet build
dotnet run --project src/QuantumShield.Cli -- scan .
```

Use JSON output for scripts:

```powershell
dotnet run --project src/QuantumShield.Cli -- scan . --json
```

Run reproducible PQC benchmarks (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-SHA2-128f`):

```powershell
dotnet run --project src/QuantumShield.Cli -- benchmark --iterations 25
```

## Development

```powershell
dotnet test
```

## Roadmap

1. **Foundation:** C#/.NET solution structure, baseline heuristic source/manifest scanner, unit tests, and initial NIST PQC benchmarks.
2. **Inventory & classification:** deeper AST/dependency-level analysis for .NET, JVM, and JavaScript/TypeScript repositories with traceable evidence.
3. **Benchmarks:** expanded parameter sets, memory allocation profiling (`BenchmarkDotNet`), and optional native `liboqs` C++ comparison adapters.
4. **Migration guidance:** map detected patterns to standards-based migration references (FIPS 203, FIPS 204, FIPS 205), with explicit uncertainty and human review.

Roadmap items are goals, not completed capabilities or guarantees.

## Security and cryptographic scope

QuantumShield will not implement new cryptographic primitives. Cryptographic operations and test vectors come from established, maintained libraries (`BouncyCastle.Cryptography`) and relevant NIST standards. Reports are informational and must be independently reviewed before changing production systems. Please do not submit secrets, private keys, or sensitive code in issues.

To report a security concern, use GitHub's private vulnerability reporting for this repository if it is enabled; otherwise contact the maintainer privately rather than opening a public issue with sensitive details.

## Contributing

Contributions are welcome. Please include tests for behavior changes, explain assumptions and limitations, and avoid presenting heuristic output as a definitive security assessment. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Released under the MIT License. See [LICENSE](LICENSE).
