# QuantumShield Design

**An open-source platform for migrating software to post-quantum cryptography.**

> **Core principle:** QuantumShield does not invent cryptographic algorithms. Its contribution is discovery, risk assessment, migration planning, validation, and benchmarking. The algorithms themselves are the NIST standards (FIPS 203, FIPS 204, FIPS 205).

---

## 1. Problem statement

A cryptographically relevant quantum computer does not exist yet, but the threat already applies today:

- **Harvest now, decrypt later:** an adversary can record encrypted traffic today and decrypt it later.
- **Migration is slow:** organizations rarely know where RSA or elliptic-curve cryptography is used across their code, dependencies, certificates, and configuration.
- **Open tooling is scarce:** most cryptographic inventory tools are commercial and closed, and they do not produce reproducible output.

Mosca's inequality captures the urgency:

$$
x + y > z \;\Rightarrow\; \text{risk}
$$

where *x* is how long data must remain confidential, *y* is the time required to migrate, and *z* is the time until a cryptographically relevant quantum computer exists.

**QuantumShield answers three questions:**

1. **Where** is quantum-vulnerable cryptography used? (Discovery)
2. **How risky** is it, and what should be migrated first? (Risk)
3. **How** can it be migrated safely? (Migration, validation, benchmarking)

---

## 2. Architecture

```mermaid
flowchart TD
    subgraph Inputs
        SRC["Source code (C#, Java, JS/TS, C++)"]
        DEP["Dependency manifests (NuGet, Maven, npm)"]
        CERT["Certificates and keystores"]
        CFG["Configuration (TLS, SSH, JWT)"]
    end

    subgraph Discovery["Discovery engine"]
        HEUR["Heuristic scanner (implemented)"]
        AST["AST analyzers (Roslyn, JavaParser, TS Compiler API)"]
        DEPS["Dependency resolver"]
        X509["Certificate inspector"]
    end

    CBOM["CBOM - Cryptographic Bill of Materials (CycloneDX)"]

    subgraph Intelligence["Intelligence layer"]
        RISK["Risk engine (Mosca-based scoring)"]
        AI["AI triage (false-positive reduction, explanations)"]
    end

    subgraph Action["Action layer"]
        PLAN["Migration planner"]
        AGILE["Crypto-agility library"]
        FIX["Code fix suggestions (Roslyn)"]
    end

    subgraph Lab["PQC lab"]
        KAT["KAT / ACVP validation"]
        DIFF["Differential interop testing"]
        BENCH["Multi-backend benchmarks"]
    end

    subgraph Outputs
        SARIF["SARIF (GitHub code scanning)"]
        JSON["JSON / CBOM"]
        DASH["Web dashboard"]
        GHA["GitHub Action"]
    end

    Inputs --> Discovery --> CBOM --> Intelligence --> Action
    Lab --> PLAN
    Action --> Outputs
    CBOM --> Outputs
```

---

## 3. Modules

### 3.1 Discovery engine

| Layer | Method | Precision | Status |
|-------|--------|-----------|--------|
| Heuristic | Regular expressions over source and manifests | Low, fast | Implemented |
| AST: C# | Roslyn analyzer: `RSA.Create()`, `ECDsa`, key sizes, data flow | High | Phase 2 |
| AST: Java | JavaParser: `KeyPairGenerator.getInstance("RSA")`, `Cipher` | High | Phase 3 |
| AST: JS/TS | TypeScript Compiler API: `crypto.generateKeyPair`, `jsonwebtoken`, `node-forge` | High | Phase 3 |
| Dependencies | `packages.lock.json`, `pom.xml`, `package-lock.json`; library-to-algorithm mapping | Medium | Phase 2 |
| Certificates | X.509, PEM/PFX: signature algorithm and key size | High | Phase 2 |
| Configuration | TLS cipher suites, `sshd_config`, JWT algorithms (`RS256`, `ES256`) | Medium | Phase 3 |

Every finding must carry **traceable evidence**: file, line, detection rule, and confidence level.

```csharp
public sealed record Finding(
    string Id,                 // stable across scans
    Location Location,         // file, line, column
    CryptoAsset Asset,         // algorithm, key size, mode, primitive
    Evidence Evidence,         // rule id, matched text, analyzer kind
    Confidence Confidence,     // Low | Medium | High
    UsageContext Context       // KeyExchange | Signature | Encryption | Unknown
);
```

### 3.2 CBOM

Output follows the **CycloneDX CBOM** standard instead of a custom format. This keeps QuantumShield interoperable with existing tooling.

### 3.3 Risk engine

Each cryptographic asset receives a risk score:

$$
R = V \times E \times L \times (1 - A)
$$

| Factor | Meaning | Example |
|--------|---------|---------|
| *V*: vulnerability | Quantum vulnerability of the algorithm | RSA/ECC = 1.0, AES-128 = 0.3 (Grover), ML-KEM = 0 |
| *E*: exposure | Whether data crosses a network or stays local | Public TLS = high |
| *L*: lifetime | Required confidentiality lifetime (*x* in Mosca) | Medical records = high, session tokens = low |
| *A*: agility | Whether the algorithm sits behind an abstraction and is easy to replace | Hard-coded = 0 |

Weights are **configurable and documented**. The score is a prioritization aid, not a security verdict.

### 3.4 AI triage (strictly scoped)

**AI is used for:**

- Reducing false positives (for example, distinguishing a variable named `rsa` from actual cryptographic use).
- Classifying usage context (key exchange, signature, encryption) where AST analysis is insufficient.
- Explaining findings to developers in plain language.
- Drafting migration guides and pull request descriptions.

**AI is never used for:**

- Generating or modifying cryptographic primitives.
- Final security decisions without human review.

**Evaluation:** AI output is measured with precision and recall on a **labeled dataset** and compared against a non-AI baseline, so its contribution is quantified rather than claimed.

### 3.5 Migration planner and crypto-agility library

**Planner.** Each finding maps to a migration path:

| Current | Transitional (hybrid) | Target |
|---------|-----------------------|--------|
| ECDH / X25519 | X25519MLKEM768 (IETF TLS hybrid) | ML-KEM-768 |
| RSA key transport | Hybrid KEM | ML-KEM |
| ECDSA / RSA signatures | Composite ML-DSA (IETF drafts) | ML-DSA-65 |
| Long-lived signatures (firmware, documents) | n/a | SLH-DSA |

**Crypto-agility library (`QuantumShield.Agility`).** A C# abstraction that decouples algorithm choice from application logic:

```csharp
public interface IKeyEncapsulation
{
    string AlgorithmId { get; }
    KemKeyPair GenerateKeyPair();
    (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> publicKey);
    byte[] Decapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> ciphertext);
}

// Switching algorithms is a configuration change, not a code change
services.AddQuantumShieldCrypto(o => { o.Kem = "ML-KEM-768"; o.Provider = "BouncyCastle"; });
```

Providers: BouncyCastle, native .NET 10 APIs (`System.Security.Cryptography.MLKem` on supported platforms), and liboqs.

> Hybrid combiners are implemented only from published specifications (IETF / NIST). No custom combiners.

### 3.6 PQC lab

**a) KAT / ACVP validation.** Every backend is tested against official NIST vectors. Any mismatch fails CI.

**b) Differential interop testing.**

- Generate keys with BouncyCastle (C#), encapsulate with liboqs (C++), decapsulate with BouncyCastle (Java).
- Test every combination of implementations.
- Goal: find real incompatibilities in encodings, key formats, and edge cases, and report them upstream.

**c) Multi-backend benchmarks.**

| Backend | Language | Harness |
|---------|----------|---------|
| BouncyCastle | C# | BenchmarkDotNet (time and allocations) |
| .NET 10 native | C# | BenchmarkDotNet |
| BouncyCastle | Java | JMH |
| liboqs | C++ | Google Benchmark |

**Reproducibility rules:**

- Pin all library versions.
- Capture environment details automatically (CPU, OS, runtime, frequency).
- Warm up, then report median and percentiles (p50/p95), not only means.
- Publish raw results as JSON so anyone can reproduce them.

### 3.7 Outputs and integrations

| Output | Purpose |
|--------|---------|
| SARIF | Findings appear in GitHub's Security tab |
| GitHub Action | Scan on every pull request |
| dotnet tool | `dotnet tool install -g QuantumShield` |
| Web dashboard | React/TypeScript: CBOM view, risk map, benchmark comparison |
| VS Code extension | Inline warnings while editing (TypeScript) |

---

## 4. Repository layout

```
QuantumShield/
├── src/
│   ├── QuantumShield.Core/          C#    models, heuristic scanner (implemented)
│   ├── QuantumShield.Cli/           C#    CLI (implemented)
│   ├── QuantumShield.Analyzers/     C#    Roslyn analyzers and code fixes
│   ├── QuantumShield.Cbom/          C#    CycloneDX CBOM export
│   ├── QuantumShield.Risk/          C#    risk engine
│   ├── QuantumShield.Agility/       C#    crypto-agility library
│   └── QuantumShield.Triage/        C#    AI triage (optional, behind an interface)
├── lab/
│   ├── dotnet/                      C#    BenchmarkDotNet and KAT
│   ├── java/                        Java  JMH and BouncyCastle
│   ├── native/                      C++   liboqs and Google Benchmark
│   └── interop/                     C#    differential testing orchestrator
├── scanners/
│   ├── java/                        Java  JavaParser adapter
│   └── js/                          TS    TypeScript Compiler API adapter
├── dashboard/                       TS    React
├── action/                          TS    GitHub Action
├── datasets/                              labeled evaluation dataset
└── docs/
```

| Language | Share | Rationale |
|----------|-------|-----------|
| C# | ~60% | Core platform; Roslyn is a strong code analysis foundation |
| TypeScript/JS | ~25% | Dashboard, GitHub Action, VS Code extension, JS scanner |
| Java | ~10% | Java scanner and JMH benchmarks |
| C++ | ~5% | Thin liboqs wrapper for benchmarks and interop |

---

## 5. Phases and measurable targets

```mermaid
flowchart LR
    P0["Phase 0: Foundation (done)"] --> P1["Phase 1: Validation"]
    P1 --> P2["Phase 2: Deep C# discovery"]
    P2 --> P3["Phase 3: Multi-language and lab"]
    P3 --> P4["Phase 4: AI and agility"]
    P4 --> P5["Phase 5: Ecosystem"]
```

| Phase | Deliverables | Success criteria |
|-------|--------------|------------------|
| 0 (done) | Heuristic scanner, benchmarks for 3 algorithms, CI | Tests green; CI on 2 operating systems |
| 1 | KAT tests for ML-KEM/ML-DSA/SLH-DSA; BenchmarkDotNet; SARIF output | 100% of KAT vectors pass; benchmarks published with p50/p95 and environment data |
| 2 | Roslyn analyzer, dependency resolver, certificate inspector, CBOM | Precision ≥ 0.9 and recall ≥ 0.8 on a labeled set of 30 .NET repositories |
| 3 | Java and JS scanners; multi-backend lab; differential testing | ≥ 4 backends in the interop matrix; all combinations tested; incompatibilities reported upstream |
| 4 | AI triage, risk engine, agility library | AI reduces false positives by ≥ 30% with ≤ 5% recall loss versus baseline |
| 5 | GitHub Action, dotnet tool, dashboard | Published on NuGet and the Marketplace; complete docs; aggregate report from ≥ 20 public repositories |

These numbers are targets. If results fall short, they will be reported as measured. Negative results also have scientific value.

---

## 6. Evaluation methodology

1. **Dataset:** 30–50 public repositories (.NET, Java, JS) with manually labeled findings (real use, false positive, context). The dataset and labeling guidelines will be published.
2. **Metrics:** precision, recall, and F1 per layer (heuristic, AST, AST + AI).
3. **Ablation:** measure the contribution of each layer independently.
4. **Reproducibility:** every reported number is reproducible with one command, e.g. `quantumshield eval --dataset datasets/v1`.

---

## 7. Non-goals

- Designing new cryptographic algorithms or combiners.
- Claiming security audits or regulatory compliance.
- AI-generated cryptographic code.
- GPU/FPGA optimization, unless suitable libraries and reproducible hardware become available (exploratory only).

---

## 8. Risks

| Risk | Mitigation |
|------|------------|
| Single maintainer | Small, independent phases; each delivers standalone value |
| Changing PQC library APIs | Provider abstraction and pinned versions |
| High false-positive rate eroding trust | Per-finding confidence, AST analysis, quantitative evaluation |
| Hybrid standards still evolving | Implement only published specifications, behind feature flags |

---

## 9. Implementation order

1. KAT tests (in progress: ML-KEM and ML-DSA key generation)
2. SARIF output
3. BenchmarkDotNet harness
4. Roslyn analyzer
5. CBOM export
6. Labeled dataset and evaluation
