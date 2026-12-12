using System.Diagnostics;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace QuantumShield.Core;

/// <summary>
/// Reproducible micro-benchmarks for NIST-standardized post-quantum algorithms
/// using BouncyCastle.Cryptography.
/// </summary>
public sealed class PqcBenchmarkRunner
{
    private readonly SecureRandom _random = new();

    public IReadOnlyList<BenchmarkResult> RunAll(int iterations = 25)
    {
        if (iterations <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(iterations), "Iterations must be positive.");
        }

        return
        [
            BenchmarkMlKem768(iterations),
            BenchmarkMlDsa65(iterations),
            BenchmarkSlhDsaSha2128f(Math.Min(iterations, 10))
        ];
    }

    public BenchmarkResult BenchmarkMlKem768(int iterations)
    {
        var parameters = MLKemParameters.ml_kem_768;
        var keyGen = new MLKemKeyPairGenerator();
        keyGen.Init(new MLKemKeyGenerationParameters(_random, parameters));

        var keyGenSw = new Stopwatch();
        var encapSw = new Stopwatch();
        var decapSw = new Stopwatch();

        AsymmetricCipherKeyPair? lastPair = null;

        // Warmup
        var warmupPair = keyGen.GenerateKeyPair();
        var warmupEncap = new MLKemEncapsulator(parameters);
        warmupEncap.Init(new ParametersWithRandom(warmupPair.Public, _random));
        var encapLength = warmupEncap.EncapsulationLength;
        var secretLength = warmupEncap.SecretLength;
        var encapBuf = new byte[encapLength];
        var encapSecret = new byte[secretLength];
        var decapSecret = new byte[secretLength];

        warmupEncap.Encapsulate(encapBuf, 0, encapBuf.Length, encapSecret, 0, encapSecret.Length);
        var warmupDecap = new MLKemDecapsulator(parameters);
        warmupDecap.Init(warmupPair.Private);
        warmupDecap.Decapsulate(encapBuf, 0, encapBuf.Length, decapSecret, 0, decapSecret.Length);

        for (var i = 0; i < iterations; i++)
        {
            keyGenSw.Start();
            lastPair = keyGen.GenerateKeyPair();
            keyGenSw.Stop();

            encapSw.Start();
            var encapsulator = new MLKemEncapsulator(parameters);
            encapsulator.Init(new ParametersWithRandom(lastPair.Public, _random));
            encapsulator.Encapsulate(encapBuf, 0, encapBuf.Length, encapSecret, 0, encapSecret.Length);
            encapSw.Stop();

            decapSw.Start();
            var decapsulator = new MLKemDecapsulator(parameters);
            decapsulator.Init(lastPair.Private);
            decapsulator.Decapsulate(encapBuf, 0, encapBuf.Length, decapSecret, 0, decapSecret.Length);
            decapSw.Stop();

            if (!encapSecret.AsSpan().SequenceEqual(decapSecret))
            {
                throw new InvalidOperationException("ML-KEM-768 shared secret mismatch.");
            }
        }

        var pub = (MLKemPublicKeyParameters)lastPair!.Public;
        var priv = (MLKemPrivateKeyParameters)lastPair.Private;

        return new BenchmarkResult(
            Algorithm: "ML-KEM",
            ParameterSet: "ML-KEM-768",
            Standard: "NIST FIPS 203",
            Iterations: iterations,
            KeyGenAvgMs: keyGenSw.Elapsed.TotalMilliseconds / iterations,
            Operation1Name: "Encapsulate",
            Operation1AvgMs: encapSw.Elapsed.TotalMilliseconds / iterations,
            Operation2Name: "Decapsulate",
            Operation2AvgMs: decapSw.Elapsed.TotalMilliseconds / iterations,
            PublicKeyBytes: pub.GetEncoded().Length,
            SecretKeyBytes: priv.GetEncoded().Length,
            ArtifactBytes: encapLength
        );
    }

    public BenchmarkResult BenchmarkMlDsa65(int iterations)
    {
        var parameters = MLDsaParameters.ml_dsa_65;
        var keyGen = new MLDsaKeyPairGenerator();
        keyGen.Init(new MLDsaKeyGenerationParameters(_random, parameters));

        var message = "QuantumShield PQC Benchmark Payload"u8.ToArray();

        var keyGenSw = new Stopwatch();
        var signSw = new Stopwatch();
        var verifySw = new Stopwatch();

        AsymmetricCipherKeyPair? lastPair = null;
        byte[]? lastSignature = null;

        // Warmup
        var warmupPair = keyGen.GenerateKeyPair();
        var warmupSigner = new MLDsaSigner(parameters, deterministic: true);
        warmupSigner.Init(true, warmupPair.Private);
        warmupSigner.BlockUpdate(message, 0, message.Length);
        var warmupSig = warmupSigner.GenerateSignature();
        var warmupVerifier = new MLDsaSigner(parameters, deterministic: true);
        warmupVerifier.Init(false, warmupPair.Public);
        warmupVerifier.BlockUpdate(message, 0, message.Length);
        _ = warmupVerifier.VerifySignature(warmupSig);

        for (var i = 0; i < iterations; i++)
        {
            keyGenSw.Start();
            lastPair = keyGen.GenerateKeyPair();
            keyGenSw.Stop();

            signSw.Start();
            var signer = new MLDsaSigner(parameters, deterministic: true);
            signer.Init(true, lastPair.Private);
            signer.BlockUpdate(message, 0, message.Length);
            lastSignature = signer.GenerateSignature();
            signSw.Stop();

            verifySw.Start();
            var verifier = new MLDsaSigner(parameters, deterministic: true);
            verifier.Init(false, lastPair.Public);
            verifier.BlockUpdate(message, 0, message.Length);
            var valid = verifier.VerifySignature(lastSignature);
            verifySw.Stop();

            if (!valid)
            {
                throw new InvalidOperationException("ML-DSA-65 signature verification failed.");
            }
        }

        var pub = (MLDsaPublicKeyParameters)lastPair!.Public;
        var priv = (MLDsaPrivateKeyParameters)lastPair.Private;

        return new BenchmarkResult(
            Algorithm: "ML-DSA",
            ParameterSet: "ML-DSA-65",
            Standard: "NIST FIPS 204",
            Iterations: iterations,
            KeyGenAvgMs: keyGenSw.Elapsed.TotalMilliseconds / iterations,
            Operation1Name: "Sign",
            Operation1AvgMs: signSw.Elapsed.TotalMilliseconds / iterations,
            Operation2Name: "Verify",
            Operation2AvgMs: verifySw.Elapsed.TotalMilliseconds / iterations,
            PublicKeyBytes: pub.GetEncoded().Length,
            SecretKeyBytes: priv.GetEncoded().Length,
            ArtifactBytes: lastSignature!.Length
        );
    }

    public BenchmarkResult BenchmarkSlhDsaSha2128f(int iterations)
    {
        var parameters = SlhDsaParameters.slh_dsa_sha2_128f;
        var keyGen = new SlhDsaKeyPairGenerator();
        keyGen.Init(new SlhDsaKeyGenerationParameters(_random, parameters));

        var message = "QuantumShield PQC Benchmark Payload"u8.ToArray();

        var keyGenSw = new Stopwatch();
        var signSw = new Stopwatch();
        var verifySw = new Stopwatch();

        AsymmetricCipherKeyPair? lastPair = null;
        byte[]? lastSignature = null;

        // Warmup
        var warmupPair = keyGen.GenerateKeyPair();
        var warmupSigner = new SlhDsaSigner(parameters, deterministic: true);
        warmupSigner.Init(true, warmupPair.Private);
        warmupSigner.BlockUpdate(message, 0, message.Length);
        var warmupSig = warmupSigner.GenerateSignature();
        var warmupVerifier = new SlhDsaSigner(parameters, deterministic: true);
        warmupVerifier.Init(false, warmupPair.Public);
        warmupVerifier.BlockUpdate(message, 0, message.Length);
        _ = warmupVerifier.VerifySignature(warmupSig);

        for (var i = 0; i < iterations; i++)
        {
            keyGenSw.Start();
            lastPair = keyGen.GenerateKeyPair();
            keyGenSw.Stop();

            signSw.Start();
            var signer = new SlhDsaSigner(parameters, deterministic: true);
            signer.Init(true, lastPair.Private);
            signer.BlockUpdate(message, 0, message.Length);
            lastSignature = signer.GenerateSignature();
            signSw.Stop();

            verifySw.Start();
            var verifier = new SlhDsaSigner(parameters, deterministic: true);
            verifier.Init(false, lastPair.Public);
            verifier.BlockUpdate(message, 0, message.Length);
            var valid = verifier.VerifySignature(lastSignature);
            verifySw.Stop();

            if (!valid)
            {
                throw new InvalidOperationException("SLH-DSA-SHA2-128f signature verification failed.");
            }
        }

        var pub = (SlhDsaPublicKeyParameters)lastPair!.Public;
        var priv = (SlhDsaPrivateKeyParameters)lastPair.Private;

        return new BenchmarkResult(
            Algorithm: "SLH-DSA",
            ParameterSet: "SLH-DSA-SHA2-128f",
            Standard: "NIST FIPS 205",
            Iterations: iterations,
            KeyGenAvgMs: keyGenSw.Elapsed.TotalMilliseconds / iterations,
            Operation1Name: "Sign",
            Operation1AvgMs: signSw.Elapsed.TotalMilliseconds / iterations,
            Operation2Name: "Verify",
            Operation2AvgMs: verifySw.Elapsed.TotalMilliseconds / iterations,
            PublicKeyBytes: pub.GetEncoded().Length,
            SecretKeyBytes: priv.GetEncoded().Length,
            ArtifactBytes: lastSignature!.Length
        );
    }
}
