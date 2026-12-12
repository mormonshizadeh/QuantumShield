using QuantumShield.Core;

namespace QuantumShield.Tests;

public sealed class CryptoScannerTests : IDisposable
{
    private readonly string _tempDir;

    public CryptoScannerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"quantumshield-tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public void ScanDirectory_DetectsClassicalAlgorithmsAndRecommendsPqc()
    {
        var sampleCs = Path.Combine(_tempDir, "SampleCrypto.cs");
        File.WriteAllText(sampleCs, """
            using System.Security.Cryptography;

            public class Sample
            {
                public void Init()
                {
                    using var rsa = RSA.Create(2048);
                    using var ecdsa = ECDsa.Create();
                    using var ecdh = ECDiffieHellman.Create();
                }
            }
            """);

        var scanner = new CryptoScanner();
        var report = scanner.ScanDirectory(_tempDir);

        Assert.Equal(1, report.ScannedFiles);
        Assert.Contains(report.Findings, f => f.Algorithm == "RSA" && f.RecommendedPqcReplacement.Contains("ML-KEM"));
        Assert.Contains(report.Findings, f => f.Algorithm == "ECDSA" && f.RecommendedPqcReplacement.Contains("ML-DSA"));
        Assert.Contains(report.Findings, f => f.Algorithm == "ECDH" && f.RecommendedPqcReplacement.Contains("ML-KEM"));
    }

    [Fact]
    public void ScanDirectory_IgnoresBuildAndDependencyDirectories()
    {
        var nodeModules = Path.Combine(_tempDir, "node_modules");
        Directory.CreateDirectory(nodeModules);
        File.WriteAllText(Path.Combine(nodeModules, "ignored.js"), "const key = RSAKey();");

        var binDir = Path.Combine(_tempDir, "bin");
        Directory.CreateDirectory(binDir);
        File.WriteAllText(Path.Combine(binDir, "ignored.cs"), "var x = RSA.Create();");

        var scanner = new CryptoScanner();
        var report = scanner.ScanDirectory(_tempDir);

        Assert.Equal(0, report.ScannedFiles);
        Assert.Empty(report.Findings);
    }

    [Fact]
    public void ToJson_ProducesValidJsonReport()
    {
        File.WriteAllText(Path.Combine(_tempDir, "auth.js"), "const alg = 'Ed25519';");

        var scanner = new CryptoScanner();
        var report = scanner.ScanDirectory(_tempDir);
        var json = CryptoScanner.ToJson(report);

        Assert.Contains("\"Algorithm\": \"EdDSA\"", json);
        Assert.Contains("\"ScannedFiles\": 1", json);
    }
}
