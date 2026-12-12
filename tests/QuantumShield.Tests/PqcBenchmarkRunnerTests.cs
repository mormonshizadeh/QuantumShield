using QuantumShield.Core;

namespace QuantumShield.Tests;

public sealed class PqcBenchmarkRunnerTests
{
    [Fact]
    public void RunAll_ReturnsStandardizedBenchmarkResults()
    {
        var runner = new PqcBenchmarkRunner();
        var results = runner.RunAll(iterations: 2);

        Assert.Equal(3, results.Count);

        var mlKem = Assert.Single(results, r => r.Algorithm == "ML-KEM");
        Assert.Equal("ML-KEM-768", mlKem.ParameterSet);
        Assert.Equal(1184, mlKem.PublicKeyBytes);
        Assert.Equal(1088, mlKem.ArtifactBytes);

        var mlDsa = Assert.Single(results, r => r.Algorithm == "ML-DSA");
        Assert.Equal("ML-DSA-65", mlDsa.ParameterSet);
        Assert.Equal(1952, mlDsa.PublicKeyBytes);

        var slhDsa = Assert.Single(results, r => r.Algorithm == "SLH-DSA");
        Assert.Equal("SLH-DSA-SHA2-128f", slhDsa.ParameterSet);
        Assert.Equal(32, slhDsa.PublicKeyBytes);
    }
}
