using System.Text.Json;
using QuantumShield.Core;

return Run(args);

static int Run(string[] args)
{
    if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
    {
        PrintUsage();
        return 0;
    }

    var command = args[0].ToLowerInvariant();
    return command switch
    {
        "scan" => RunScan(args[1..]),
        "benchmark" => RunBenchmark(args[1..]),
        _ => UnknownCommand(command)
    };
}

static int RunScan(string[] args)
{
    var json = args.Any(a => a == "--json");
    var path = args.FirstOrDefault(a => !a.StartsWith('-')) ?? ".";

    var scanner = new CryptoScanner();
    var report = scanner.ScanDirectory(path);

    if (json)
    {
        Console.WriteLine(CryptoScanner.ToJson(report));
        return 0;
    }

    Console.WriteLine($"QuantumShield Scan Report");
    Console.WriteLine($"Root: {report.RootPath}");
    Console.WriteLine($"Scanned files: {report.ScannedFiles}");
    Console.WriteLine($"Findings: {report.Findings.Count}");
    Console.WriteLine();

    if (report.Findings.Count == 0)
    {
        Console.WriteLine("No quantum-vulnerable cryptographic references matched.");
        return 0;
    }

    foreach (var finding in report.Findings)
    {
        Console.WriteLine($"[{finding.Algorithm}] {finding.FilePath}:{finding.LineNumber} -> {finding.MatchedText}");
        Console.WriteLine($"  Replace with: {finding.RecommendedPqcReplacement}");
    }

    return 0;
}

static int RunBenchmark(string[] args)
{
    var json = args.Any(a => a == "--json");
    var iterations = 25;

    for (var i = 0; i < args.Length - 1; i++)
    {
        if (args[i] == "--iterations" && int.TryParse(args[i + 1], out var parsed) && parsed > 0)
        {
            iterations = parsed;
        }
    }

    var runner = new PqcBenchmarkRunner();
    var results = runner.RunAll(iterations);

    if (json)
    {
        Console.WriteLine(JsonSerializer.Serialize(results, new JsonSerializerOptions { WriteIndented = true }));
        return 0;
    }

    Console.WriteLine("QuantumShield PQC Benchmark (BouncyCastle.Cryptography)");
    Console.WriteLine();
    foreach (var r in results)
    {
        Console.WriteLine($"{r.ParameterSet} ({r.Standard}) | iterations={r.Iterations}");
        Console.WriteLine($"  KeyGen: {r.KeyGenAvgMs:F3} ms | {r.Operation1Name}: {r.Operation1AvgMs:F3} ms | {r.Operation2Name}: {r.Operation2AvgMs:F3} ms");
        Console.WriteLine($"  Sizes (bytes): PK={r.PublicKeyBytes}, SK={r.SecretKeyBytes}, Artifact={r.ArtifactBytes}");
    }

    return 0;
}

static int UnknownCommand(string command)
{
    Console.Error.WriteLine($"Unknown command: {command}");
    PrintUsage();
    return 1;
}

static void PrintUsage()
{
    Console.WriteLine("QuantumShield - Post-Quantum Cryptography Migration Research CLI");
    Console.WriteLine();
    Console.WriteLine("Usage:");
    Console.WriteLine("  quantumshield scan <path> [--json]                  Scan source/manifests for classical crypto references");
    Console.WriteLine("  quantumshield benchmark [--iterations N] [--json]   Run ML-KEM, ML-DSA, and SLH-DSA benchmarks");
}
