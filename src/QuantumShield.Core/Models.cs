namespace QuantumShield.Core;

public sealed record ScanFinding(
    string FilePath,
    int LineNumber,
    string Algorithm,
    string Category,
    string MatchedText,
    string RecommendedPqcReplacement,
    string MigrationNotes
);

public sealed record ScanReport(
    string RootPath,
    int ScannedFiles,
    IReadOnlyList<ScanFinding> Findings,
    IReadOnlyDictionary<string, int> SummaryByAlgorithm
);

public sealed record BenchmarkResult(
    string Algorithm,
    string ParameterSet,
    string Standard,
    int Iterations,
    double KeyGenAvgMs,
    string Operation1Name,
    double Operation1AvgMs,
    string Operation2Name,
    double Operation2AvgMs,
    int PublicKeyBytes,
    int SecretKeyBytes,
    int ArtifactBytes
);
