using System.Text.Json;
using System.Text.RegularExpressions;

namespace QuantumShield.Core;

/// <summary>
/// Heuristic source and dependency manifest scanner for identifying references to
/// quantum-vulnerable asymmetric cryptography.
/// </summary>
public sealed partial class CryptoScanner
{
    private static readonly HashSet<string> IgnoredDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".vs", ".idea", "bin", "obj", "node_modules", "dist", "build", "target", ".venv"
    };

    private static readonly HashSet<string> SupportedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".csproj", ".java", ".js", ".ts", ".jsx", ".tsx",
        ".py", ".go", ".rs", ".c", ".cpp", ".h", ".hpp",
        ".json", ".xml", ".gradle", ".toml"
    };

    private static readonly HashSet<string> SupportedExactFilenames = new(StringComparer.OrdinalIgnoreCase)
    {
        "package.json", "pom.xml", "build.gradle", "requirements.txt", "Cargo.toml", "go.mod"
    };

    private sealed record DetectionRule(
        string Algorithm,
        string Category,
        Regex Pattern,
        string RecommendedReplacement,
        string MigrationNotes
    );

    private static readonly IReadOnlyList<DetectionRule> Rules =
    [
        new(
            "RSA",
            "Asymmetric Encryption / Signature",
            RsaRegex(),
            "ML-KEM (FIPS 203) for key establishment; ML-DSA (FIPS 204) for signatures",
            "Verify whether RSA is used for key transport or digital signatures before selecting ML-KEM or ML-DSA."
        ),
        new(
            "ECDSA",
            "Digital Signature",
            EcdsaRegex(),
            "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
            "Consider hybrid classical+PQC signatures during transition if protocol compatibility requires it."
        ),
        new(
            "ECDH",
            "Key Agreement",
            EcdhRegex(),
            "ML-KEM (FIPS 203)",
            "Replace ephemeral elliptic-curve key agreement with ML-KEM or hybrid X25519+ML-KEM."
        ),
        new(
            "EdDSA",
            "Digital Signature",
            EddsaRegex(),
            "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
            "Ed25519/Ed448 are vulnerable to Shor's algorithm; plan migration to ML-DSA."
        ),
        new(
            "DH",
            "Key Agreement",
            DhRegex(),
            "ML-KEM (FIPS 203)",
            "Finite-field Diffie-Hellman is quantum-vulnerable; migrate to ML-KEM."
        ),
        new(
            "DSA",
            "Digital Signature",
            DsaRegex(),
            "ML-DSA (FIPS 204)",
            "Legacy DSA is both classically deprecated and quantum-vulnerable."
        )
    ];

    public ScanReport ScanDirectory(string rootPath)
    {
        var fullRoot = Path.GetFullPath(rootPath);
        if (!Directory.Exists(fullRoot))
        {
            throw new DirectoryNotFoundException($"Directory not found: {fullRoot}");
        }

        var findings = new List<ScanFinding>();
        var scannedFiles = 0;

        foreach (var filePath in EnumerateCandidateFiles(fullRoot))
        {
            scannedFiles++;
            ScanFile(fullRoot, filePath, findings);
        }

        var summary = findings
            .GroupBy(f => f.Algorithm, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        return new ScanReport(fullRoot, scannedFiles, findings, summary);
    }

    public static string ToJson(ScanReport report) =>
        JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });

    private static IEnumerable<string> EnumerateCandidateFiles(string root)
    {
        var stack = new Stack<string>();
        stack.Push(root);

        while (stack.Count > 0)
        {
            var currentDir = stack.Pop();

            foreach (var subDir in Directory.EnumerateDirectories(currentDir))
            {
                var dirName = Path.GetFileName(subDir);
                if (!IgnoredDirectories.Contains(dirName))
                {
                    stack.Push(subDir);
                }
            }

            foreach (var file in Directory.EnumerateFiles(currentDir))
            {
                var fileName = Path.GetFileName(file);
                var ext = Path.GetExtension(file);
                if (SupportedExactFilenames.Contains(fileName) || SupportedExtensions.Contains(ext))
                {
                    yield return file;
                }
            }
        }
    }

    private static void ScanFile(string root, string filePath, List<ScanFinding> findings)
    {
        var relativePath = Path.GetRelativePath(root, filePath).Replace('\\', '/');
        var lineNumber = 0;

        foreach (var line in File.ReadLines(filePath))
        {
            lineNumber++;
            foreach (var rule in Rules)
            {
                var match = rule.Pattern.Match(line);
                if (!match.Success)
                {
                    continue;
                }

                findings.Add(new ScanFinding(
                    relativePath,
                    lineNumber,
                    rule.Algorithm,
                    rule.Category,
                    match.Value.Trim(),
                    rule.RecommendedReplacement,
                    rule.MigrationNotes
                ));
            }
        }
    }

    [GeneratedRegex(@"\b(RSACryptoServiceProvider|RSA\.Create|RSAKey|RSA-OAEP|RSA-PSS|PKCS1|rsa)\b", RegexOptions.IgnoreCase)]
    private static partial Regex RsaRegex();

    [GeneratedRegex(@"\b(ECDsa|ECDsaCng|ECDSA|secp256r1|secp384r1|prime256v1)\b", RegexOptions.IgnoreCase)]
    private static partial Regex EcdsaRegex();

    [GeneratedRegex(@"\b(ECDiffieHellman|ECDH|X25519|X448)\b", RegexOptions.IgnoreCase)]
    private static partial Regex EcdhRegex();

    [GeneratedRegex(@"\b(EdDSA|Ed25519|Ed448)\b", RegexOptions.IgnoreCase)]
    private static partial Regex EddsaRegex();

    [GeneratedRegex(@"\b(DiffieHellman|DHParameterSpec|DHE)\b", RegexOptions.IgnoreCase)]
    private static partial Regex DhRegex();

    [GeneratedRegex(@"\b(DSACryptoServiceProvider|DSA\.Create|KeyPairGenerator\.getInstance\(\s*""DSA""\s*\))\b", RegexOptions.IgnoreCase)]
    private static partial Regex DsaRegex();
}
