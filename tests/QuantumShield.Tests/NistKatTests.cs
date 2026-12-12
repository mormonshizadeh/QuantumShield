using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;

namespace QuantumShield.Tests;

/// <summary>
/// Validates BouncyCastle ML-KEM and ML-DSA key generation against official NIST ACVP vectors.
/// </summary>
public sealed class NistKatTests
{
    private static readonly string VectorDir = Path.Combine(AppContext.BaseDirectory, "Vectors");

    public static IEnumerable<object[]> MlKemCases() => LoadCases("ML-KEM-keyGen-FIPS203.json",
        t => new object[] { t.Group, t.Test.GetProperty("tcId").GetInt32(), t.Test.GetProperty("d").GetString()!,
            t.Test.GetProperty("z").GetString()!, t.Test.GetProperty("ek").GetString()!, t.Test.GetProperty("dk").GetString()! });

    public static IEnumerable<object[]> MlDsaCases() => LoadCases("ML-DSA-keyGen-FIPS204.json",
        t => new object[] { t.Group, t.Test.GetProperty("tcId").GetInt32(), t.Test.GetProperty("seed").GetString()!,
            t.Test.GetProperty("pk").GetString()!, t.Test.GetProperty("sk").GetString()! });

    [Theory]
    [MemberData(nameof(MlKemCases))]
    public void MlKem_KeyGen_MatchesNistVector(string parameterSet, int tcId, string d, string z, string ek, string dk)
    {
        var parameters = parameterSet switch
        {
            "ML-KEM-512" => MLKemParameters.ml_kem_512,
            "ML-KEM-768" => MLKemParameters.ml_kem_768,
            "ML-KEM-1024" => MLKemParameters.ml_kem_1024,
            _ => throw new NotSupportedException(parameterSet)
        };

        // FIPS 203 seed = d || z
        var seed = Convert.FromHexString(d + z);
        var privateKey = MLKemPrivateKeyParameters.FromSeed(parameters, seed);

        Assert.True(tcId > 0);
        Assert.Equal(ek, Convert.ToHexString(privateKey.GetPublicKey().GetEncoded()));
        Assert.Equal(dk, Convert.ToHexString(privateKey.GetEncoded()));
    }

    [Theory]
    [MemberData(nameof(MlDsaCases))]
    public void MlDsa_KeyGen_MatchesNistVector(string parameterSet, int tcId, string seed, string pk, string sk)
    {
        var parameters = parameterSet switch
        {
            "ML-DSA-44" => MLDsaParameters.ml_dsa_44,
            "ML-DSA-65" => MLDsaParameters.ml_dsa_65,
            "ML-DSA-87" => MLDsaParameters.ml_dsa_87,
            _ => throw new NotSupportedException(parameterSet)
        };

        var privateKey = MLDsaPrivateKeyParameters.FromSeed(parameters, Convert.FromHexString(seed));

        Assert.True(tcId > 0);
        Assert.Equal(pk, Convert.ToHexString(privateKey.GetPublicKey().GetEncoded()));
        Assert.Equal(sk, Convert.ToHexString(privateKey.GetEncoded()));
    }

    private static IEnumerable<object[]> LoadCases(string file, Func<(string Group, JsonElement Test), object[]> map)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(VectorDir, file)));
        var results = new List<object[]>();
        foreach (var group in doc.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            var parameterSet = group.GetProperty("parameterSet").GetString()!;
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                results.Add(map((parameterSet, test.Clone())));
            }
        }
        return results;
    }
}
