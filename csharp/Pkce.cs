using System.Security.Cryptography;
using System.Text;

namespace OAuthPkceServer;

public static class Pkce
{
    static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    // 32 random bytes as base64url: 43 characters. Used for the code_verifier, the state and the session id.
    public static string RandomValue() => Base64Url(RandomNumberGenerator.GetBytes(32));

    // The S256 code_challenge, the only method BEAM accepts: BASE64URL(SHA256(code_verifier)).
    public static string ChallengeOf(string verifier) => Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
}
