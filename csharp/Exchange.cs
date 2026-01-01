using System.Text.Json;

namespace OAuthPkceServer;

public record Tokens(string Access, string Refresh, int ExpiresIn, string Scope);

public static class Exchange
{
    // Posts a form to the token endpoint. Returns the tokens, or the reason they did not come: the OAuth error
    // code, the HTTP status, "no answer" or "unexpected answer". The form holds the client secret, so nothing
    // here is logged.
    public static async Task<(Tokens? Tokens, string Reason)> PostToken(
        HttpClient http, string url, Dictionary<string, string> fields)
    {
        int status;
        JsonElement body = default;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new FormUrlEncodedContent(fields) };
            request.Headers.Accept.ParseAdd("application/json");
            using var response = await http.SendAsync(request);
            status = (int)response.StatusCode;
            try
            {
                body = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
            }
            catch (JsonException)
            {
            }
        }
        catch (Exception)
        {
            return (null, "no answer");
        }
        string? Text(string name) =>
            body.ValueKind == JsonValueKind.Object && body.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
                ? v.GetString()
                : null;
        if (status != 200) return (null, Text("error") ?? $"HTTP {status}");
        string? access = Text("access_token"), refresh = Text("refresh_token");
        if (access is null || refresh is null || !body.TryGetProperty("expires_in", out var expires) ||
            expires.ValueKind != JsonValueKind.Number || !expires.TryGetInt32(out int expiresIn))
            return (null, "unexpected answer");
        return (new Tokens(access, refresh, expiresIn, Text("scope") ?? ""), "");
    }
}
