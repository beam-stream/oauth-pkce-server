using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using OAuthPkceServer;

// A test runner with no test package: it prints `pass <n>` and exits non-zero when a test fails.
const string ClientId = "app_48201771";
const string ClientSecret = "beam_cs_not_a_real_secret";
const string RedirectUri = "http://localhost:8080/callback";
const string FirstCode = "code-1";
var unreserved = new Regex("^[A-Za-z0-9\\-._~]{43,128}$");
var browser = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
{
    Timeout = TimeSpan.FromSeconds(8),
};

string S256(string v) =>
    Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(v))).TrimEnd('=').Replace('+', '-').Replace('/', '_');

void Expect(bool ok, string what)
{
    if (!ok) throw new Exception(what);
}

void ExpectIn(string text, string part) => Expect(text.Contains(part), $"\"{text}\" does not contain \"{part}\"");

async Task<Harness> Start(TimeSpan? tokenTimeout = null, string redirectUri = RedirectUri)
{
    var fake = new FakeBeam();
    await fake.Start();
    var h = new Harness { Fake = fake, CallbackPath = new Uri(redirectUri).AbsolutePath };
    h.App = new App(ClientId, ClientSecret, redirectUri, "channel:read", tokenTimeout)
    {
        TokenUrl = fake.TokenUrl,
        Now = () => h.Clock,
    };
    h.Server = Server.Build(h.App, "http://127.0.0.1:0");
    await h.Server.StartAsync();
    h.Base = h.Server.Urls.First();
    return h;
}

async Task<Reply> Do(Harness h, string method, string path, string cookie = "")
{
    using var request = new HttpRequestMessage(new HttpMethod(method), h.Base + path);
    if (cookie != "") request.Headers.Add("Cookie", cookie);
    using var res = await browser.SendAsync(request);
    string setCookie = res.Headers.TryGetValues("Set-Cookie", out var values) ? string.Join(",", values) : "";
    var reply = new Reply((int)res.StatusCode, res.Headers.Location?.OriginalString ?? "", setCookie,
        setCookie.Split(';')[0], await res.Content.ReadAsStringAsync());
    h.Seen.Add(reply);
    return reply;
}

// Begins a sign-in and registers `code` with the fake for it, as BEAM would issue one after consent.
async Task<Started> Begin(Harness h, string code = FirstCode)
{
    var login = await Do(h, "GET", "/login");
    var query = QueryHelpers.ParseQuery(new Uri(login.Location).Query).ToDictionary(p => p.Key, p => p.Value.ToString());
    lock (h.Fake) h.Fake.Codes[code] = (query["code_challenge"], query["redirect_uri"]);
    return new Started(login, query, code);
}

Task<Reply> Finish(Harness h, Started s) => Do(h, "GET", $"{h.CallbackPath}?code={s.Code}&state={s.Params["state"]}", s.Login.Cookie);

async Task<Reply> SignIn(Harness h) => await Finish(h, await Begin(h));

(Process Child, StringBuilder Output) RunMain(params (string, string)[] env)
{
    var info = new ProcessStartInfo("dotnet", Path.Combine(AppContext.BaseDirectory, "OAuthPkceServer.dll"))
    {
        RedirectStandardOutput = true,
        RedirectStandardError = true,
    };
    foreach (var key in info.Environment.Keys.Where(k => k.StartsWith("BEAM_")).ToList()) info.Environment.Remove(key);
    info.Environment.Remove("HOST");
    info.Environment["PORT"] = "0";
    foreach (var (k, v) in env) info.Environment[k] = v;
    var child = Process.Start(info)!;
    var output = new StringBuilder();
    child.OutputDataReceived += (_, e) => { if (e.Data is not null) lock (output) output.AppendLine(e.Data); };
    child.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (output) output.AppendLine(e.Data); };
    child.BeginOutputReadLine();
    child.BeginErrorReadLine();
    return (child, output);
}

var tests = new List<(string Name, Func<Task> Run)>
{
    ("the S256 challenge matches the example in RFC 7636, and each verifier is new and 43 to 128 unreserved characters", () =>
    {
        Expect(Pkce.ChallengeOf("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "wrong challenge");
        string v = Pkce.RandomValue();
        Expect(unreserved.IsMatch(v) && v != Pkce.RandomValue(), "bad verifier");
        return Task.CompletedTask;
    }),
    ("sign-in sends the browser to BEAM with an S256 challenge, a state and the exact redirect URI, and sets an HttpOnly, Secure, SameSite=Lax cookie", async () =>
    {
        await using var h = await Start();
        var s = await Begin(h);
        Expect(s.Login.Status == 302, $"status {s.Login.Status}");
        Expect(s.Login.Location.StartsWith("https://beamstream.gg/oauth/authorize?"), s.Login.Location);
        Expect(string.Join(",", s.Params.Keys.Order()) == "client_id,code_challenge,code_challenge_method,redirect_uri,response_type,scope,state", "parameters");
        Expect(s.Params["response_type"] == "code" && s.Params["client_id"] == ClientId, "client");
        Expect(s.Params["redirect_uri"] == RedirectUri && s.Params["scope"] == "channel:read", "redirect or scope");
        Expect(s.Params["code_challenge_method"] == "S256", "method");
        Expect(Regex.IsMatch(s.Params["code_challenge"], "^[A-Za-z0-9_-]{43}$"), "challenge");
        Expect(unreserved.IsMatch(s.Params["state"]), "state");
        Expect(Regex.IsMatch(s.Login.SetCookie, "^beam_session=[A-Za-z0-9_-]{43}; Path=/; HttpOnly; Secure; SameSite=Lax$"), s.Login.SetCookie);
    }),
    ("the callback exchanges the code with the kept verifier, the exact redirect URI and the client secret, and signs in under a new session id", async () =>
    {
        await using var h = await Start();
        var s = await Begin(h);
        var done = await Finish(h, s);
        Expect(done.Status == 303 && done.Location == "/", $"status {done.Status}");
        Expect(done.Cookie != s.Login.Cookie, "same session id");
        var form = h.Fake.Forms.Single();
        Expect(string.Join(",", form.Keys.Order()) == "client_id,client_secret,code,code_verifier,grant_type,redirect_uri", "fields");
        Expect(form["grant_type"] == "authorization_code" && form["redirect_uri"] == RedirectUri, "grant or redirect");
        Expect(form["client_secret"] == ClientSecret, "secret");
        Expect(unreserved.IsMatch(form["code_verifier"]), "verifier");
        Expect(S256(form["code_verifier"]) == s.Params["code_challenge"], "verifier does not match");
        var home = await Do(h, "GET", "/", done.Cookie);
        ExpectIn(home.Body, "Signed in with BEAM. Granted scopes: channel:read.");
        ExpectIn(home.Body, "The access token expires at 2027-01-15T09:00:00Z.");
        ExpectIn((await Do(h, "GET", "/", s.Login.Cookie)).Body, "Sign in with BEAM");
        // The verifier, the tokens and the client secret never reach the browser: not in a URL, a cookie or a page.
        foreach (var r in h.Seen)
            foreach (string secret in new[] { form["code_verifier"], "beam_at_", "beam_rt_", ClientSecret })
                Expect(!$"{r.Location} {r.SetCookie} {r.Body}".Contains(secret), $"{secret} reached the browser");
    }),
    ("a callback without a state is refused and exchanges nothing", async () =>
    {
        await using var h = await Start();
        var s = await Begin(h);
        var done = await Do(h, "GET", $"/callback?code={s.Code}", s.Login.Cookie);
        Expect(done.Status == 400, $"status {done.Status}");
        ExpectIn(done.Body, "The state does not match this sign-in.");
        Expect(h.Fake.Forms.Count == 0, "exchanged");
    }),
    ("a callback with the wrong state is refused, and that sign-in cannot be finished after it", async () =>
    {
        await using var h = await Start();
        var s = await Begin(h);
        var wrong = await Do(h, "GET", $"/callback?code={s.Code}&state={Pkce.RandomValue()}", s.Login.Cookie);
        Expect(wrong.Status == 400, $"status {wrong.Status}");
        ExpectIn(wrong.Body, "The state does not match this sign-in.");
        var right = await Finish(h, s);
        Expect(right.Status == 400, $"status {right.Status}");
        ExpectIn(right.Body, "No sign-in is waiting in this browser.");
        Expect(h.Fake.Forms.Count == 0, "exchanged");
    }),
    ("a state works once: the same callback again is refused without a second exchange", async () =>
    {
        await using var h = await Start();
        var s = await Begin(h);
        await Finish(h, s);
        var again = await Finish(h, s);
        Expect(again.Status == 400, $"status {again.Status}");
        ExpectIn(again.Body, "No sign-in is waiting in this browser.");
        Expect(h.Fake.Forms.Count == 1, "exchanged twice");
    }),
    ("a code BEAM has already used fails the exchange and signs nobody in", async () =>
    {
        await using var h = await Start();
        await SignIn(h);
        var login = await Do(h, "GET", "/login");
        string state = QueryHelpers.ParseQuery(new Uri(login.Location).Query)["state"].ToString();
        var done = await Do(h, "GET", $"/callback?code={FirstCode}&state={state}", login.Cookie);
        Expect(done.Status == 502, $"status {done.Status}");
        ExpectIn(done.Body, "Signing in failed: invalid_grant.");
        Expect(done.SetCookie == "" && h.Fake.Forms.Count == 2, "signed in");
    }),
    ("a callback with no session cookie, or more than 600 seconds after sign-in began, is refused", async () =>
    {
        Expect(App.SignInSeconds == 600, "not 600");
        await using var h = await Start();
        var s = await Begin(h);
        var bare = await Do(h, "GET", $"/callback?code={s.Code}&state={s.Params["state"]}");
        Expect(bare.Status == 400, $"status {bare.Status}");
        ExpectIn(bare.Body, "No sign-in is waiting in this browser.");
        var fresh = await Begin(h);
        h.Clock = h.Clock.AddSeconds(600);
        Expect((await Finish(h, fresh)).Status == 303, "refused in time");
        var late = await Begin(h, "code-2");
        h.Clock = h.Clock.AddSeconds(601);
        Expect((await Finish(h, late)).Status == 400, "accepted late");
        Expect(h.Fake.Forms.Count == 1, "exchanged");
    }),
    ("an error from BEAM is shown by its code, once the state matches", async () =>
    {
        await using var h = await Start();
        var s = await Begin(h);
        var done = await Do(h, "GET", $"/callback?error=access_denied&error_description=x&state={s.Params["state"]}", s.Login.Cookie);
        Expect(done.Status == 400, $"status {done.Status}");
        ExpectIn(done.Body, "BEAM did not sign you in: access_denied.");
        Expect(h.Fake.Forms.Count == 0, "exchanged");
    }),
    ("refresh sends the refresh token with the client secret and keeps the new one", async () =>
    {
        await using var h = await Start();
        var done = await SignIn(h);
        h.Clock = h.Clock.AddSeconds(1800);
        foreach (string expected in new[] { "beam_rt_1", "beam_rt_2" })
        {
            var res = await Do(h, "POST", "/refresh", done.Cookie);
            Expect(res.Status == 303, $"status {res.Status}");
            var form = h.Fake.Forms.Last();
            Expect(form["grant_type"] == "refresh_token" && form["refresh_token"] == expected, $"sent {form["refresh_token"]}");
            Expect(form["client_secret"] == ClientSecret, "secret");
        }
        ExpectIn((await Do(h, "GET", "/", done.Cookie)).Body, "The access token expires at 2027-01-15T09:30:00Z.");
    }),
    ("a refresh BEAM refuses with invalid_grant signs out; a refresh that fails with HTTP 500 keeps the tokens", async () =>
    {
        await using var h = await Start();
        var done = await SignIn(h);
        h.Fake.Mode = "down";
        var down = await Do(h, "POST", "/refresh", done.Cookie);
        Expect(down.Status == 502, $"status {down.Status}");
        ExpectIn(down.Body, "Refreshing failed: HTTP 500.");
        h.Fake.Mode = "ok";
        lock (h.Fake) h.Fake.Live.Clear();
        var refused = await Do(h, "POST", "/refresh", done.Cookie);
        Expect(h.Fake.Forms.Last()["refresh_token"] == "beam_rt_1", "new token kept after a failure");
        Expect(refused.Status == 502, $"status {refused.Status}");
        ExpectIn(refused.Body, "Refreshing failed: invalid_grant.");
        ExpectIn((await Do(h, "GET", "/", done.Cookie)).Body, "Sign in with BEAM");
    }),
    ("the token request gives up after its timeout, 10 seconds as shipped", async () =>
    {
        Expect(App.TokenTimeout == TimeSpan.FromSeconds(10), "not 10 s");
        await using var h = await Start(TimeSpan.FromSeconds(1));
        h.Fake.Mode = "slow";
        var begun = Stopwatch.StartNew();
        var done = await SignIn(h);
        Expect(done.Status == 502, $"status {done.Status}");
        ExpectIn(done.Body, "Signing in failed: no answer.");
        Expect(begun.Elapsed < TimeSpan.FromMilliseconds(2500), $"took {begun.Elapsed}");
        h.Fake.Mode = "trickle";
        begun.Restart();
        done = await Finish(h, await Begin(h, "code-2"));
        ExpectIn(done.Body, "Signing in failed: no answer.");
        Expect(begun.Elapsed < TimeSpan.FromMilliseconds(2500), $"took {begun.Elapsed}");
    }),
    ("the callback is answered on the path of the configured redirect URI", async () =>
    {
        const string redirectUri = "http://localhost:8080/auth/done";
        await using var h = await Start(redirectUri: redirectUri);
        var s = await Begin(h);
        Expect(s.Params["redirect_uri"] == redirectUri, $"redirect URI {s.Params["redirect_uri"]}");
        var done = await Finish(h, s);
        Expect(done.Status == 303, $"status {done.Status}");
        Expect(h.Fake.Forms.Single()["redirect_uri"] == redirectUri, $"redirect URI sent {h.Fake.Forms.Single()["redirect_uri"]}");
        var old = await Do(h, "GET", "/callback");
        Expect(old.Status == 404, $"status {old.Status}");
    }),
    ("a redirect URI on one of the server's own paths is refused at start", () =>
    {
        foreach (string path in new[] { "", "/", "/login", "/refresh", "/logout" })
        {
            try
            {
                _ = new App(ClientId, ClientSecret, $"http://localhost:8080{path}", "channel:read");
                Expect(false, $"\"{path}\" was accepted");
            }
            catch (ArgumentException e)
            {
                Expect(e.Message == "BEAM_REDIRECT_URI needs a path of its own, such as /callback.", e.Message);
            }
        }
        return Task.CompletedTask;
    }),
    ("a 200 from BEAM without the tokens fails the exchange with unexpected answer", async () =>
    {
        await using var h = await Start();
        h.Fake.Mode = "malformed";
        var done = await SignIn(h);
        Expect(done.Status == 502, $"status {done.Status}");
        ExpectIn(done.Body, "Signing in failed: unexpected answer.");
        Expect(done.SetCookie == "", "signed in");
    }),
    ("the token request does not follow a redirect", async () =>
    {
        await using var h = await Start();
        h.Fake.Mode = "redirect";
        var done = await SignIn(h);
        Expect(done.Status == 502, $"status {done.Status}");
        ExpectIn(done.Body, "Signing in failed: HTTP 302.");
        Expect(h.Fake.Gets == 0, "followed the redirect");
    }),
    ("at most 1000 sessions are kept, the oldest dropped first", async () =>
    {
        Expect(App.MaxSessions == 1000, "not 1000");
        await using var h = await Start();
        var first = await Begin(h);
        for (int i = 0; i < App.MaxSessions - 1; i++) await Do(h, "GET", "/login");
        Expect((await Finish(h, first)).Status == 303, "dropped too early");
        var oldest = await Begin(h, "code-2");
        for (int i = 0; i < App.MaxSessions; i++) await Do(h, "GET", "/login");
        Expect((await Finish(h, oldest)).Status == 400, "kept");
        Expect(h.Fake.Forms.Count == 1, "exchanged");
    }),
    ("sign out ends the session and clears the cookie", async () =>
    {
        await using var h = await Start();
        var done = await SignIn(h);
        var res = await Do(h, "POST", "/logout", done.Cookie);
        Expect(res.Status == 303, $"status {res.Status}");
        Expect(res.SetCookie == "beam_session=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax", res.SetCookie);
        ExpectIn((await Do(h, "GET", "/", done.Cookie)).Body, "Sign in with BEAM");
    }),
    ("an unknown path gets 404 and a wrong method 405", async () =>
    {
        await using var h = await Start();
        Expect((await Do(h, "GET", "/nothing")).Status == 404, "not 404");
        Expect((await Do(h, "GET", "/refresh")).Status == 405, "not 405");
        Expect((await Do(h, "POST", "/login")).Status == 405, "not 405");
    }),
    ("the defaults are 127.0.0.1:8080, channel:read and http://localhost:8080/callback", () =>
    {
        var config = Config.From(_ => null);
        Expect(config == new Config(null, null, RedirectUri, "channel:read", "127.0.0.1", "8080"), config.ToString());
        return Task.CompletedTask;
    }),
    ("the server stops at start without the client id and secret", async () =>
    {
        var (child, output) = RunMain(("BEAM_CLIENT_ID", ClientId));
        await child.WaitForExitAsync(new CancellationTokenSource(TimeSpan.FromSeconds(20)).Token);
        child.WaitForExit();
        Expect(child.ExitCode == 1, $"exit {child.ExitCode}");
        lock (output) Expect(output.ToString().Trim() == "Set BEAM_CLIENT_ID and BEAM_CLIENT_SECRET.", output.ToString());
    }),
    ("with the defaults, the server listens on 127.0.0.1, asks for channel:read and uses http://localhost:8080/callback, and never prints the client secret", async () =>
    {
        var (child, output) = RunMain(("BEAM_CLIENT_ID", ClientId), ("BEAM_CLIENT_SECRET", ClientSecret));
        try
        {
            Match m = Match.Empty;
            for (int i = 0; i < 200 && !m.Success; i++)
            {
                await Task.Delay(100);
                lock (output) m = Regex.Match(output.ToString(), @"Listening on (\S+):(\d+)");
            }
            Expect(m.Success, "never listened");
            Expect(m.Groups[1].Value == "127.0.0.1", $"listens on {m.Groups[1].Value}");
            using var res = await browser.GetAsync($"http://127.0.0.1:{m.Groups[2].Value}/login");
            Expect((int)res.StatusCode == 302, $"status {res.StatusCode}");
            var query = QueryHelpers.ParseQuery(res.Headers.Location!.Query);
            Expect(query["scope"] == "channel:read", $"scope {query["scope"]}");
            Expect(query["redirect_uri"] == RedirectUri, $"redirect URI {query["redirect_uri"]}");
        }
        finally
        {
            child.Kill();
            child.WaitForExit();
        }
        lock (output) Expect(!output.ToString().Contains(ClientSecret), "printed the secret");
    }),
};

int passed = 0;
foreach (var (name, run) in tests)
{
    try
    {
        await run();
        passed++;
        Console.WriteLine($"ok {name}");
    }
    catch (Exception e)
    {
        Console.WriteLine($"FAIL {name}: {e.Message}");
    }
}
Console.WriteLine($"pass {passed}");
return passed == tests.Count ? 0 : 1;

record Reply(int Status, string Location, string SetCookie, string Cookie, string Body);

record Started(Reply Login, Dictionary<string, string> Params, string Code);

class Harness : IAsyncDisposable
{
    public FakeBeam Fake = null!;
    public App App = null!;
    public WebApplication Server = null!;
    public string Base = "";
    public string CallbackPath = "";
    public DateTimeOffset Clock = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    public List<Reply> Seen = [];

    public async ValueTask DisposeAsync()
    {
        await Server.StopAsync();
        await Fake.App.StopAsync();
    }
}

// A stand-in for BEAM's token endpoint: codes work once, each refresh token works once.
class FakeBeam
{
    public WebApplication App = null!;
    public string TokenUrl = "";
    public volatile string Mode = "ok";
    public List<Dictionary<string, string>> Forms = [];
    public Dictionary<string, (string Challenge, string RedirectUri)> Codes = [];
    public HashSet<string> Live = [];
    public int Gets;
    int next = 1;

    static string S256(string v) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(v))).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public async Task Start()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        App = builder.Build();
        App.Run(async context =>
        {
            if (context.Request.Method == "GET")
            {
                Interlocked.Increment(ref Gets);
                await context.Response.WriteAsync("{\"access_token\":\"a\",\"refresh_token\":\"r\",\"expires_in\":3600}");
                return;
            }
            var posted = await context.Request.ReadFormAsync();
            var form = posted.ToDictionary(p => p.Key, p => p.Value.ToString());
            lock (this) Forms.Add(form);
            if (Mode == "redirect")
            {
                context.Response.Redirect("/elsewhere");
                return;
            }
            if (Mode == "trickle")
            {
                context.Response.ContentType = "application/json";
                for (int i = 0; i < 8; i++)
                {
                    await context.Response.WriteAsync(" ");
                    await context.Response.Body.FlushAsync();
                    await Task.Delay(400);
                }
                await context.Response.WriteAsync("{}");
                return;
            }
            if (Mode == "slow") await Task.Delay(3000);
            var (status, body) = Answer(form);
            context.Response.StatusCode = status;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync(JsonSerializer.Serialize(body));
        });
        await App.StartAsync();
        TokenUrl = App.Urls.First() + "/oauth/token";
    }

    (int, Dictionary<string, object>) Answer(Dictionary<string, string> form)
    {
        lock (this)
        {
            if (Mode == "down") return (500, []);
            if (Mode == "malformed") return (200, new() { ["token_type"] = "Bearer" });
            if (form.GetValueOrDefault("client_id") != "app_48201771" || form.GetValueOrDefault("client_secret") != "beam_cs_not_a_real_secret")
                return (401, new() { ["error"] = "invalid_client" });
            Dictionary<string, object> Pair()
            {
                int n = next++;
                Live.Add($"beam_rt_{n}");
                return new()
                {
                    ["access_token"] = $"beam_at_{n}",
                    ["token_type"] = "Bearer",
                    ["expires_in"] = 3600,
                    ["refresh_token"] = $"beam_rt_{n}",
                    ["scope"] = "channel:read",
                };
            }
            var invalid = new Dictionary<string, object> { ["error"] = "invalid_grant" };
            switch (form.GetValueOrDefault("grant_type"))
            {
                case "authorization_code":
                    string code = form.GetValueOrDefault("code") ?? "";
                    bool found = Codes.Remove(code, out var issued);
                    bool fine = found && issued.RedirectUri == form.GetValueOrDefault("redirect_uri") &&
                        S256(form.GetValueOrDefault("code_verifier") ?? "") == issued.Challenge;
                    return fine ? (200, Pair()) : (400, invalid);
                case "refresh_token":
                    return Live.Remove(form.GetValueOrDefault("refresh_token") ?? "") ? (200, Pair()) : (400, invalid);
            }
            return (400, new() { ["error"] = "unsupported_grant_type" });
        }
    }
}
