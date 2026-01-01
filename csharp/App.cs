using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace OAuthPkceServer;

public record Answer(int Status, string? Html = null, string? Location = null, string? Cookie = null);

// The settings Program.cs reads from the environment.
public record Config(string? ClientId, string? ClientSecret, string RedirectUri, string Scopes, string Host, string Port)
{
    // Reads the settings through env (Environment.GetEnvironmentVariable in Program.cs), with the defaults the
    // README gives.
    public static Config From(Func<string, string?> env) => new(
        env("BEAM_CLIENT_ID"),
        env("BEAM_CLIENT_SECRET"),
        env("BEAM_REDIRECT_URI") ?? "http://localhost:8080/callback",
        env("BEAM_SCOPES") ?? "channel:read",
        env("HOST") ?? "127.0.0.1",
        env("PORT") ?? "8080");
}

// Serves the sign-in pages. The verifier, the state and the tokens stay in the sessions, on this server; the
// browser holds only a random session id in an HttpOnly cookie.
public class App
{
    public const string AuthorizeUrl = "https://beamstream.gg/oauth/authorize";
    public const string DefaultTokenUrl = "https://api.beamstream.gg/oauth/token";
    public const int SignInSeconds = 600;
    public const int MaxSessions = 1000;
    public const string CookieName = "beam_session";
    public static readonly TimeSpan TokenTimeout = TimeSpan.FromSeconds(10);
    const string Flags = "Path=/; HttpOnly; Secure; SameSite=Lax";
    const string Again = " <a href=\"/\">Start again</a>.";
    static readonly string[] Routes = ["/", "/login", "/refresh", "/logout"];

    record SignIn(string State, string Verifier, DateTimeOffset Started);

    class Session
    {
        public SignIn? SignIn;
        public Tokens? Tokens;
        public DateTimeOffset ExpiresAt;
    }

    readonly string clientId, clientSecret, redirectUri, scopes, callbackPath;
    readonly HttpClient http;
    readonly object gate = new();
    readonly Dictionary<string, LinkedListNode<(string Id, Session Session)>> sessions = [];
    readonly LinkedList<(string Id, Session Session)> order = new(); // oldest first

    public string TokenUrl { get; init; } = DefaultTokenUrl;
    public Func<DateTimeOffset> Now { get; init; } = () => DateTimeOffset.UtcNow;

    public App(string? clientId, string? clientSecret, string redirectUri, string scopes, TimeSpan? tokenTimeout = null)
    {
        if (string.IsNullOrEmpty(clientId) || string.IsNullOrEmpty(clientSecret))
            throw new ArgumentException("Set BEAM_CLIENT_ID and BEAM_CLIENT_SECRET.");
        if (!Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri))
            throw new ArgumentException("BEAM_REDIRECT_URI is not a URL.");
        if (Routes.Contains(uri.AbsolutePath))
            throw new ArgumentException("BEAM_REDIRECT_URI needs a path of its own, such as /callback.");
        (this.clientId, this.clientSecret, this.redirectUri, this.scopes) = (clientId, clientSecret, redirectUri, scopes);
        callbackPath = uri.AbsolutePath;
        http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = tokenTimeout ?? TokenTimeout };
    }

    static Answer Page(int status, string html) => new(status, Html: html);
    static string Escape(string s) => WebUtility.HtmlEncode(s);

    Session? Get(string id) => sessions.TryGetValue(id, out var node) ? node.Value.Session : null;

    void Drop(string id)
    {
        if (sessions.Remove(id, out var node)) order.Remove(node);
    }

    // Stores the session under a new id: one for each sign-in and again once signed in. Past MaxSessions, the
    // oldest session is dropped.
    string Open(Session session)
    {
        string id = Pkce.RandomValue();
        lock (gate)
        {
            sessions[id] = order.AddLast((id, session));
            if (order.Count > MaxSessions) Drop(order.First!.Value.Id);
        }
        return $"{CookieName}={id}; {Flags}";
    }

    Task<(Tokens? Tokens, string Reason)> Token(Dictionary<string, string> fields)
    {
        fields["client_id"] = clientId;
        fields["client_secret"] = clientSecret;
        return Exchange.PostToken(http, TokenUrl, fields);
    }

    Answer Home(Session? session)
    {
        lock (gate)
        {
            if (session?.Tokens is null) return Page(200, "<p><a href=\"/login\">Sign in with BEAM</a></p>");
            return Page(200,
                $"<p>Signed in with BEAM. Granted scopes: {Escape(session.Tokens.Scope)}.</p>" +
                $"<p>The access token expires at {session.ExpiresAt.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}.</p>" +
                "<form method=\"post\" action=\"/refresh\"><button>Refresh the tokens</button></form>" +
                "<form method=\"post\" action=\"/logout\"><button>Sign out</button></form>");
        }
    }

    Answer Login(string sessionId)
    {
        lock (gate) Drop(sessionId);
        var signIn = new SignIn(Pkce.RandomValue(), Pkce.RandomValue(), Now());
        string cookie = Open(new Session { SignIn = signIn });
        var query = new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri,
            ["scope"] = scopes,
            ["state"] = signIn.State,
            ["code_challenge"] = Pkce.ChallengeOf(signIn.Verifier),
            ["code_challenge_method"] = "S256",
        };
        string encoded = string.Join("&", query.Select(p => $"{p.Key}={Uri.EscapeDataString(p.Value)}"));
        return new(302, Location: $"{AuthorizeUrl}?{encoded}", Cookie: cookie);
    }

    async Task<Answer> Callback(string sessionId, IQueryCollection query)
    {
        // A state works once: the sign-in is taken out of its session before anything else is checked.
        SignIn? signIn;
        lock (gate)
        {
            signIn = Get(sessionId)?.SignIn;
            if (signIn is not null) Drop(sessionId);
        }
        if (signIn is null || Now() - signIn.Started > TimeSpan.FromSeconds(SignInSeconds))
            return Page(400, $"<p>No sign-in is waiting in this browser.{Again}</p>");
        string state = query["state"].ToString();
        if (state == "" || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(state), Encoding.UTF8.GetBytes(signIn.State)))
            return Page(400, $"<p>The state does not match this sign-in.{Again}</p>");
        string code = query["code"].ToString();
        if (code == "")
        {
            string error = query.ContainsKey("error") ? query["error"].ToString() : "no code";
            return Page(400, $"<p>BEAM did not sign you in: {Escape(error)}.{Again}</p>");
        }
        var (tokens, reason) = await Token(new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = signIn.Verifier,
        });
        if (tokens is null) return Page(502, $"<p>Signing in failed: {Escape(reason)}.{Again}</p>");
        string cookie = Open(new Session { Tokens = tokens, ExpiresAt = Now().AddSeconds(tokens.ExpiresIn) });
        return new(303, Location: "/", Cookie: cookie);
    }

    async Task<Answer> Refresh(Session? session)
    {
        string? refreshToken;
        lock (gate) refreshToken = session?.Tokens?.Refresh;
        if (session is null || refreshToken is null) return new(303, Location: "/");
        // Each refresh returns a new refresh token: keep it and drop the old one.
        var (tokens, reason) = await Token(new() { ["grant_type"] = "refresh_token", ["refresh_token"] = refreshToken });
        lock (gate)
        {
            if (tokens is not null)
            {
                (session.Tokens, session.ExpiresAt) = (tokens, Now().AddSeconds(tokens.ExpiresIn));
                return new(303, Location: "/");
            }
            // invalid_grant: the authorization has ended. Any other failure keeps the tokens for another try.
            if (reason == "invalid_grant") session.Tokens = null;
        }
        return Page(502, $"<p>Refreshing failed: {Escape(reason)}.{Again}</p>");
    }

    public async Task<Answer> Handle(string method, string path, IQueryCollection query, string sessionId)
    {
        Session? session;
        lock (gate) session = Get(sessionId);
        string route = $"{method} {path}";
        if (route == "GET /") return Home(session);
        if (route == "GET /login") return Login(sessionId);
        if (route == $"GET {callbackPath}") return await Callback(sessionId, query);
        if (route == "POST /refresh") return await Refresh(session);
        if (route == "POST /logout")
        {
            lock (gate) Drop(sessionId);
            return new(303, Location: "/", Cookie: $"{CookieName}=; Max-Age=0; {Flags}");
        }
        return Routes.Contains(path) || path == callbackPath ? Page(405, "<p>Method not allowed.</p>") : Page(404, "<p>Not found.</p>");
    }
}
