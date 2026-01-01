using OAuthPkceServer;

// The client secret comes from the environment and is never logged.
var (clientId, clientSecret, redirectUri, scopes, host, port) = Config.From(Environment.GetEnvironmentVariable);
App signIn;
try
{
    signIn = new App(clientId, clientSecret, redirectUri, scopes);
}
catch (ArgumentException e)
{
    Console.Error.WriteLine(e.Message);
    return 1;
}
var app = Server.Build(signIn, $"http://{host}:{port}");
await app.StartAsync();
Console.WriteLine($"Listening on {host}:{new Uri(app.Urls.First()).Port}");
await app.WaitForShutdownAsync();
return 0;
