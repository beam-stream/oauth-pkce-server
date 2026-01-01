namespace OAuthPkceServer;

public static class Server
{
    public static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(10);

    // Kestrel serves requests concurrently. The headers must arrive within RequestTimeout.
    public static WebApplication Build(App signIn, string url)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls(url);
        builder.WebHost.ConfigureKestrel(options => options.Limits.RequestHeadersTimeout = RequestTimeout);
        var app = builder.Build();
        app.Run(async context =>
        {
            Answer answer;
            try
            {
                var request = context.Request;
                answer = await signIn.Handle(request.Method, request.Path.Value ?? "/", request.Query,
                    request.Cookies[App.CookieName] ?? "");
            }
            catch (Exception)
            {
                answer = new(500, Html: "<p>Something went wrong.</p>");
            }
            var response = context.Response;
            response.StatusCode = answer.Status;
            response.Headers.CacheControl = "no-store";
            response.Headers["Referrer-Policy"] = "no-referrer";
            if (answer.Location is not null) response.Headers.Location = answer.Location;
            if (answer.Cookie is not null) response.Headers.SetCookie = answer.Cookie;
            if (answer.Html is not null)
            {
                response.ContentType = "text/html; charset=utf-8";
                await response.WriteAsync($"<!doctype html><meta charset=\"utf-8\"><title>BEAM sign-in</title>{answer.Html}");
            }
        });
        return app;
    }
}
