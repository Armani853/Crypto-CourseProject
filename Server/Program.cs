using Server;
using Core;
using System.Collections.Concurrent;
using System.Security.Cryptography;

var app = Api.Build(Path.Combine(Directory.GetCurrentDirectory(), "data"), 5085);
Console.WriteLine("Сервер http://127.0.0.1:5085 • остановка Ctrl+C");
await app.RunAsync();

public static class Api
{
    public const int Limit = 10 * 1024 * 1024 + 71;

    public static WebApplication Build(string root, int port, TimeProvider? clock = null)
    {
        clock ??= TimeProvider.System;
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
        builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = Limit + 65536);
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        var app = builder.Build();
        var storage = new Storage(root);
        var sessions = new ConcurrentDictionary<string, (long User, DateTimeOffset End)>();

        app.Use(async (context, next) =>
        {
            try
            {
                if (context.Request.Path.StartsWithSegments("/api/files") || context.Request.Path == "/api/logout")
                {
                    string auth = context.Request.Headers.Authorization.ToString();
                    if (!auth.StartsWith("Bearer ") || !sessions.TryGetValue(auth[7..], out var session)
                        || session.End <= clock.GetUtcNow())
                    {
                        context.Response.StatusCode = 401;
                        return;
                    }
                    context.Items["user"] = session.User;
                    context.Items["token"] = auth[7..];
                }
                await next();
            }
            catch (BadHttpRequestException ex) { context.Response.StatusCode = ex.StatusCode; }
            catch (InvalidDataException) { context.Response.StatusCode = 400; }
            catch (Exception) when (!context.Response.HasStarted)
            {
                context.Response.StatusCode = 500;
                Console.Error.WriteLine("Ошибка обработки запроса.");
            }
        });

        app.MapPost("/api/register", (Credentials user) =>
        {
            if (!user.Valid()) return Results.BadRequest();
            return storage.Register(user) ? Results.StatusCode(201) : Results.Conflict();
        });

        app.MapPost("/api/login", (Credentials user) =>
        {
            if (!user.Valid()) return Results.BadRequest();
            long? id = storage.Login(user);
            if (id == null) return Results.Unauthorized();
            var now = clock.GetUtcNow();
            foreach (var pair in sessions)
                if (pair.Value.End <= now) sessions.TryRemove(pair.Key, out _);
            string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            sessions[token] = (id.Value, now.AddHours(1));
            return Results.Ok(new { token });
        });

        app.MapPost("/api/logout", (HttpContext ctx) =>
        {
            sessions.TryRemove((string)ctx.Items["token"]!, out _);
            return Results.NoContent();
        });
        app.MapGet("/api/files", (HttpContext ctx) => Results.Ok(storage.ListFiles(User(ctx))));
        app.MapPost("/api/files", async (HttpContext ctx, CancellationToken ct) =>
        {
            if (!ctx.Request.HasFormContentType) return Results.BadRequest();
            var form = await ctx.Request.ReadFormAsync(ct);
            var file = form.Files["file"];
            if (file == null || form.Files.Count != 1 || file.Length == 0 ||
                string.IsNullOrWhiteSpace(file.FileName) || file.FileName.Length > 255 ||
                file.FileName is "." or ".." || file.FileName.Any(char.IsControl) ||
                file.FileName.IndexOfAny("/\\:*?\"<>|".ToCharArray()) >= 0)
                return Results.BadRequest();
            if (file.Length > Limit) return Results.StatusCode(413);
            using (var stream = file.OpenReadStream())
            {
                byte[] header = new byte[7];
                if (await stream.ReadAtLeastAsync(header, header.Length, false, ct) != header.Length)
                    return Results.BadRequest();
                FileEncryptor.ReadHeader(header, file.Length);
            }
            long id = await storage.Save(User(ctx), file, ct);
            return Results.Created($"/api/files/{id}", new { id });
        });

        app.MapGet("/api/files/{id:long}", async (HttpContext ctx, long id, CancellationToken ct) =>
        {
            string? path = storage.Find(User(ctx), id);
            if (path == null) return Results.NotFound();
            try { return Results.Bytes(await File.ReadAllBytesAsync(path, ct), "application/octet-stream"); }
            catch (FileNotFoundException) { return Results.NotFound(); }
        });
        app.MapDelete("/api/files/{id:long}", (HttpContext ctx, long id) =>
            storage.Delete(User(ctx), id) ? Results.NoContent() : Results.NotFound());
        return app;
    }

    private static long User(HttpContext ctx) => (long)ctx.Items["user"]!;
}
