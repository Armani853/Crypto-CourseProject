using Core;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Security.Cryptography;
using static System.Net.HttpStatusCode;

public class ServerTests
{
    private class Clock : TimeProvider
    {
        public DateTimeOffset Now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static async Task<string> Login(HttpClient client, object account)
    {
        using var response = await client.PostAsJsonAsync("api/login", account);
        Assert.Equal(OK, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        string token = json.GetProperty("token").GetString()!;
        Assert.Equal(32, Convert.FromHexString(token).Length);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return token;
    }

    private static async Task<HttpResponseMessage> Post(HttpClient client, string name, byte[] bytes)
    {
        using var form = new MultipartFormDataContent();
        form.Add(new ByteArrayContent(bytes), "file", name);
        return await client.PostAsync("api/files", form);
    }

    [Fact]
    public async Task AccountsStorageAndRestart()
    {
        var root = Directory.CreateTempSubdirectory();
        var clock = new Clock();
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
        var alice = new { login = "alice", password };
        var bob = new { login = "bob", password };
        byte[] plain = RandomNumberGenerator.GetBytes(103);
        byte[] key = RandomNumberGenerator.GetBytes(16);
        byte[] file = FileEncryptor.Encrypt(plain, key, Algorithm.Camellia, Mode.CBC);
        string token;
        try
        {
            await using (var app = Api.Build(root.FullName, 0, clock))
            {
                await app.StartAsync();
                using var client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                Assert.Equal(Unauthorized, (await client.GetAsync("api/files")).StatusCode);
                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "invalid");
                Assert.Equal(Unauthorized, (await client.GetAsync("api/files")).StatusCode);
                Assert.Equal(BadRequest, (await client.PostAsJsonAsync("api/register", new { login = "", password })).StatusCode);
                Assert.Equal(Created, (await client.PostAsJsonAsync("api/register", alice)).StatusCode);
                Assert.Equal(Conflict, (await client.PostAsJsonAsync("api/register", alice)).StatusCode);
                Assert.Equal(Created, (await client.PostAsJsonAsync("api/register", bob)).StatusCode);
                Assert.Equal(Unauthorized, (await client.PostAsJsonAsync("api/login", new { alice.login, password = password + "!" })).StatusCode);
                await Login(client, alice);
                clock.Now = clock.Now.AddHours(1);
                Assert.Equal(Unauthorized, (await client.GetAsync("api/files")).StatusCode);
                token = await Login(client, alice);
                Assert.Equal(BadRequest, (await Post(client, "../x", file)).StatusCode);
                Assert.Equal(BadRequest, (await Post(client, @"..\x", file)).StatusCode);
                Assert.Equal((System.Net.HttpStatusCode)413, (await Post(client, "large", new byte[Api.Limit + 1])).StatusCode);
                Assert.Equal(BadRequest, (await Post(client, "random", plain)).StatusCode);
                Assert.Equal(BadRequest, (await Post(client, "truncated", file[..^1])).StatusCode);
                Assert.Equal(Created, (await Post(client, "пример.bin", file)).StatusCode);
                var list = await client.GetFromJsonAsync<JsonElement[]>("api/files");
                var item = Assert.Single(list!);
                Assert.Equal(1, item.GetProperty("id").GetInt32());
                Assert.Equal("пример.bin", item.GetProperty("name").GetString());
                Assert.StartsWith("/data/files/1/", item.GetProperty("path").GetString());
                Assert.Equal(file.Length, item.GetProperty("size").GetInt32());
                await Login(client, bob);
                Assert.Empty((await client.GetFromJsonAsync<JsonElement[]>("api/files"))!);
                Assert.Equal(NotFound, (await client.GetAsync("api/files/1")).StatusCode);
                Assert.Equal(NotFound, (await client.DeleteAsync("api/files/1")).StatusCode);
                Assert.Equal(NoContent, (await client.PostAsync("api/logout", null)).StatusCode);
                Assert.Equal(Unauthorized, (await client.GetAsync("api/files")).StatusCode);
                await Login(client, bob);
                await app.StopAsync();
            }
            await using (var app = Api.Build(root.FullName, 0, clock))
            {
                await app.StartAsync();
                using var client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
                Assert.Equal(Unauthorized, (await client.GetAsync("api/files")).StatusCode);
                await Login(client, alice);
                Assert.Equal(file, await client.GetByteArrayAsync("api/files/1"));
                Assert.Equal(NoContent, (await client.DeleteAsync("api/files/1")).StatusCode);
                Assert.Equal(NotFound, (await client.DeleteAsync("api/files/1")).StatusCode);
                Assert.Empty(root.GetFiles("*.enc", SearchOption.AllDirectories));
                await app.StopAsync();
            }
        }
        finally { root.Delete(true); }
    }
}
