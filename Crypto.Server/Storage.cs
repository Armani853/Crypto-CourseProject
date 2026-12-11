using Microsoft.Data.Sqlite;
using System.Security.Cryptography;

namespace Crypto.Server;

public record Credentials(string? Login, string? Password)
{
    public bool Valid() =>
        Login is { Length: >= 3 and <= 32 } &&
        Login.All(c => char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-') &&
        Password is { Length: >= 8 and <= 128 } && !string.IsNullOrWhiteSpace(Password) &&
        !Password.Any(char.IsControl);

    public byte[] Hash(byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(Password!, salt, 600000, HashAlgorithmName.SHA256, 32);
}

public class Storage
{
    private readonly string connectionString;
    private readonly string files;

    public Storage(string root)
    {
        files = Path.Combine(root, "files");
        Directory.CreateDirectory(files);
        connectionString = new SqliteConnectionStringBuilder {
            DataSource = Path.Combine(root, "storage.db"), Pooling = false, ForeignKeys = true
        }.ToString();
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS Users(
                Id INTEGER PRIMARY KEY, Login TEXT NOT NULL UNIQUE,
                PasswordHash BLOB NOT NULL, Salt BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS Files(
                Id INTEGER PRIMARY KEY AUTOINCREMENT, UserId INTEGER NOT NULL REFERENCES Users(Id),
                OriginalName TEXT NOT NULL, StoredName TEXT NOT NULL UNIQUE, Size INTEGER NOT NULL);
            """;
        cmd.ExecuteNonQuery();
    }

    private SqliteConnection Open()
    {
        var db = new SqliteConnection(connectionString);
        db.Open();
        return db;
    }

    public bool Register(Credentials user)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "INSERT INTO Users(Login,PasswordHash,Salt) VALUES($login,$hash,$salt) ON CONFLICT(Login) DO NOTHING";
        cmd.Parameters.AddWithValue("$login", user.Login);
        cmd.Parameters.AddWithValue("$hash", user.Hash(salt));
        cmd.Parameters.AddWithValue("$salt", salt);
        return cmd.ExecuteNonQuery() == 1;
    }

    public long? Login(Credentials user)
    {
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT Id,PasswordHash,Salt FROM Users WHERE Login=$login";
        cmd.Parameters.AddWithValue("$login", user.Login);
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return null;
        byte[] hash = user.Hash((byte[])reader[2]);
        return CryptographicOperations.FixedTimeEquals(hash, (byte[])reader[1]) ? reader.GetInt64(0) : null;
    }

    public List<object> ListFiles(long user)
    {
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT Id,OriginalName,StoredName,Size FROM Files WHERE UserId=$u ORDER BY Id";
        cmd.Parameters.AddWithValue("$u", user);
        using var reader = cmd.ExecuteReader();
        var list = new List<object>();
        while (reader.Read())
            list.Add(new { id = reader.GetInt64(0), name = reader.GetString(1),
                path = $"/data/files/{user}/{reader.GetString(2)}", size = reader.GetInt64(3) });
        return list;
    }

    public async Task<long> Save(long user, IFormFile file, CancellationToken ct)
    {
        string folder = Path.Combine(files, user.ToString());
        Directory.CreateDirectory(folder);
        string stored = Guid.NewGuid().ToString("N") + ".enc";
        string path = Path.Combine(folder, stored);
        var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, true);
        try
        {
            await using (stream)
                await file.CopyToAsync(stream, ct);
            using var db = Open();
            using var cmd = db.CreateCommand();
            cmd.CommandText = "INSERT INTO Files(UserId,OriginalName,StoredName,Size) VALUES($u,$name,$stored,$size) RETURNING Id";
            cmd.Parameters.AddWithValue("$u", user);
            cmd.Parameters.AddWithValue("$name", file.FileName);
            cmd.Parameters.AddWithValue("$stored", stored);
            cmd.Parameters.AddWithValue("$size", file.Length);
            return (long)cmd.ExecuteScalar()!;
        }
        catch
        {
            File.Delete(path);
            throw;
        }
    }

    public string? Find(long user, long id)
    {
        using var db = Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT StoredName FROM Files WHERE UserId=$u AND Id=$id";
        cmd.Parameters.AddWithValue("$u", user);
        cmd.Parameters.AddWithValue("$id", id);
        string? name = cmd.ExecuteScalar() as string;
        return name == null ? null : Path.Combine(files, user.ToString(), name);
    }

    public bool Delete(long user, long id)
    {
        string? path = Find(user, id);
        if (path == null) return false;
        using var db = Open();
        using var tx = db.BeginTransaction();
        using var cmd = db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "DELETE FROM Files WHERE Id=$id AND UserId=$u";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$u", user);
        if (cmd.ExecuteNonQuery() == 0) return false;
        File.Delete(path);
        tx.Commit();
        return true;
    }
}
