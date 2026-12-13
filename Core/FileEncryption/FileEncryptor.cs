using System.Security.Cryptography;

namespace Core;

public enum Algorithm : byte { Camellia = 1, RC5 = 2 }

public static class FileEncryptor
{
    public const int MaxSize = 10 * 1024 * 1024;
    private const int HeaderSize = 7;
    private const int TagSize = 32;

    public static byte[] ParseKey(string hex)
    {
        if (hex.Length != 32 || !hex.All(Uri.IsHexDigit))
            throw new FormatException("Ключ должен содержать 32 символа 0–9, A–F.");
        return Convert.FromHexString(hex);
    }

    private static ISymmetricCipher Create(Algorithm algorithm, byte[] key) => algorithm switch
    {
        Algorithm.Camellia => new Camellia(key),
        Algorithm.RC5 => new RC5(key),
        _ => throw new InvalidDataException("Неизвестный алгоритм.")
    };

    private static byte[] Tag(byte[] key, byte[] file)
    {
        byte[] macKey = HMACSHA256.HashData(key, "MAIC-MAC-v1"u8);
        return HMACSHA256.HashData(macKey, file.AsSpan(0, file.Length - TagSize));
    }

    public static byte[] Encrypt(byte[] data, byte[] key, Algorithm algorithm, Mode mode)
    {
        if (data.Length > MaxSize)
            throw new InvalidDataException("Лимит файла — 10 МиБ.");
        ISymmetricCipher cipher = Create(algorithm, key);
        byte[] iv = mode == Mode.CBC ? RandomNumberGenerator.GetBytes(cipher.BlockSize) : [];
        byte[] padded = BlockCipherModes.Pad(data, cipher.BlockSize);
        byte[] encrypted = BlockCipherModes.Process(cipher, padded, mode, iv, false);
        byte[] file = new byte[HeaderSize + iv.Length + encrypted.Length + TagSize];
        "MAIC"u8.CopyTo(file);
        file[4] = 1;
        file[5] = (byte)algorithm;
        file[6] = (byte)mode;
        iv.CopyTo(file, HeaderSize);
        encrypted.CopyTo(file, HeaderSize + iv.Length);
        Tag(key, file).CopyTo(file, file.Length - TagSize);
        return file;
    }

    public static (Algorithm Algorithm, Mode Mode) ReadHeader(byte[] file) =>
        ReadHeader(file, file.Length);

    public static (Algorithm Algorithm, Mode Mode) ReadHeader(ReadOnlySpan<byte> header, long fileLength)
    {
        if (header.Length < HeaderSize || fileLength < HeaderSize + TagSize + 8 ||
            fileLength > MaxSize + 71 || !header[..4].SequenceEqual("MAIC"u8) || header[4] != 1)
            throw new InvalidDataException("Повреждённый или неизвестный формат файла.");
        Algorithm algorithm = (Algorithm)header[5];
        Mode mode = (Mode)header[6];
        if (!Enum.IsDefined(algorithm) || !Enum.IsDefined(mode))
            throw new InvalidDataException("Неизвестный алгоритм или режим.");
        int size = algorithm == Algorithm.Camellia ? 16 : 8;
        long encryptedSize = fileLength - HeaderSize - TagSize - (mode == Mode.CBC ? size : 0);
        if (encryptedSize < size || encryptedSize % size != 0)
            throw new InvalidDataException("Некорректный размер IV или шифртекста.");
        return (algorithm, mode);
    }

    public static byte[] Decrypt(byte[] file, byte[] key)
    {
        var (algorithm, mode) = ReadHeader(file);
        if (!CryptographicOperations.FixedTimeEquals(Tag(key, file), file.AsSpan(file.Length - TagSize)))
            throw new InvalidDataException("Неверный ключ или файл повреждён.");

        ISymmetricCipher cipher = Create(algorithm, key);
        int start = HeaderSize + (mode == Mode.CBC ? cipher.BlockSize : 0);
        byte[] iv = file[HeaderSize..start];
        byte[] padded = BlockCipherModes.Process(cipher, file[start..^TagSize], mode, iv, true);
        byte[] data = BlockCipherModes.Unpad(padded, cipher.BlockSize);
        if (data.Length > MaxSize)
            throw new InvalidDataException("Лимит файла — 10 МиБ.");
        return data;
    }
}
