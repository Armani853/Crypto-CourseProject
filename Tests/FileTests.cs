using Core;
using System.Security.Cryptography;

public class FileTests
{
    private readonly byte[] key = RandomNumberGenerator.GetBytes(16);

    [Theory]
    [InlineData(Algorithm.Camellia, Mode.ECB, 16)]
    [InlineData(Algorithm.Camellia, Mode.CBC, 16)]
    [InlineData(Algorithm.RC5, Mode.ECB, 8)]
    [InlineData(Algorithm.RC5, Mode.CBC, 8)]
    public void RoundTrip(Algorithm algorithm, Mode mode, int size)
    {
        foreach (int length in new[] { 0, 1, size - 1, size, size + 1, size * 4, 4097 })
        {
            byte[] data = RandomNumberGenerator.GetBytes(length);
            if (length > 1) data[^1] = 0;
            byte[] file = FileEncryptor.Encrypt(data, key, algorithm, mode);
            Assert.Equal((algorithm, mode), FileEncryptor.ReadHeader(file));
            Assert.Equal(data, FileEncryptor.Decrypt(file, key));
            Assert.Equal(39 + (mode == Mode.CBC ? size : 0) + (length / size + 1) * size, file.Length);
        }

        byte[] repeated = new byte[2 * size];
        byte[] first = FileEncryptor.Encrypt(repeated, key, algorithm, mode);
        byte[] second = FileEncryptor.Encrypt(repeated, key, algorithm, mode);
        int start = 7 + (mode == Mode.CBC ? size : 0);
        Assert.Equal(mode == Mode.ECB, first.AsSpan(start, size).SequenceEqual(first.AsSpan(start + size, size)));
        Assert.Equal(mode == Mode.ECB, first.AsSpan(start, size).SequenceEqual(second.AsSpan(start, size)));
        if (mode == Mode.CBC) Assert.NotEqual(first[7..start], second[7..start]);
    }

    [Fact]
    public void Tampering()
    {
        byte[] file = FileEncryptor.Encrypt(new byte[50], key, Algorithm.Camellia, Mode.CBC);
        foreach (int index in new[] { 0, 4, 5, 6, 7, 23, file.Length - 1 })
        {
            byte[] copy = file.ToArray();
            copy[index] ^= 3;
            Assert.Throws<InvalidDataException>(() => FileEncryptor.Decrypt(copy, key));
        }
        Assert.Throws<InvalidDataException>(() => FileEncryptor.Decrypt(file, new byte[16]));
        Assert.Throws<InvalidDataException>(() => FileEncryptor.Decrypt(file[..^1], key));
        Assert.Throws<InvalidDataException>(() => FileEncryptor.Decrypt(file[..6], key));
        file[5] = 99;
        Assert.Throws<InvalidDataException>(() => FileEncryptor.ReadHeader(file));
        file[5] = 1;
        file[6] = 99;
        Assert.Throws<InvalidDataException>(() => FileEncryptor.ReadHeader(file));
    }

    [Fact]
    public void ContainerSizes()
    {
        foreach (Algorithm algorithm in Enum.GetValues<Algorithm>())
        foreach (Mode mode in Enum.GetValues<Mode>())
        {
            byte[] file = FileEncryptor.Encrypt([], key, algorithm, mode);
            Assert.Equal((algorithm, mode), FileEncryptor.ReadHeader(file));
            Assert.Throws<InvalidDataException>(() => FileEncryptor.ReadHeader(file[..^1]));
            Assert.Throws<InvalidDataException>(() => FileEncryptor.ReadHeader([..file, 0]));
        }
    }

    [Fact]
    public void PaddingAndInput()
    {
        Assert.Equal(new byte[] { 1, 0, 2, 2 }, BlockCipherModes.Pad([1, 0], 4));
        foreach (byte[] bad in new byte[][] { [], [1], [0,0,0,0], [0,0,0,2], [5,5,5,5] })
            Assert.Throws<InvalidDataException>(() => BlockCipherModes.Unpad(bad, 4));
        Assert.Throws<FormatException>(() => FileEncryptor.ParseKey("ff"));
        Assert.Throws<FormatException>(() => FileEncryptor.ParseKey(new string('g', 32)));
        Assert.Equal(key, FileEncryptor.ParseKey(Convert.ToHexString(key).ToLowerInvariant()));
        Assert.Throws<InvalidDataException>(() => FileEncryptor.Encrypt(new byte[FileEncryptor.MaxSize + 1], key, Algorithm.RC5, Mode.ECB));
    }
}
