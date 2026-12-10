namespace Crypto.Core;

public enum Mode : byte { ECB = 1, CBC = 2 }

public static class BlockCipherModes
{
    public static byte[] Process(ISymmetricCipher cipher, byte[] data, Mode mode, byte[] iv, bool decrypt)
    {
        int size = cipher.BlockSize;
        if (!Enum.IsDefined(mode) || iv.Length != (mode == Mode.CBC ? size : 0))
            throw new ArgumentException("Неверный режим или IV.");
        if (data.Length == 0 || data.Length % size != 0)
            throw new InvalidDataException("Неверный размер данных.");

        byte[] result = new byte[data.Length];
        byte[] previous = iv;
        for (int offset = 0; offset < data.Length; offset += size)
        {
            byte[] block = data[offset..(offset + size)];
            if (!decrypt && mode == Mode.CBC)
                Xor(block, previous);

            byte[] output = decrypt ? cipher.DecryptBlock(block) : cipher.EncryptBlock(block);
            if (decrypt && mode == Mode.CBC)
                Xor(output, previous);

            output.CopyTo(result, offset);
            previous = decrypt ? block : output;
        }
        return result;
    }

    private static void Xor(byte[] block, byte[] previous)
    {
        for (int i = 0; i < block.Length; i++)
            block[i] ^= previous[i];
    }

    public static byte[] Pad(byte[] data, int size)
    {
        int count = size - data.Length % size;
        byte[] padded = new byte[data.Length + count];
        data.CopyTo(padded, 0);
        Array.Fill(padded, (byte)count, data.Length, count);
        return padded;
    }

    public static byte[] Unpad(byte[] data, int size)
    {
        if (data.Length == 0 || data.Length % size != 0)
            throw new InvalidDataException("Неполный блок.");
        int count = data[^1];
        if (count == 0 || count > size)
            throw new InvalidDataException("Ошибка длины PKCS#7.");
        for (int i = data.Length - count; i < data.Length; i++)
            if (data[i] != count)
                throw new InvalidDataException("Ошибка байтов PKCS#7.");
        return data[..^count];
    }
}
