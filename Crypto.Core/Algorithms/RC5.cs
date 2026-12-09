using System.Buffers.Binary;

namespace Crypto.Core;

public sealed class RC5 : ISymmetricCipher
{
    public int BlockSize => 8;
    private readonly uint[] S = new uint[26];

    public static uint RotateLeft(uint x, uint count)
    {
        int n = (int)(count & 31);
        return n == 0 ? x : (x << n) | (x >> (32 - n));
    }

    public static uint RotateRight(uint x, uint count)
    {
        int n = (int)(count & 31);
        return n == 0 ? x : (x >> n) | (x << (32 - n));
    }

    public RC5(byte[] key)
    {
        if (key.Length != 16)
            throw new ArgumentException("RC5 требует 16 байт ключа.");

        uint[] L = new uint[4];
        for (int i = 0; i < L.Length; i++)
            L[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(4 * i));

        unchecked
        {
            S[0] = 0xB7E15163;
            for (int i = 1; i < S.Length; i++)
                S[i] = S[i - 1] + 0x9E3779B9;

            uint A = 0, B = 0;
            for (int step = 0; step < 3 * S.Length; step++)
            {
                int i = step % S.Length;
                int j = step % L.Length;
                A = RotateLeft(S[i] + A + B, 3);
                S[i] = A;
                B = RotateLeft(L[j] + A + B, A + B);
                L[j] = B;
            }
        }
    }

    public byte[] EncryptBlock(byte[] block) => Process(block, false);
    public byte[] DecryptBlock(byte[] block) => Process(block, true);

    private byte[] Process(byte[] block, bool decrypt)
    {
        if (block.Length != BlockSize)
            throw new ArgumentException("Блок RC5 должен содержать 8 байт.");

        uint A = BinaryPrimitives.ReadUInt32LittleEndian(block);
        uint B = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(4));
        unchecked
        {
            if (decrypt)
            {
                for (int i = 12; i >= 1; i--)
                {
                    B = RotateRight(B - S[2 * i + 1], A) ^ A;
                    A = RotateRight(A - S[2 * i], B) ^ B;
                }
                B -= S[1];
                A -= S[0];
            }
            else
            {
                A += S[0];
                B += S[1];
                for (int i = 1; i <= 12; i++)
                {
                    A = RotateLeft(A ^ B, B) + S[2 * i];
                    B = RotateLeft(B ^ A, A) + S[2 * i + 1];
                }
            }
        }
        byte[] result = new byte[BlockSize];
        BinaryPrimitives.WriteUInt32LittleEndian(result, A);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4), B);
        return result;
    }
}
