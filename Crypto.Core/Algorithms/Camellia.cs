using System.Buffers.Binary;
using System.Numerics;

namespace Crypto.Core;

public sealed class Camellia : ISymmetricCipher
{
    public int BlockSize => 16;
    private readonly ulong[] kw;
    private readonly ulong[] k;
    private readonly ulong[] ke;
    private static readonly byte[] Sbox1 =
    {
        112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
        35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
        134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
        166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
        139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
        223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
        20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
        254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
        170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
        16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
        135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
        82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
        233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
        120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
        114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
        64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158
    };

    public Camellia(byte[] key)
    {
        if (key.Length != 16)
            throw new ArgumentException("Camellia-128 требует 16 байт ключа.");

        UInt128 KL = BinaryPrimitives.ReadUInt128BigEndian(key);
        ulong left = High(KL, 0);
        ulong right = Low(KL, 0);
        right ^= F(left, 0xA09E667F3BCC908B);
        left ^= F(right, 0xB67AE8584CAA73B2);
        left ^= High(KL, 0);
        right ^= Low(KL, 0);
        right ^= F(left, 0xC6EF372FE94F82BE);
        left ^= F(right, 0x54FF53A5F1D36F1C);
        UInt128 KA = ((UInt128)left << 64) | right;

        kw = [High(KL, 0), Low(KL, 0), High(KA, 111), Low(KA, 111)];
        ke = [High(KA, 30), Low(KA, 30), High(KL, 77), Low(KL, 77)];
        k = [
            High(KA, 0), Low(KA, 0),
            High(KL, 15), Low(KL, 15),
            High(KA, 15), Low(KA, 15),
            High(KL, 45), Low(KL, 45),
            High(KA, 45), Low(KL, 60),
            High(KA, 60), Low(KA, 60),
            High(KL, 94), Low(KL, 94),
            High(KA, 94), Low(KA, 94),
            High(KL, 111), Low(KL, 111)
        ];
    }

    private static ulong High(UInt128 value, int shift) =>
        (ulong)(UInt128.RotateLeft(value, shift) >> 64);

    private static ulong Low(UInt128 value, int shift) =>
        (ulong)UInt128.RotateLeft(value, shift);

    private static byte RotateByte(byte x, int n) => (byte)((x << n) | (x >> (8 - n)));

    private static ulong F(ulong input, ulong key)
    {
        ulong x = input ^ key;
        int a = Sbox1[(byte)(x >> 56)];
        int b = RotateByte(Sbox1[(byte)(x >> 48)], 1);
        int c = RotateByte(Sbox1[(byte)(x >> 40)], 7);
        int d = Sbox1[RotateByte((byte)(x >> 32), 1)];
        int e = RotateByte(Sbox1[(byte)(x >> 24)], 1);
        int f = RotateByte(Sbox1[(byte)(x >> 16)], 7);
        int g = Sbox1[RotateByte((byte)(x >> 8), 1)];
        int h = Sbox1[(byte)x];

        Span<byte> y = stackalloc byte[8];
        y[0] = (byte)(a ^ c ^ d ^ f ^ g ^ h);
        y[1] = (byte)(a ^ b ^ d ^ e ^ g ^ h);
        y[2] = (byte)(a ^ b ^ c ^ e ^ f ^ h);
        y[3] = (byte)(b ^ c ^ d ^ e ^ f ^ g);
        y[4] = (byte)(a ^ b ^ f ^ g ^ h);
        y[5] = (byte)(b ^ c ^ e ^ g ^ h);
        y[6] = (byte)(c ^ d ^ e ^ f ^ h);
        y[7] = (byte)(a ^ d ^ e ^ f ^ g);
        return BinaryPrimitives.ReadUInt64BigEndian(y);
    }

    private static ulong FL(ulong x, ulong key)
    {
        uint a = (uint)(x >> 32), b = (uint)x;
        b ^= BitOperations.RotateLeft(a & (uint)(key >> 32), 1);
        a ^= b | (uint)key;
        return ((ulong)a << 32) | b;
    }

    private static ulong FLInv(ulong x, ulong key)
    {
        uint a = (uint)(x >> 32), b = (uint)x;
        a ^= b | (uint)key;
        b ^= BitOperations.RotateLeft(a & (uint)(key >> 32), 1);
        return ((ulong)a << 32) | b;
    }

    public byte[] EncryptBlock(byte[] block) => Process(block, false);
    public byte[] DecryptBlock(byte[] block) => Process(block, true);

    private byte[] Process(byte[] block, bool decrypt)
    {
        if (block.Length != BlockSize)
            throw new ArgumentException("Блок Camellia должен содержать 16 байт.");

        int start = decrypt ? 2 : 0;
        ulong left = BinaryPrimitives.ReadUInt64BigEndian(block) ^ kw[start];
        ulong right = BinaryPrimitives.ReadUInt64BigEndian(block.AsSpan(8)) ^ kw[start + 1];
        for (int i = 0; i < 18; i++)
        {
            ulong roundKey = k[decrypt ? 17 - i : i];
            ulong next = right ^ F(left, roundKey);
            right = left;
            left = next;
            if (i == 5 || i == 11)
            {
                int j = i == 5 ? 0 : 2;
                left = FL(left, ke[decrypt ? 3 - j : j]);
                right = FLInv(right, ke[decrypt ? 2 - j : j + 1]);
            }
        }

        byte[] result = new byte[BlockSize];
        BinaryPrimitives.WriteUInt64BigEndian(result, right ^ kw[2 - start]);
        BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(8), left ^ kw[3 - start]);
        return result;
    }
}
