namespace Crypto.Core;

public interface ISymmetricCipher
{
    int BlockSize { get; }
    byte[] EncryptBlock(byte[] block);
    byte[] DecryptBlock(byte[] block);
}
