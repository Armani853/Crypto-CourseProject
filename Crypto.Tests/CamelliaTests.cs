using Crypto.Core;

public class CamelliaTests
{
    [Theory]
    [InlineData("0123456789ABCDEFFEDCBA9876543210", "0123456789ABCDEFFEDCBA9876543210", "67673138549669730857065648EABE43")]
    [InlineData("AE6852F8121067CC4BF7A5765577F39E", "00000030000000000000000000000001", "83F4ACFDEE7141F84CE81F1DFB727858")]
    [InlineData("7E24067817FAE0D743D6CE1F32539163", "006CB6DBC0543B59DA48D90B00000002", "3B9F9C1C25E5CAB0346D0DF84F7DFE57")]
    public void StandardVectors(string key, string plain, string encrypted)
    {
        var cipher = new Camellia(Convert.FromHexString(key));
        Assert.Equal(encrypted, Convert.ToHexString(cipher.EncryptBlock(Convert.FromHexString(plain))));
        Assert.Equal(plain, Convert.ToHexString(cipher.DecryptBlock(Convert.FromHexString(encrypted))));
    }

    [Fact]
    public void InvalidSizes()
    {
        Assert.Throws<ArgumentException>(() => new Camellia(new byte[24]));
        Assert.Throws<ArgumentException>(() => new Camellia(new byte[16]).DecryptBlock(new byte[8]));
    }
}
