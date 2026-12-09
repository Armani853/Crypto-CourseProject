using Crypto.Core;

public class RC5Tests
{
    [Theory]
    [InlineData("00000000000000000000000000000000", "0000000000000000", "21A5DBEE154B8F6D")]
    [InlineData("915F4619BE41B2516355A50110A9CE91", "21A5DBEE154B8F6D", "F7C013AC5B2B8952")]
    [InlineData("783348E75AEB0F2FD7B169BB8DC16787", "F7C013AC5B2B8952", "2F42B3B70369FC92")]
    [InlineData("DC49DB1375A5584F6485B413B5F12BAF", "2F42B3B70369FC92", "65C178B284D197CC")]
    [InlineData("5269F149D41BA0152497574D7F153125", "65C178B284D197CC", "EB44E415DA319824")]
    public void Rivest(string key, string plain, string encrypted)
    {
        var cipher = new RC5(Convert.FromHexString(key));
        Assert.Equal(encrypted, Convert.ToHexString(cipher.EncryptBlock(Convert.FromHexString(plain))));
        Assert.Equal(plain, Convert.ToHexString(cipher.DecryptBlock(Convert.FromHexString(encrypted))));
    }

    [Fact]
    public void Boundaries()
    {
        uint x = 0x80000001;
        Assert.Equal(x, RC5.RotateLeft(x, 0));
        Assert.Equal(x, RC5.RotateRight(x, 32));
        Assert.Equal(3u, RC5.RotateLeft(x, 33));
        Assert.Equal(3u, RC5.RotateRight(x, 31));
        Assert.Throws<ArgumentException>(() => new RC5(new byte[15]));
        Assert.Throws<ArgumentException>(() => new RC5(new byte[16]).EncryptBlock(new byte[16]));
    }
}
