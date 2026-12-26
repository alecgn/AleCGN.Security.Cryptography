using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.KeyDerivation;
using System;
using System.Threading.Tasks;
using Xunit;
using static AleCGN.Security.Cryptography.Tests.TestUtils;

namespace AleCGN.Security.Cryptography.Tests.KeyDerivation
{
    public class ScryptTests
    {
        private static readonly HexadecimalEncoder _encoder = new HexadecimalEncoder();
        private static readonly ScryptConfiguration _fastConfiguration = new ScryptConfiguration(1024, 8, 1, 16, 32);

        // RFC 7914, section 12
        [Theory]
        [InlineData("password", "NaCl", 1024, 8, 16, "FDBABE1C9D3472007856E7190D01E9FE7C6AD7CBC8237830E77376634B3731622EAF30D92E22A3886FF109279D9830DAC727AFB94A83EE6D8360CBDFA2CC0640")]
        [InlineData("pleaseletmein", "SodiumChloride", 16384, 8, 1, "7023BDCB3AFD7348461C06CD81FD38EBFDA8FBBA904F8E3EA9B543F6545DA1F2D5432955613F0FCF62D49705242A9AF9E61E85DC0D651E40DFCF017B45575887")]
        public void KnownVectors(string password, string salt, int costFactor, int blockSize, int parallelism, string expected)
        {
            var scrypt = new Scrypt(_encoder, new ScryptConfiguration(costFactor, blockSize, parallelism, 16, 64));

            Assert.Equal(expected, _encoder.Encode(scrypt.DeriveKey(Utf8(password), Utf8(salt))));
        }

        [Fact]
        public async Task DeriveAndVerify_SyncAndAsync()
        {
            var scrypt = new Scrypt(_encoder, _fastConfiguration);
            var key = scrypt.DeriveTextKey("password", out var salt);
            var asyncResult = await scrypt.DeriveTextKeyAsync("password");

            Assert.Equal(32, salt.Length); // 16 bytes in hexadecimal
            Assert.True(scrypt.VerifyTextKey("password", salt, key));
            Assert.False(scrypt.VerifyTextKey("other", salt, key));
            Assert.True(await scrypt.VerifyTextKeyAsync("password", asyncResult.EncodedSalt, asyncResult.EncodedKey));
            Assert.NotEqual(salt, asyncResult.EncodedSalt);
        }

        [Fact]
        public void DefaultConfiguration_FollowsOwasp()
        {
            var configuration = ScryptConfiguration.Default;

            Assert.Equal((131_072, 8, 1, 16, 32), (
                configuration.CostFactor, configuration.BlockSize, configuration.Parallelism, configuration.SaltSize, configuration.DerivedKeySize));
        }

        [Theory]
        [InlineData(0, 8, 1, 16, 32)]
        [InlineData(1, 8, 1, 16, 32)]
        [InlineData(1000, 8, 1, 16, 32)]         // not a power of 2
        [InlineData(1024, 0, 1, 16, 32)]
        [InlineData(1 << 30, 8, 1, 16, 32)]      // more memory than an array can hold
        [InlineData(1024, 8, 0, 16, 32)]
        [InlineData(1024, 8, 1, 7, 32)]
        [InlineData(1024, 8, 1, 16, 0)]
        public void InvalidConfiguration_Throws(int costFactor, int blockSize, int parallelism, int saltSize, int derivedKeySize)
            => Assert.Throws<ArgumentException>(() => new ScryptConfiguration(costFactor, blockSize, parallelism, saltSize, derivedKeySize));
    }
}
