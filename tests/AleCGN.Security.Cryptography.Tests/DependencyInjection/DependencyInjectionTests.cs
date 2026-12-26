using AleCGN.Security.Cryptography.DependencyInjection;
using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Aes;
using AleCGN.Security.Cryptography.Encryption.Algorithms.ChaCha20;
using AleCGN.Security.Cryptography.Encryption.Files;
using AleCGN.Security.Cryptography.Encryption.PasswordBased;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Hmac;
using AleCGN.Security.Cryptography.KeyAgreement;
using AleCGN.Security.Cryptography.KeyDerivation;
using AleCGN.Security.Cryptography.KeyEncapsulation;
using AleCGN.Security.Cryptography.Signatures;
using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
using Xunit;
using SymmetricKeyHelper = AleCGN.Security.Cryptography.SymmetricKeyHelper;

namespace AleCGN.Security.Cryptography.Tests.DependencyInjection
{
    public class DependencyInjectionTests
    {
        private static ServiceProvider Build(System.Action<AleCGNCryptographyOptions> configure = null)
        {
            var services = new ServiceCollection();

            services.AddAleCGNCryptography(configure);

            return services.BuildServiceProvider();
        }

        [Fact]
        public void AddAleCGNCryptography_ResolvesAllKeylessServices()
        {
            using (var provider = Build())
            {
                Assert.NotNull(provider.GetRequiredService<IEncoder>());
                Assert.NotNull(provider.GetRequiredService<IFileEncoder>());
                Assert.NotNull(provider.GetRequiredService<IMD5>());
                Assert.NotNull(provider.GetRequiredService<ISHA1>());
                Assert.NotNull(provider.GetRequiredService<ISHA256>());
                Assert.NotNull(provider.GetRequiredService<ISHA384>());
                Assert.NotNull(provider.GetRequiredService<ISHA512>());
                Assert.NotNull(provider.GetRequiredService<IHMACSHA256>());
                Assert.NotNull(provider.GetRequiredService<ISymmetricKeyHelper>());
                Assert.NotNull(provider.GetRequiredService<IPbkdf2>());
                Assert.NotNull(provider.GetRequiredService<IArgon2id>());
                Assert.NotNull(provider.GetRequiredService<IHkdf>());
                Assert.NotNull(provider.GetRequiredService<IPasswordHasher>());
                Assert.NotNull(provider.GetRequiredService<IAesGcm128>());
                Assert.NotNull(provider.GetRequiredService<IAesGcm192>());
                Assert.NotNull(provider.GetRequiredService<IAesGcm256>());
                Assert.NotNull(provider.GetRequiredService<IAesCbc128>());
                Assert.NotNull(provider.GetRequiredService<IAesCbc192>());
                Assert.NotNull(provider.GetRequiredService<IAesCbc256>());
                Assert.NotNull(provider.GetRequiredService<IChaCha20Poly1305>());
                Assert.NotNull(provider.GetRequiredService<IPasswordBasedEncryption>());
                Assert.NotNull(provider.GetRequiredService<IFileEncryption>());
                Assert.NotNull(provider.GetRequiredService<IPasswordBasedFileEncryption>());
                Assert.NotNull(provider.GetRequiredService<IRsaKeyPairHelper>());
                Assert.NotNull(provider.GetRequiredService<IEcdsaKeyPairHelper>());
                Assert.NotNull(provider.GetRequiredService<IRsaPssSigner>());
                Assert.NotNull(provider.GetRequiredService<IEcdsaSigner>());
                Assert.NotNull(provider.GetRequiredService<ISHA3_256>());
                Assert.NotNull(provider.GetRequiredService<ISHA3_384>());
                Assert.NotNull(provider.GetRequiredService<ISHA3_512>());
                Assert.NotNull(provider.GetRequiredService<IBLAKE2b>());
                Assert.NotNull(provider.GetRequiredService<IBLAKE3>());
                Assert.NotNull(provider.GetRequiredService<IHMACSHA3_256>());
                Assert.NotNull(provider.GetRequiredService<IHMACSHA3_384>());
                Assert.NotNull(provider.GetRequiredService<IHMACSHA3_512>());
                Assert.NotNull(provider.GetRequiredService<IScrypt>());
                Assert.NotNull(provider.GetRequiredService<IXChaCha20Poly1305>());
                Assert.NotNull(provider.GetRequiredService<IRsaPkcs1Signer>());
                Assert.NotNull(provider.GetRequiredService<IEd25519Signer>());
                Assert.NotNull(provider.GetRequiredService<IMlDsaSigner>());
                Assert.NotNull(provider.GetRequiredService<ISlhDsaSigner>());
                Assert.NotNull(provider.GetRequiredService<IX25519KeyAgreement>());
                Assert.NotNull(provider.GetRequiredService<IEcdhKeyAgreement>());
                Assert.NotNull(provider.GetRequiredService<IMlKem>());
                Assert.NotNull(provider.GetRequiredService<IXWing>());
                Assert.NotNull(provider.GetRequiredService<IEd25519KeyPairHelper>());
                Assert.NotNull(provider.GetRequiredService<IX25519KeyPairHelper>());
                Assert.NotNull(provider.GetRequiredService<IMlKemKeyPairHelper>());
                Assert.NotNull(provider.GetRequiredService<IMlDsaKeyPairHelper>());
                Assert.NotNull(provider.GetRequiredService<ISlhDsaKeyPairHelper>());
                Assert.NotNull(provider.GetRequiredService<IXWingKeyPairHelper>());
            }
        }

        [Fact]
        public void KeyedAesGcm256_WorksOutOfTheBox()
        {
            var key = new SymmetricKeyHelper(new Base64Encoder()).GenerateSecureRandom256BitKey();

            using (var provider = Build(options => options.AesGcm256Key = key))
            {
                var aes = provider.GetRequiredService<IAesGcm256>();

                Assert.Equal("di test", aes.DecryptText(aes.EncryptText("di test")));
            }
        }

        [Fact]
        public void KeyedAesCbc_WorksOutOfTheBox()
        {
            var keyHelper = new SymmetricKeyHelper(new Base64Encoder());

            using (var provider = Build(options =>
            {
                options.AesCbc128Key = keyHelper.GenerateSecureRandom128BitKey();
                options.AesCbc192Key = keyHelper.GenerateSecureRandom192BitKey();
                options.AesCbc256Key = keyHelper.GenerateSecureRandom256BitKey();
            }))
            {
                foreach (var aes in new IAesCbcBase[]
                {
                    provider.GetRequiredService<IAesCbc128>(),
                    provider.GetRequiredService<IAesCbc192>(),
                    provider.GetRequiredService<IAesCbc256>()
                })
                {
                    Assert.Equal("di test", aes.DecryptText(aes.EncryptText("di test")));
                }
            }
        }

        [Fact]
        public void KeylessAesGcm256_ThrowsUntilKeyIsSet()
        {
            using (var provider = Build())
            {
                var aes = provider.GetRequiredService<IAesGcm256>();

                Assert.Throws<CryptographicException>(() => aes.EncryptText("no key"));

                aes.SetOrUpdateKey(new SymmetricKeyHelper(new Base64Encoder()).GenerateSecureRandom256BitKey());

                Assert.Equal("ok", aes.DecryptText(aes.EncryptText("ok")));
            }
        }

        [Fact]
        public void EncoderKind_IsRespected()
        {
            using (var provider = Build(options => options.Encoder = EncoderKind.Hexadecimal))
            {
                var sha256 = provider.GetRequiredService<ISHA256>();

                Assert.Equal(
                    "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
                    sha256.ComputeTextHash("abc", out _));
            }
        }

        [Fact]
        public void PasswordHasher_UsesConfiguredAlgorithm()
        {
            using (var argon2Provider = Build(options =>
                options.Argon2idConfiguration = new Argon2idConfiguration(1024, 1, 1, 16, 32)))
            {
                Assert.StartsWith("$argon2id$",
                    argon2Provider.GetRequiredService<IPasswordHasher>().HashPassword("pw"));
            }

            using (var pbkdf2Provider = Build(options =>
            {
                options.UsePbkdf2ForPasswordHashing = true;
                options.Pbkdf2Configuration = new Pbkdf2Configuration(
                    Pbkdf2PseudoRandomFunction.HMACSHA256, 1_000, 16, 32);
            }))
            {
                Assert.StartsWith("$pbkdf2-sha256$",
                    pbkdf2Provider.GetRequiredService<IPasswordHasher>().HashPassword("pw"));
            }
        }

        [Theory]
        [InlineData(PasswordHashingKind.Argon2id, "$argon2id$")]
        [InlineData(PasswordHashingKind.Pbkdf2, "$pbkdf2-sha256$")]
        [InlineData(PasswordHashingKind.Scrypt, "$scrypt$")]
        [InlineData(PasswordHashingKind.Bcrypt, "$2b$04$")]
        public void PasswordHashingKind_IsRespected(PasswordHashingKind kind, string expectedPrefix)
        {
            using (var provider = Build(options =>
            {
                options.PasswordHashing = kind;
                options.Argon2idConfiguration = new Argon2idConfiguration(1024, 1, 1, 16, 32);
                options.Pbkdf2Configuration = new Pbkdf2Configuration(Pbkdf2PseudoRandomFunction.HMACSHA256, 1_000, 16, 32);
                options.ScryptConfiguration = new ScryptConfiguration(1024, 8, 1, 16, 32);
                options.BcryptConfiguration = new BcryptConfiguration(4);
            }))
            {
                Assert.StartsWith(expectedPrefix, provider.GetRequiredService<IPasswordHasher>().HashPassword("pw"));
            }
        }

        [Fact]
        public void KeyedPostQuantumServices_WorkOutOfTheBox()
        {
            var signatureKeyPair = new MlDsaKeyPairHelper().GenerateKeyPair();
            var kemKeyPair = new XWingKeyPairHelper().GenerateKeyPair();

            using (var provider = Build(options =>
            {
                options.MlDsaPublicKeyPem = signatureKeyPair.PublicKeyPem;
                options.MlDsaPrivateKeyPem = signatureKeyPair.PrivateKeyPem;
                options.XWingPublicKeyPem = kemKeyPair.PublicKeyPem;
                options.XWingPrivateKeyPem = kemKeyPair.PrivateKeyPem;
            }))
            {
                var signer = provider.GetRequiredService<IMlDsaSigner>();
                var kem = provider.GetRequiredService<IXWing>();

                Assert.True(signer.VerifyTextSignature("di test", signer.SignText("di test")));

                var encapsulatedKey = kem.EncapsulateText(out var sharedSecret);

                Assert.Equal(sharedSecret, kem.DecapsulateText(encapsulatedKey));
            }
        }

        [Fact]
        public void KeyedHmac_WorksOutOfTheBox()
        {
            using (var provider = Build(options => options.HmacKey = new byte[] { 1, 2, 3, 4 }))
            {
                var hmac = provider.GetRequiredService<IHMACSHA256>();
                var mac = hmac.ComputeTextHmac("message", out _);

                Assert.True(hmac.VerifyTextHmac("message", mac));
            }
        }
    }
}
