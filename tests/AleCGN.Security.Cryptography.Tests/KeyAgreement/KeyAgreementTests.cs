using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.KeyAgreement;
using AleCGN.Security.Cryptography.KeyDerivation;
using System;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Xunit;
using static AleCGN.Security.Cryptography.Tests.TestUtils;

namespace AleCGN.Security.Cryptography.Tests.KeyAgreement
{
    public class KeyAgreementTests
    {
        private static readonly HexadecimalEncoder _encoder = new HexadecimalEncoder();

        private static AsymmetricKeyPair GenerateKeyPair(string algorithm)
            => algorithm == "x25519"
                ? new X25519KeyPairHelper().GenerateKeyPair()
                : new EcdsaKeyPairHelper().GenerateKeyPair((EcdsaCurves)Enum.Parse(typeof(EcdsaCurves), algorithm));

        private static IKeyAgreement Create(string algorithm, string privateKeyPem)
            => algorithm == "x25519" ? (IKeyAgreement)new X25519KeyAgreement(_encoder, privateKeyPem) : new EcdhKeyAgreement(_encoder, privateKeyPem);

        [Theory]
        [InlineData("x25519", 32)]
        [InlineData("NistP256", 32)]
        [InlineData("NistP384", 48)]
        [InlineData("NistP521", 66)]
        [InlineData("Secp256k1", 32)]
        public async Task BothParties_ObtainTheSameKey(string algorithm, int sharedSecretSize)
        {
            var alice = GenerateKeyPair(algorithm);
            var bob = GenerateKeyPair(algorithm);
            var aliceAgreement = Create(algorithm, alice.PrivateKeyPem);
            var bobAgreement = Create(algorithm, bob.PrivateKeyPem);
            var sharedSecret = aliceAgreement.ComputeSharedSecret(bob.PublicKeyPem);

            Assert.Equal(sharedSecretSize, sharedSecret.Length);
            Assert.Equal(sharedSecret, await bobAgreement.ComputeSharedSecretAsync(alice.PublicKeyPem));

            var key = aliceAgreement.DeriveKey(bob.PublicKeyPem, 32, Utf8("salt"), Utf8("info"));

            Assert.Equal(key, await bobAgreement.DeriveKeyAsync(alice.PublicKeyPem, 32, Utf8("salt"), Utf8("info")));
            Assert.Equal(_encoder.Encode(key), await bobAgreement.DeriveTextKeyAsync(alice.PublicKeyPem, 32, "salt", "info"));
            Assert.Equal(key, new Hkdf(_encoder).DeriveKey(sharedSecret, 32, Utf8("salt"), Utf8("info")));
            Assert.NotEqual(key, aliceAgreement.DeriveKey(bob.PublicKeyPem, 32, Utf8("salt"), Utf8("other purpose")));
            Assert.NotEqual(key, aliceAgreement.DeriveKey(GenerateKeyPair(algorithm).PublicKeyPem, 32, Utf8("salt"), Utf8("info")));
        }

        // RFC 7748, section 6.1
        [Fact]
        public void X25519_KnownVector()
        {
            const string privateKeyPrefix = "302E020100300506032B656E04220420";
            const string publicKeyPrefix = "302A300506032B656E032100";

            var alicePrivateKey = CreatePem("PRIVATE KEY", privateKeyPrefix + "77076D0A7318A57D3C16C17251B26645DF4C2F87EBC0992AB177FBA51DB92C2A");
            var bobPublicKey = CreatePem("PUBLIC KEY", publicKeyPrefix + "DE9EDB7D7B7DC1B4D35B61C2ECE435373F8343C85B78674DADFC7E146F882B4F");

            Assert.Equal(
                "4A5D9D5BA4CE2DE1728E3BF480350F25E07E21C947D19E3376F09B3C1E161742",
                _encoder.Encode(new X25519KeyAgreement(_encoder, alicePrivateKey).ComputeSharedSecret(bobPublicKey)));

            // Public keys that force an all-zero secret
            Assert.Throws<ArgumentException>(() => new X25519KeyAgreement(_encoder, alicePrivateKey)
                .ComputeSharedSecret(CreatePem("PUBLIC KEY", publicKeyPrefix + new string('0', 64))));
        }

        [Fact]
        public void IncompatibleKeys_AreRejected()
        {
            var p256 = GenerateKeyPair("NistP256");
            var p384 = GenerateKeyPair("NistP384");
            var x25519 = GenerateKeyPair("x25519");

            Assert.Throws<ArgumentException>(() => Create("NistP256", p256.PrivateKeyPem).ComputeSharedSecret(p384.PublicKeyPem));
            Assert.Throws<ArgumentException>(() => Create("NistP256", p256.PrivateKeyPem).ComputeSharedSecret(x25519.PublicKeyPem));
            Assert.Throws<ArgumentException>(() => Create("x25519", x25519.PrivateKeyPem).ComputeSharedSecret(p256.PublicKeyPem));
            Assert.Throws<ArgumentException>(() => Create("x25519", p256.PrivateKeyPem));
            Assert.Throws<ArgumentException>(() => Create("NistP256", x25519.PrivateKeyPem));
            Assert.Throws<ArgumentException>(() => Create("x25519", x25519.PrivateKeyPem).ComputeSharedSecret(null));
            Assert.Throws<CryptographicException>(() => Create("x25519", null).ComputeSharedSecret(x25519.PublicKeyPem));
        }

        [Fact]
        public void HashAlgorithm_IsRespected()
        {
            var alice = GenerateKeyPair("x25519");
            var bob = GenerateKeyPair("x25519");
            var agreement = new X25519KeyAgreement(_encoder, alice.PrivateKeyPem, HashAlgorithmKind.SHA3_512);

            Assert.Equal(
                new Hkdf(_encoder, HashAlgorithmKind.SHA3_512).DeriveKey(agreement.ComputeSharedSecret(bob.PublicKeyPem), 64),
                agreement.DeriveKey(bob.PublicKeyPem, 64));
        }

        private static string CreatePem(string type, string hexadecimalContent)
            => "-----BEGIN " + type + "-----\n" + new Base64Encoder().Encode(_encoder.Decode(hexadecimalContent)) + "\n-----END " + type + "-----";
    }
}
