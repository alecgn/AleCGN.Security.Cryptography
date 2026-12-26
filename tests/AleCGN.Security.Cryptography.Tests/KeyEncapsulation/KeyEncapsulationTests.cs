using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Kem;
using AleCGN.Security.Cryptography.Encryption.Files;
using AleCGN.Security.Cryptography.KeyEncapsulation;
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Xunit;
using static AleCGN.Security.Cryptography.Tests.InteropVectors;
using static AleCGN.Security.Cryptography.Tests.TestUtils;

namespace AleCGN.Security.Cryptography.Tests.KeyEncapsulation
{
    public class KeyEncapsulationTests
    {
        private static readonly Base64Encoder _encoder = new Base64Encoder();
        private static readonly HexadecimalEncoder _hexadecimalEncoder = new HexadecimalEncoder();

        private static AsymmetricKeyPair GenerateKeyPair(string algorithm)
            => algorithm == "x-wing"
                ? new XWingKeyPairHelper().GenerateKeyPair()
                : new MlKemKeyPairHelper().GenerateKeyPair((MlKemParameterSets)int.Parse(algorithm.Split('-')[2]));

        private static IKeyEncapsulation Create(string algorithm, string publicKeyPem, string privateKeyPem)
            => algorithm == "x-wing"
                ? (IKeyEncapsulation)new XWing(_encoder, publicKeyPem, privateKeyPem)
                : new MlKem(_encoder, publicKeyPem, privateKeyPem);

        [Theory]
        [InlineData("ml-kem-512", 768)]
        [InlineData("ml-kem-768", 1088)]
        [InlineData("ml-kem-1024", 1568)]
        [InlineData("x-wing", 1120)]
        public async Task EncapsulateAndDecapsulate(string algorithm, int encapsulatedKeySize)
        {
            var keyPair = GenerateKeyPair(algorithm);
            var sender = Create(algorithm, keyPair.PublicKeyPem, null);
            var receiver = Create(algorithm, null, keyPair.PrivateKeyPem);
            var encapsulatedKey = sender.Encapsulate(out var sharedSecret);
            var encodedResult = await sender.EncapsulateTextAsync();

            Assert.Equal(algorithm, sender.AlgorithmName);
            Assert.Equal(algorithm, receiver.AlgorithmName);
            Assert.Equal(encapsulatedKeySize, encapsulatedKey.Length);
            Assert.Equal(32, sharedSecret.Length);
            Assert.Equal(sharedSecret, receiver.Decapsulate(encapsulatedKey));
            Assert.Equal(encodedResult.EncodedSharedSecret, await receiver.DecapsulateTextAsync(encodedResult.EncodedEncapsulatedKey));
            Assert.NotEqual(_encoder.Encode(sharedSecret), encodedResult.EncodedSharedSecret);

            // By design, modified keys and other private keys result in another secret
            Assert.NotEqual(sharedSecret, Create(algorithm, null, GenerateKeyPair(algorithm).PrivateKeyPem).Decapsulate(encapsulatedKey));

            foreach (var position in new[] { 0, encapsulatedKey.Length - 1 })
            {
                var modifiedKey = (byte[])encapsulatedKey.Clone();

                modifiedKey[position] ^= 0x01;

                Assert.NotEqual(sharedSecret, receiver.Decapsulate(modifiedKey));
            }

            Assert.Throws<ArgumentException>(() => receiver.Decapsulate(encapsulatedKey.Skip(1).ToArray()));
            Assert.Throws<CryptographicException>(() => sender.Decapsulate(encapsulatedKey));
            Assert.Throws<CryptographicException>(() => receiver.Encapsulate(out _));
        }

        [Fact]
        public void XWing_OfficialVector()
        {
            var receiver = new XWing(_hexadecimalEncoder, privateKeyPem: XWingPrivateKeyPem);

            Assert.Equal(XWingSharedSecret, receiver.DecapsulateText(XWingEncapsulatedKey));

            // The derived public key is validated by the SubjectPublicKeyInfo of the generated keys
            var sender = new XWing(_hexadecimalEncoder, publicKeyPem: XWingPrivateKeyPem);
            var encapsulatedKey = sender.EncapsulateText(out var sharedSecret);

            Assert.Equal(sharedSecret, receiver.DecapsulateText(encapsulatedKey));
        }

        [Fact]
        public void XWing_PublicKeyOfTheOfficialVector()
        {
            // SubjectPublicKeyInfo with the OID 1.3.6.1.4.1.62253.25722 and the raw public key
            var keyInfo = _hexadecimalEncoder.Decode("308204D4300D060B2B0601040183E62D81C87A038204C100" + XWingPublicKey);
            var publicKeyPem = "-----BEGIN PUBLIC KEY-----\n" + _encoder.Encode(keyInfo) + "\n-----END PUBLIC KEY-----";
            var encapsulatedKey = new XWing(_encoder, publicKeyPem: publicKeyPem).Encapsulate(out var sharedSecret);

            Assert.Equal(sharedSecret, new XWing(_encoder, privateKeyPem: XWingPrivateKeyPem).Decapsulate(encapsulatedKey));
        }

        [Fact]
        public void MlKem_OpenSslVector()
            => Assert.Equal(
                OpenSslMlKem512SharedSecret,
                new MlKem(_encoder, privateKeyPem: OpenSslMlKem512PrivateKeyPem).DecapsulateText(OpenSslMlKem512EncapsulatedKey));

        [Fact]
        public void KeyOfAnotherAlgorithm_IsRejected()
        {
            var mlKemKeyPair = GenerateKeyPair("ml-kem-768");
            var xWingKeyPair = GenerateKeyPair("x-wing");

            Assert.Throws<ArgumentException>(() => new XWing(_encoder, publicKeyPem: mlKemKeyPair.PublicKeyPem));
            Assert.Throws<ArgumentException>(() => new XWing(_encoder, privateKeyPem: mlKemKeyPair.PrivateKeyPem));
            Assert.Throws<ArgumentException>(() => new XWing(_encoder, privateKeyPem: xWingKeyPair.PublicKeyPem));
            Assert.Throws<ArgumentException>(() => new MlKem(_encoder, publicKeyPem: xWingKeyPair.PublicKeyPem));
            Assert.Throws<ArgumentException>(() => new MlKem(_encoder, publicKeyPem: Ed25519PrivateKeyPem));
            Assert.Throws<ArgumentException>(() => new XWing(_encoder, publicKeyPem: "garbage"));
        }

        [Theory]
        [InlineData("ml-kem-512")]
        [InlineData("ml-kem-768")]
        [InlineData("ml-kem-1024")]
        [InlineData("x-wing")]
        public async Task KemEncryption_Roundtrip_TextDataAndFile(string algorithm)
        {
            var keyPair = GenerateKeyPair(algorithm);
            var sender = new KemEncryption(_encoder, Create(algorithm, keyPair.PublicKeyPem, null));
            var receiver = new KemEncryption(_encoder, Create(algorithm, null, keyPair.PrivateKeyPem));
            var encryptedText = sender.EncryptText("secret €");

            Assert.StartsWith("$" + algorithm + "-aes256-gcm$v=1$", encryptedText);
            Assert.Equal("secret €", receiver.DecryptText(encryptedText));
            Assert.NotEqual(encryptedText, sender.EncryptText("secret €"));

            var content = Enumerable.Range(0, 10_000).Select(value => (byte)value).ToArray();

            Assert.Equal(content, await receiver.DecryptDataAsync(await sender.EncryptDataAsync(content)));

            var plainPath = CreateTempFile(content);
            var encryptedPath = TempFilePath();
            var decryptedPath = TempFilePath();

            try
            {
                await new EnvelopeFileEncryption(sender, chunkSizeInKB: 4).EncryptFileAsync(plainPath, encryptedPath);
                await new EnvelopeFileEncryption(receiver).DecryptFileAsync(encryptedPath, decryptedPath);

                Assert.Equal(content, File.ReadAllBytes(decryptedPath));
            }
            finally
            {
                DeleteFiles(plainPath, encryptedPath, decryptedPath);
            }
        }

        [Fact]
        public void KemEncryption_TamperedOrMismatchedPayload_Fails()
        {
            var keyPair = GenerateKeyPair("ml-kem-512");
            var encryption = new KemEncryption(_encoder, Create("ml-kem-512", keyPair.PublicKeyPem, keyPair.PrivateKeyPem));
            var payload = encryption.EncryptData(Utf8("secret"));

            // Header, kem name, encapsulated key, nonce, tag and ciphertext
            foreach (var position in new[] { 0, 5, 12, 30, 700, payload.Length - 40, payload.Length - 20, payload.Length - 1 })
            {
                var tampered = (byte[])payload.Clone();

                tampered[position] ^= 0x01;

                Assert.ThrowsAny<Exception>(() => encryption.DecryptData(tampered));
            }

            var otherKeyPair = GenerateKeyPair("ml-kem-768");
            var other = new KemEncryption(_encoder, Create("ml-kem-768", null, otherKeyPair.PrivateKeyPem));

            Assert.Throws<ArgumentException>(() => other.DecryptData(payload));
            Assert.Throws<ArgumentException>(() => other.DecryptText(encryption.EncryptText("secret")));
            Assert.Throws<ArgumentNullException>(() => new KemEncryption(_encoder, null));
        }
    }
}
