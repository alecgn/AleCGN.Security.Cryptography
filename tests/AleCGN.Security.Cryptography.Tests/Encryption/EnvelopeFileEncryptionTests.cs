using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encryption;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Rsa;
using AleCGN.Security.Cryptography.Encryption.Files;
using AleCGN.Security.Cryptography.Encryption.WindowsSelfManaged;
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Xunit;
using static AleCGN.Security.Cryptography.Tests.TestUtils;

namespace AleCGN.Security.Cryptography.Tests.Encryption
{
    public class EnvelopeFileEncryptionTests : IDisposable
    {
        private static readonly Base64Encoder _encoder = new Base64Encoder();
        private static readonly AsymmetricKeyPair _keyPair = new RsaKeyPairHelper().GenerateKeyPair();

        private readonly string _plainPath = TempFilePath();
        private readonly string _encryptedPath = TempFilePath();
        private readonly string _decryptedPath = TempFilePath();

        public void Dispose() => DeleteFiles(_plainPath, _encryptedPath, _decryptedPath);

        private static IEncryptionOperations CreateProtector(string algorithm)
            => algorithm == "rsa"
                ? (IEncryptionOperations)new RsaOaepEncryption(_encoder, _keyPair.PublicKeyPem, _keyPair.PrivateKeyPem)
                : new DataProtection(_encoder, new DataProtectionConfiguration(Utf8("entropy"), DataProtectionScope.CurrentUser));

        private byte[] CreatePlainFile(int size)
        {
            var content = new byte[size];

            new Random(size).NextBytes(content);
            File.WriteAllBytes(_plainPath, content);

            return content;
        }

        [Theory]
        [InlineData("rsa", 1)]
        [InlineData("rsa", 4096)]
        [InlineData("rsa", 10_000)]
        [InlineData("dpapi", 1)]
        [InlineData("dpapi", 10_000)]
        public async Task EncryptDecrypt_Roundtrip(string algorithm, int size)
        {
            var content = CreatePlainFile(size);
            var fileEncryption = new EnvelopeFileEncryption(CreateProtector(algorithm), chunkSizeInKB: 4);

            fileEncryption.EncryptFile(_plainPath, _encryptedPath);
            fileEncryption.DecryptFile(_encryptedPath, _decryptedPath);
            Assert.Equal(content, File.ReadAllBytes(_decryptedPath));

            await fileEncryption.EncryptFileAsync(_plainPath, _encryptedPath);
            await new EnvelopeFileEncryption(CreateProtector(algorithm)).DecryptFileAsync(_encryptedPath, _decryptedPath);
            Assert.Equal(content, File.ReadAllBytes(_decryptedPath));
        }

        [Fact]
        public void Rsa_EachSideNeedsOnlyItsKey()
        {
            var content = CreatePlainFile(1_000);

            new EnvelopeFileEncryption(new RsaOaepEncryption(_encoder, publicKeyPem: _keyPair.PublicKeyPem))
                .EncryptFile(_plainPath, _encryptedPath);
            new EnvelopeFileEncryption(new RsaOaepEncryption(_encoder, privateKeyPem: _keyPair.PrivateKeyPem))
                .DecryptFile(_encryptedPath, _decryptedPath);

            Assert.Equal(content, File.ReadAllBytes(_decryptedPath));
        }

        [Fact]
        public void Decrypt_OtherRsaKey_Fails()
        {
            CreatePlainFile(100);

            new EnvelopeFileEncryption(CreateProtector("rsa")).EncryptFile(_plainPath, _encryptedPath);

            var otherKeyPair = new RsaKeyPairHelper().GenerateKeyPair();
            var other = new EnvelopeFileEncryption(new RsaOaepEncryption(_encoder, privateKeyPem: otherKeyPair.PrivateKeyPem));

            Assert.ThrowsAny<Exception>(() => other.DecryptFile(_encryptedPath, _decryptedPath));
        }

        [Fact]
        public void Decrypt_TamperedOrTruncatedFile_Fails()
        {
            CreatePlainFile(4096 + 100);

            var fileEncryption = new EnvelopeFileEncryption(CreateProtector("rsa"), chunkSizeInKB: 4);

            fileEncryption.EncryptFile(_plainPath, _encryptedPath);

            var original = File.ReadAllBytes(_encryptedPath);
            var chunkedStreamOffset = 9 + BitConverter.ToInt32(original, 5);

            Assert.Equal("ACKE", Encoding.ASCII.GetString(original, 0, 4));
            Assert.Equal("ACFE", Encoding.ASCII.GetString(original, chunkedStreamOffset, 4));

            // Magic, version, protected key size, protected key, file id, first chunk, last chunk
            foreach (var position in new[] { 0, 4, 5, 8, 200, chunkedStreamOffset + 6, chunkedStreamOffset + 100, original.Length - 1 })
            {
                var tampered = (byte[])original.Clone();

                tampered[position] ^= 0x01;
                File.WriteAllBytes(_encryptedPath, tampered);

                Assert.ThrowsAny<Exception>(() => fileEncryption.DecryptFile(_encryptedPath, _decryptedPath));
            }

            var firstChunkLength = 4 + BitConverter.ToInt32(original, chunkedStreamOffset + 17);

            foreach (var length in new[] { 3, 8, 100, chunkedStreamOffset, chunkedStreamOffset + 17 + firstChunkLength })
            {
                File.WriteAllBytes(_encryptedPath, original.Take(length).ToArray());

                Assert.ThrowsAny<Exception>(() => fileEncryption.DecryptFile(_encryptedPath, _decryptedPath));
            }
        }

        [Fact]
        public void InvalidArguments_Throw()
        {
            CreatePlainFile(0);

            Assert.Throws<ArgumentException>(
                () => new EnvelopeFileEncryption(CreateProtector("rsa")).EncryptFile(_plainPath, _encryptedPath));
            Assert.Throws<ArgumentNullException>(() => new EnvelopeFileEncryption(null));
            Assert.Throws<ArgumentException>(() => new EnvelopeFileEncryption(CreateProtector("rsa"), 0));
        }
    }
}
