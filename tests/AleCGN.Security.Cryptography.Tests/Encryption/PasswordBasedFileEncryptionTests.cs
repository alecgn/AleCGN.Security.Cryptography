using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Aes;
using AleCGN.Security.Cryptography.Encryption.Files;
using AleCGN.Security.Cryptography.KeyDerivation;
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;
using static AleCGN.Security.Cryptography.Tests.TestUtils;

namespace AleCGN.Security.Cryptography.Tests.Encryption
{
    public class PasswordBasedFileEncryptionTests : IDisposable
    {
        private const string _password = "correct horse battery staple";
        private const int _headerSize = 4 + 1 + 5 + 4 + 16;

        // Low iteration count to keep the tests fast
        private static readonly PasswordBasedFileEncryption _fileEncryption = new PasswordBasedFileEncryption(
            new Pbkdf2Configuration(Pbkdf2PseudoRandomFunction.HMACSHA256, 1_000, 16, 32), chunkSizeInKB: 4);

        private readonly string _plainPath = TempFilePath();
        private readonly string _encryptedPath = TempFilePath();
        private readonly string _decryptedPath = TempFilePath();

        public void Dispose() => DeleteFiles(_plainPath, _encryptedPath, _decryptedPath);

        private byte[] CreatePlainFile(int size)
        {
            var content = new byte[size];

            new Random(size).NextBytes(content);
            File.WriteAllBytes(_plainPath, content);

            return content;
        }

        [Theory]
        [InlineData(1)]
        [InlineData(4096)]
        [InlineData(4097)]
        [InlineData(10_000)]
        public void EncryptDecrypt_Roundtrip_AroundChunkBoundaries(int size)
        {
            var content = CreatePlainFile(size);

            _fileEncryption.EncryptFile(_plainPath, _encryptedPath, _password);
            _fileEncryption.DecryptFile(_encryptedPath, _decryptedPath, _password);

            Assert.Equal(content, File.ReadAllBytes(_decryptedPath));
        }

        [Fact]
        public async Task EncryptDecrypt_Async_Roundtrip()
        {
            var content = CreatePlainFile(20_000);

            await _fileEncryption.EncryptFileAsync(_plainPath, _encryptedPath, _password, new Progress<int>());
            await _fileEncryption.DecryptFileAsync(_encryptedPath, _decryptedPath, _password, new Progress<int>());

            Assert.Equal(content, File.ReadAllBytes(_decryptedPath));
        }

        [Fact]
        public void Header_IsSelfDescribing()
        {
            CreatePlainFile(100);

            _fileEncryption.EncryptFile(_plainPath, _encryptedPath, _password);

            var encryptedBytes = File.ReadAllBytes(_encryptedPath);

            Assert.Equal("ACPE", Encoding.ASCII.GetString(encryptedBytes, 0, 4));
            Assert.Equal(1, encryptedBytes[4]);                              // version
            Assert.Equal((byte)Pbkdf2PseudoRandomFunction.HMACSHA256, encryptedBytes[5]);
            Assert.Equal(1_000, BitConverter.ToInt32(encryptedBytes, 6));    // iterations
            Assert.Equal(16, BitConverter.ToInt32(encryptedBytes, 10));      // salt size
            Assert.Equal("ACFE", Encoding.ASCII.GetString(encryptedBytes, _headerSize, 4));
        }

        [Fact]
        public void Decrypt_UsesParametersOfTheFile()
        {
            var content = CreatePlainFile(10_000);
            var other = new PasswordBasedFileEncryption(
                new Pbkdf2Configuration(Pbkdf2PseudoRandomFunction.HMACSHA512, 2_000, 32, 32), chunkSizeInKB: 64);

            _fileEncryption.EncryptFile(_plainPath, _encryptedPath, _password);
            other.DecryptFile(_encryptedPath, _decryptedPath, _password);

            Assert.Equal(content, File.ReadAllBytes(_decryptedPath));
        }

        [Fact]
        public void Encrypt_SameFileTwice_UsesDifferentSalts()
        {
            CreatePlainFile(100);

            _fileEncryption.EncryptFile(_plainPath, _encryptedPath, _password);
            _fileEncryption.EncryptFile(_plainPath, _decryptedPath, _password);

            Assert.NotEqual(
                File.ReadAllBytes(_encryptedPath).Skip(14).Take(16),
                File.ReadAllBytes(_decryptedPath).Skip(14).Take(16));
        }

        [Fact]
        public void Decrypt_WrongPassword_Fails()
        {
            CreatePlainFile(100);

            _fileEncryption.EncryptFile(_plainPath, _encryptedPath, _password);

            Assert.ThrowsAny<Exception>(() => _fileEncryption.DecryptFile(_encryptedPath, _decryptedPath, "wrong"));
        }

        // Magic, version, PRF, iterations, salt size, salt, file id, chunk size, and the first chunk
        [Theory]
        [InlineData(0)]
        [InlineData(4)]
        [InlineData(5)]
        [InlineData(6)]
        [InlineData(10)]
        [InlineData(20)]
        [InlineData(_headerSize + 6)]
        [InlineData(_headerSize + 17 + 60)]
        public void Decrypt_TamperedFile_Fails(int position)
        {
            CreatePlainFile(10_000);

            _fileEncryption.EncryptFile(_plainPath, _encryptedPath, _password);

            var encryptedBytes = File.ReadAllBytes(_encryptedPath);

            encryptedBytes[position] ^= 0x01;
            File.WriteAllBytes(_encryptedPath, encryptedBytes);

            Assert.ThrowsAny<Exception>(() => _fileEncryption.DecryptFile(_encryptedPath, _decryptedPath, _password));
        }

        [Fact]
        public void Decrypt_RemovedLastChunk_Fails()
        {
            CreatePlainFile(4096 + 100);

            _fileEncryption.EncryptFile(_plainPath, _encryptedPath, _password);

            var encryptedBytes = File.ReadAllBytes(_encryptedPath);
            var firstChunkOffset = _headerSize + 17;
            var firstChunkLength = 4 + BitConverter.ToInt32(encryptedBytes, firstChunkOffset);

            File.WriteAllBytes(_encryptedPath, encryptedBytes.Take(firstChunkOffset + firstChunkLength).ToArray());

            Assert.ThrowsAny<Exception>(() => _fileEncryption.DecryptFile(_encryptedPath, _decryptedPath, _password));
        }

        [Fact]
        public void Header_IsAuthenticated_NotOnlyUsedToDeriveTheKey()
        {
            // The right key must not be enough when the header is not bound to the chunks.
            CreatePlainFile(100);

            _fileEncryption.EncryptFile(_plainPath, _encryptedPath, _password);

            var encryptedBytes = File.ReadAllBytes(_encryptedPath);
            var salt = encryptedBytes.Skip(14).Take(16).ToArray();
            var key = new Pbkdf2(new Base64Encoder(), new Pbkdf2Configuration(Pbkdf2PseudoRandomFunction.HMACSHA256, 1_000, 16, 32))
                .DeriveKey(Utf8(_password), salt);

            File.WriteAllBytes(_encryptedPath, encryptedBytes.Skip(_headerSize).ToArray());

            using (var aes = new AesGcm256(new Base64Encoder(), key))
            {
                Assert.ThrowsAny<Exception>(() => new FileEncryption(aes).DecryptFile(_encryptedPath, _decryptedPath));
            }
        }

        [Theory]
        [InlineData(0)]
        [InlineData(3)]
        [InlineData(_headerSize)]
        [InlineData(1_000)]
        public void Decrypt_NotAnEncryptedFile_ThrowsAndPreservesOutput(int size)
        {
            CreatePlainFile(size);
            File.WriteAllText(_decryptedPath, "existing content");

            Assert.Throws<ArgumentException>(() => _fileEncryption.DecryptFile(_plainPath, _decryptedPath, _password));
            Assert.Equal("existing content", File.ReadAllText(_decryptedPath));
        }

        [Fact]
        public async Task Encrypt_Cancelled_Throws()
        {
            CreatePlainFile(100_000);

            using (var cts = new CancellationTokenSource())
            {
                cts.Cancel();

                await Assert.ThrowsAnyAsync<OperationCanceledException>(
                    () => _fileEncryption.EncryptFileAsync(_plainPath, _encryptedPath, _password, cancellationToken: cts.Token));
            }
        }

        [Fact]
        public void InvalidArguments_Throw()
        {
            CreatePlainFile(0);

            Assert.Throws<ArgumentException>(() => _fileEncryption.EncryptFile(_plainPath, _encryptedPath, _password));
            Assert.Throws<ArgumentException>(() => _fileEncryption.EncryptFile(_plainPath, _encryptedPath, " "));
            Assert.Throws<FileNotFoundException>(() => _fileEncryption.EncryptFile(TempFilePath(), _encryptedPath, _password));
            Assert.Throws<ArgumentNullException>(() => new PasswordBasedFileEncryption(null));
            Assert.Throws<ArgumentException>(() => new PasswordBasedFileEncryption(Pbkdf2Configuration.Default, 0));
        }
    }
}
