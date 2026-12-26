using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Signatures;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Xunit;
using static AleCGN.Security.Cryptography.Tests.TestUtils;

namespace AleCGN.Security.Cryptography.Tests.Asymmetric
{
    public class FileSignatureTests : IDisposable
    {
        private static readonly Base64Encoder _encoder = new Base64Encoder();
        private static readonly AsymmetricKeyPair _rsaKeyPair = new RsaKeyPairHelper().GenerateKeyPair();
        private static readonly AsymmetricKeyPair _ecdsaKeyPair = new EcdsaKeyPairHelper().GenerateKeyPair();

        private readonly byte[] _content = Enumerable.Range(0, 5_000).Select(value => (byte)value).ToArray();
        private readonly string _filePath;

        public FileSignatureTests()
        {
            _filePath = CreateTempFile(_content);
        }

        public void Dispose() => DeleteFiles(_filePath);

        private static IDigitalSigner CreateSigner(string algorithm, HashAlgorithmKind hashAlgorithmKind = HashAlgorithmKind.SHA256)
            => algorithm == "rsa"
                ? (IDigitalSigner)new RsaPssSigner(_encoder, _rsaKeyPair.PrivateKeyPem, _rsaKeyPair.PublicKeyPem, hashAlgorithmKind)
                : new EcdsaSigner(_encoder, _ecdsaKeyPair.PrivateKeyPem, _ecdsaKeyPair.PublicKeyPem, hashAlgorithmKind);

        // The 1 KB buffer forces several reads of the 5,000-byte file
        [Theory]
        [InlineData("rsa", HashAlgorithmKind.SHA256)]
        [InlineData("rsa", HashAlgorithmKind.SHA512)]
        [InlineData("ecdsa", HashAlgorithmKind.SHA256)]
        [InlineData("ecdsa", HashAlgorithmKind.SHA384)]
        public async Task FileAndDataSignatures_AreInterchangeable(string algorithm, HashAlgorithmKind hashAlgorithmKind)
        {
            var signer = CreateSigner(algorithm, hashAlgorithmKind);

            Assert.True(signer.VerifySignature(_content, signer.SignFile(_filePath, bufferSizeInKB: 1)));
            Assert.True(signer.VerifySignature(_content, await signer.SignFileAsync(_filePath, bufferSizeInKB: 1)));
            Assert.True(signer.VerifyFileSignature(_filePath, signer.SignData(_content), bufferSizeInKB: 1));
            Assert.True(await signer.VerifyFileSignatureAsync(_filePath, signer.SignData(_content), bufferSizeInKB: 1));
        }

        [Theory]
        [InlineData("rsa")]
        [InlineData("ecdsa")]
        public async Task Verify_ModifiedFileOrSignature_ReturnsFalse(string algorithm)
        {
            var signer = CreateSigner(algorithm);
            var signature = signer.SignFile(_filePath);

            Assert.False(signer.VerifyFileSignature(_filePath, Utf8("garbage signature")));
            Assert.False(CreateSigner(algorithm, HashAlgorithmKind.SHA384).VerifyFileSignature(_filePath, signature));

            _content[4_999] ^= 0x01;
            File.WriteAllBytes(_filePath, _content);

            Assert.False(signer.VerifyFileSignature(_filePath, signature, bufferSizeInKB: 1));
            Assert.False(await signer.VerifyFileSignatureAsync(_filePath, signature, bufferSizeInKB: 1));
        }

        [Fact]
        public async Task SignFileAsync_ReportsProgress()
        {
            var progress = new SynchronousProgress();

            await CreateSigner("ecdsa").SignFileAsync(_filePath, bufferSizeInKB: 1, progress: progress);

            Assert.Equal(new[] { 20, 40, 61, 81, 100 }, progress.Values);
        }

        [Fact]
        public async Task SignFileAsync_Cancelled_Throws()
        {
            using (var cts = new CancellationTokenSource())
            {
                cts.Cancel();

                await Assert.ThrowsAnyAsync<OperationCanceledException>(
                    () => CreateSigner("ecdsa").SignFileAsync(_filePath, cancellationToken: cts.Token));
            }
        }

        [Fact]
        public void InvalidArguments_Throw()
        {
            var signer = CreateSigner("ecdsa");
            var signature = signer.SignFile(_filePath);

            Assert.Throws<FileNotFoundException>(() => signer.SignFile(TempFilePath()));
            Assert.Throws<ArgumentException>(() => signer.SignFile(_filePath, bufferSizeInKB: 0));
            Assert.Throws<ArgumentException>(() => signer.VerifyFileSignature(_filePath, null));
            Assert.Throws<CryptographicException>(() => new EcdsaSigner(_encoder).SignFile(_filePath));
            Assert.Throws<CryptographicException>(() => new EcdsaSigner(_encoder).VerifyFileSignature(_filePath, signature));

            File.WriteAllBytes(_filePath, new byte[0]);

            Assert.Throws<ArgumentException>(() => signer.SignFile(_filePath));
        }

        private class SynchronousProgress : IProgress<int>
        {
            public List<int> Values { get; } = new List<int>();

            public void Report(int value) => Values.Add(value);
        }
    }
}
