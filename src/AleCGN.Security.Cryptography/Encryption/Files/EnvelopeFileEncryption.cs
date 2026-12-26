using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Aes;
using AleCGN.Security.Cryptography.Helpers;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography.Encryption.Files
{
    /// <summary>
    /// Hybrid (envelope) file encryption, for algorithms that cannot process large contents by themselves, such as
    /// RSA-OAEP (<see cref="Algorithms.Rsa.RsaOaepEncryption"/>), KEMs (<see cref="Algorithms.Kem.KemEncryption"/>) and Windows DPAPI
    /// (<see cref="WindowsSelfManaged.DataProtection"/>): each file is encrypted in AES-256-GCM chunks with its own
    /// random key, and only that key is encrypted by the provided algorithm. Files of any size are processed
    /// with constant memory usage.
    /// File layout: magic (4) | version (1) | protected key size (4, little-endian) | protected key |
    /// chunked stream (same format as <see cref="FileEncryption"/>).
    /// Everything before the chunked stream is bound as associated data to every chunk.
    /// </summary>
    public class EnvelopeFileEncryption : IFileEncryption
    {
        private static readonly byte[] _magicBytes = { 0x41, 0x43, 0x4B, 0x45 }; // "ACKE"
        private const byte _formatVersion = 1;
        private const int _keySize = 32;
        private const int _fixedHeaderSize = 4 + 1 + 4;

        // Far above any RSA or DPAPI output; prevents huge allocations caused by corrupted files.
        private const int _maximumProtectedKeySize = 64 * 1024;

        // Only required by the constructor of the cipher; no string is encoded here.
        private static readonly IEncoder _encoder = new Base64Encoder();

        private readonly IEncryptionOperations _keyProtector;
        private readonly int _chunkSize;

        /// <param name="keyProtector">The algorithm that encrypts the random key of each file.</param>
        public EnvelopeFileEncryption(IEncryptionOperations keyProtector)
            : this(keyProtector, ChunkedFileCipher.DefaultChunkSizeInKB) { }

        /// <param name="keyProtector">The algorithm that encrypts the random key of each file.</param>
        /// <param name="chunkSizeInKB">Size of the chunks used for encryption.</param>
        public EnvelopeFileEncryption(IEncryptionOperations keyProtector, int chunkSizeInKB)
        {
            if (keyProtector is null)
            {
                throw new ArgumentNullException(nameof(keyProtector));
            }

            _chunkSize = FileStreamHelper.GetSizeInBytes(chunkSizeInKB, nameof(chunkSizeInKB));
            _keyProtector = keyProtector;
        }

        public void EncryptFile(string inputFilePath, string outputFilePath, IProgress<int> progress = null)
            => EncryptFileInternalAsync(inputFilePath, outputFilePath, progress, CancellationToken.None, runSynchronously: true)
                .GetAwaiter().GetResult();

        public void DecryptFile(string inputFilePath, string outputFilePath, IProgress<int> progress = null)
            => DecryptFileInternalAsync(inputFilePath, outputFilePath, progress, CancellationToken.None, runSynchronously: true)
                .GetAwaiter().GetResult();

        public Task EncryptFileAsync(
            string inputFilePath,
            string outputFilePath,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default)
            => EncryptFileInternalAsync(inputFilePath, outputFilePath, progress, cancellationToken, runSynchronously: false);

        public Task DecryptFileAsync(
            string inputFilePath,
            string outputFilePath,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default)
            => DecryptFileInternalAsync(inputFilePath, outputFilePath, progress, cancellationToken, runSynchronously: false);

        #region Private methods

        private async Task EncryptFileInternalAsync(
            string inputFilePath,
            string outputFilePath,
            IProgress<int> progress,
            CancellationToken cancellationToken,
            bool runSynchronously)
        {
            using (var inputStream = FileStreamHelper.OpenInputFile(inputFilePath, _chunkSize, runSynchronously, nameof(inputFilePath)))
            {
                var key = CryptographyHelper.GenerateSecureRandomBytes(_keySize);

                try
                {
                    var protectedKey = runSynchronously
                        ? _keyProtector.EncryptData(key)
                        : await _keyProtector.EncryptDataAsync(key, cancellationToken).ConfigureAwait(false);
                    var header = BuildHeader(protectedKey);

                    using (var cipher = new AesGcm256(_encoder, key))
                    using (var outputStream = FileStreamHelper.CreateOutputFile(outputFilePath, _chunkSize, runSynchronously))
                    {
                        await FileStreamHelper.WriteAsync(outputStream, header, cancellationToken, runSynchronously).ConfigureAwait(false);

                        await ChunkedFileCipher.EncryptAsync(
                            inputStream, outputStream, _chunkSize, cipher.EncryptData, header, progress, cancellationToken, runSynchronously)
                            .ConfigureAwait(false);
                    }
                }
                finally
                {
                    Array.Clear(key, 0, key.Length);
                }
            }
        }

        private async Task DecryptFileInternalAsync(
            string inputFilePath,
            string outputFilePath,
            IProgress<int> progress,
            CancellationToken cancellationToken,
            bool runSynchronously)
        {
            using (var inputStream = FileStreamHelper.OpenInputFile(inputFilePath, _chunkSize, runSynchronously, nameof(inputFilePath)))
            {
                var protectedKey = await ReadProtectedKeyAsync(
                    inputStream, nameof(inputFilePath), cancellationToken, runSynchronously).ConfigureAwait(false);
                var key = runSynchronously
                    ? _keyProtector.DecryptData(protectedKey)
                    : await _keyProtector.DecryptDataAsync(protectedKey, cancellationToken).ConfigureAwait(false);

                try
                {
                    if (key.Length != _keySize)
                    {
                        throw PayloadFormat.CreateInvalidPayloadException(nameof(inputFilePath));
                    }

                    using (var cipher = new AesGcm256(_encoder, key))
                    using (var outputStream = FileStreamHelper.CreateOutputFile(outputFilePath, _chunkSize, runSynchronously))
                    {
                        await ChunkedFileCipher.DecryptAsync(
                            inputStream, outputStream, cipher.DecryptData, BuildHeader(protectedKey), progress, cancellationToken, runSynchronously)
                            .ConfigureAwait(false);
                    }
                }
                finally
                {
                    Array.Clear(key, 0, key.Length);
                }
            }
        }

        private static byte[] BuildHeader(byte[] protectedKey)
        {
            var header = new byte[_fixedHeaderSize + protectedKey.Length];

            Array.Copy(_magicBytes, header, _magicBytes.Length);

            header[_magicBytes.Length] = _formatVersion;

            Array.Copy(ChunkedFileCipher.ToLittleEndianBytes(protectedKey.Length), 0, header, _magicBytes.Length + 1, 4);
            Array.Copy(protectedKey, 0, header, _fixedHeaderSize, protectedKey.Length);

            return header;
        }

        private static async Task<byte[]> ReadProtectedKeyAsync(
            Stream inputStream, string paramName, CancellationToken cancellationToken, bool runSynchronously)
        {
            var header = new byte[_fixedHeaderSize];

            if (await FileStreamHelper.ReadExactlyAsync(inputStream, header, header.Length, cancellationToken, runSynchronously)
                .ConfigureAwait(false) != header.Length)
            {
                throw PayloadFormat.CreateInvalidPayloadException(paramName);
            }

            for (var index = 0; index < _magicBytes.Length; index++)
            {
                if (header[index] != _magicBytes[index])
                {
                    throw PayloadFormat.CreateInvalidPayloadException(paramName);
                }
            }

            var protectedKeySize = ChunkedFileCipher.FromLittleEndianBytes(header, _magicBytes.Length + 1);

            if (header[_magicBytes.Length] != _formatVersion || protectedKeySize <= 0 || protectedKeySize > _maximumProtectedKeySize)
            {
                throw PayloadFormat.CreateInvalidPayloadException(paramName);
            }

            var protectedKey = new byte[protectedKeySize];

            if (await FileStreamHelper.ReadExactlyAsync(inputStream, protectedKey, protectedKeySize, cancellationToken, runSynchronously)
                .ConfigureAwait(false) != protectedKeySize)
            {
                throw PayloadFormat.CreateInvalidPayloadException(paramName);
            }

            return protectedKey;
        }

        #endregion Private methods
    }
}
