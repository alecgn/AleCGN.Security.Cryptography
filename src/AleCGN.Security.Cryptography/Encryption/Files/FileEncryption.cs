using AleCGN.Security.Cryptography.Encryption.Algorithms.Aes;
using AleCGN.Security.Cryptography.Encryption.Algorithms.ChaCha20;
using AleCGN.Security.Cryptography.Helpers;
using System;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography.Encryption.Files
{
    /// <summary>
    /// Streaming file encryption on top of AES-GCM, (X)ChaCha20-Poly1305 or authenticated AES-CBC: the file is
    /// processed in chunks, so files of any size are encrypted with constant memory usage. Each chunk is individually
    /// authenticated, and its index and a final-chunk flag are bound as associated data, so reordering,
    /// truncating or removing chunks makes decryption fail.
    /// File layout: magic (4) | version (1) | file id (8) | chunk size (4, little-endian) | chunks.
    /// Each chunk: payload size (4, little-endian) | self-describing AEAD payload (names its algorithm).
    /// To encrypt files with a password, use <see cref="PasswordBasedFileEncryption"/>;
    /// with RSA, ML-KEM, X-Wing or Windows DPAPI, use <see cref="EnvelopeFileEncryption"/>.
    /// </summary>
    public class FileEncryption : IFileEncryption
    {
        private readonly Func<byte[], byte[], byte[]> _encryptChunk;
        private readonly Func<byte[], byte[], byte[]> _decryptChunk;
        private readonly int _chunkSize;

        public FileEncryption(IAesGcmBase cipher) : this(cipher, ChunkedFileCipher.DefaultChunkSizeInKB) { }

        public FileEncryption(IAesGcmBase cipher, int chunkSizeInKB)
        {
            if (cipher is null)
            {
                throw new ArgumentNullException(nameof(cipher));
            }

            _chunkSize = FileStreamHelper.GetSizeInBytes(chunkSizeInKB, nameof(chunkSizeInKB));
            _encryptChunk = cipher.EncryptData;
            _decryptChunk = cipher.DecryptData;
        }

        public FileEncryption(IChaCha20Poly1305 cipher) : this(cipher, ChunkedFileCipher.DefaultChunkSizeInKB) { }

        public FileEncryption(IChaCha20Poly1305 cipher, int chunkSizeInKB)
        {
            if (cipher is null)
            {
                throw new ArgumentNullException(nameof(cipher));
            }

            _chunkSize = FileStreamHelper.GetSizeInBytes(chunkSizeInKB, nameof(chunkSizeInKB));
            _encryptChunk = cipher.EncryptData;
            _decryptChunk = cipher.DecryptData;
        }

        public FileEncryption(IXChaCha20Poly1305 cipher) : this(cipher, ChunkedFileCipher.DefaultChunkSizeInKB) { }

        public FileEncryption(IXChaCha20Poly1305 cipher, int chunkSizeInKB)
        {
            if (cipher is null)
            {
                throw new ArgumentNullException(nameof(cipher));
            }

            _chunkSize = FileStreamHelper.GetSizeInBytes(chunkSizeInKB, nameof(chunkSizeInKB));
            _encryptChunk = cipher.EncryptData;
            _decryptChunk = cipher.DecryptData;
        }

        public FileEncryption(IAesCbcBase cipher) : this(cipher, ChunkedFileCipher.DefaultChunkSizeInKB) { }

        public FileEncryption(IAesCbcBase cipher, int chunkSizeInKB)
        {
            if (cipher is null)
            {
                throw new ArgumentNullException(nameof(cipher));
            }

            _chunkSize = FileStreamHelper.GetSizeInBytes(chunkSizeInKB, nameof(chunkSizeInKB));
            _encryptChunk = cipher.EncryptData;
            _decryptChunk = cipher.DecryptData;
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
            using (var outputStream = FileStreamHelper.CreateOutputFile(outputFilePath, _chunkSize, runSynchronously))
            {
                await ChunkedFileCipher.EncryptAsync(
                    inputStream, outputStream, _chunkSize, _encryptChunk, null, progress, cancellationToken, runSynchronously)
                    .ConfigureAwait(false);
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
            using (var outputStream = FileStreamHelper.CreateOutputFile(outputFilePath, _chunkSize, runSynchronously))
            {
                await ChunkedFileCipher.DecryptAsync(
                    inputStream, outputStream, _decryptChunk, null, progress, cancellationToken, runSynchronously)
                    .ConfigureAwait(false);
            }
        }

        #endregion Private methods
    }
}
