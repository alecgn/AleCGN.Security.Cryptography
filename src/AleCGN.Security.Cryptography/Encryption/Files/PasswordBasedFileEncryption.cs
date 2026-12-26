using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encoders.Extensions;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Aes;
using AleCGN.Security.Cryptography.Encryption.PasswordBased;
using AleCGN.Security.Cryptography.Helpers;
using AleCGN.Security.Cryptography.KeyDerivation;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography.Encryption.Files
{
    /// <summary>
    /// Streaming password-based file encryption: PBKDF2 derives a 256-bit key and the file is encrypted in
    /// AES-256-GCM chunks, so files of any size are processed with constant memory usage.
    /// File layout: magic (4) | version (1) | PRF (1) | iterations (4, little-endian) |
    /// salt size (4, little-endian) | salt | chunked stream (same format as <see cref="FileEncryption"/>).
    /// Everything before the chunked stream is bound as associated data to every chunk. Decryption reads
    /// the parameters from the file, so files encrypted with older configurations remain decryptable.
    /// </summary>
    public class PasswordBasedFileEncryption : IPasswordBasedFileEncryption
    {
        private static readonly byte[] _magicBytes = { 0x41, 0x43, 0x50, 0x45 }; // "ACPE"
        private const byte _formatVersion = 1;
        private const int _saltSizeOffset = 4 + 1 + PasswordBasedEncryption.KdfFieldSize;
        private const int _fixedHeaderSize = _saltSizeOffset + 4;

        // Only required by the constructors of the primitives; no string is encoded here.
        private static readonly IEncoder _encoder = new Base64Encoder();

        private readonly Pbkdf2Configuration _configuration;
        private readonly int _chunkSize;

        public PasswordBasedFileEncryption() : this(Pbkdf2Configuration.Default) { }

        public PasswordBasedFileEncryption(Pbkdf2Configuration configuration)
            : this(configuration, ChunkedFileCipher.DefaultChunkSizeInKB) { }

        /// <param name="configuration">PBKDF2 parameters used for encryption; the derived key size is always 32 bytes.</param>
        /// <param name="chunkSizeInKB">Size of the chunks used for encryption.</param>
        public PasswordBasedFileEncryption(Pbkdf2Configuration configuration, int chunkSizeInKB)
        {
            if (configuration is null)
            {
                throw new ArgumentNullException(nameof(configuration));
            }

            _chunkSize = FileStreamHelper.GetSizeInBytes(chunkSizeInKB, nameof(chunkSizeInKB));
            _configuration = configuration;
        }

        public void EncryptFile(string inputFilePath, string outputFilePath, string password, IProgress<int> progress = null)
            => EncryptFileInternalAsync(inputFilePath, outputFilePath, password, progress, CancellationToken.None, runSynchronously: true)
                .GetAwaiter().GetResult();

        public void DecryptFile(string inputFilePath, string outputFilePath, string password, IProgress<int> progress = null)
            => DecryptFileInternalAsync(inputFilePath, outputFilePath, password, progress, CancellationToken.None, runSynchronously: true)
                .GetAwaiter().GetResult();

        public Task EncryptFileAsync(
            string inputFilePath,
            string outputFilePath,
            string password,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default)
            => EncryptFileInternalAsync(inputFilePath, outputFilePath, password, progress, cancellationToken, runSynchronously: false);

        public Task DecryptFileAsync(
            string inputFilePath,
            string outputFilePath,
            string password,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default)
            => DecryptFileInternalAsync(inputFilePath, outputFilePath, password, progress, cancellationToken, runSynchronously: false);

        #region Private methods

        private async Task EncryptFileInternalAsync(
            string inputFilePath,
            string outputFilePath,
            string password,
            IProgress<int> progress,
            CancellationToken cancellationToken,
            bool runSynchronously)
        {
            PasswordBasedEncryption.CheckPassword(password);

            using (var inputStream = FileStreamHelper.OpenInputFile(inputFilePath, _chunkSize, runSynchronously, nameof(inputFilePath)))
            {
                var salt = CryptographyHelper.GenerateSecureRandomBytes(_configuration.SaltSize);

                using (var cipher = await CreateCipherAsync(
                    password, _configuration.PseudoRandomFunction, _configuration.Iterations, salt, cancellationToken, runSynchronously)
                    .ConfigureAwait(false))
                using (var outputStream = FileStreamHelper.CreateOutputFile(outputFilePath, _chunkSize, runSynchronously))
                {
                    var header = BuildHeader(_configuration.PseudoRandomFunction, _configuration.Iterations, salt);

                    await FileStreamHelper.WriteAsync(outputStream, header, cancellationToken, runSynchronously).ConfigureAwait(false);

                    await ChunkedFileCipher.EncryptAsync(
                        inputStream, outputStream, _chunkSize, cipher.EncryptData, header, progress, cancellationToken, runSynchronously)
                        .ConfigureAwait(false);
                }
            }
        }

        private async Task DecryptFileInternalAsync(
            string inputFilePath,
            string outputFilePath,
            string password,
            IProgress<int> progress,
            CancellationToken cancellationToken,
            bool runSynchronously)
        {
            PasswordBasedEncryption.CheckPassword(password);

            using (var inputStream = FileStreamHelper.OpenInputFile(inputFilePath, _chunkSize, runSynchronously, nameof(inputFilePath)))
            {
                var (pseudoRandomFunction, iterations, salt) = await ReadHeaderAsync(
                    inputStream, nameof(inputFilePath), cancellationToken, runSynchronously).ConfigureAwait(false);

                using (var cipher = await CreateCipherAsync(
                    password, pseudoRandomFunction, iterations, salt, cancellationToken, runSynchronously).ConfigureAwait(false))
                using (var outputStream = FileStreamHelper.CreateOutputFile(outputFilePath, _chunkSize, runSynchronously))
                {
                    var header = BuildHeader(pseudoRandomFunction, iterations, salt);

                    await ChunkedFileCipher.DecryptAsync(
                        inputStream, outputStream, cipher.DecryptData, header, progress, cancellationToken, runSynchronously)
                        .ConfigureAwait(false);
                }
            }
        }

        private static async Task<AesGcm256> CreateCipherAsync(
            string password,
            Pbkdf2PseudoRandomFunction pseudoRandomFunction,
            int iterations,
            byte[] salt,
            CancellationToken cancellationToken,
            bool runSynchronously)
        {
            // The key derivation is deliberately expensive, so the async API moves it off the calling thread.
            return runSynchronously
                ? CreateCipher(password, pseudoRandomFunction, iterations, salt)
                : await Task.Run(() => CreateCipher(password, pseudoRandomFunction, iterations, salt), cancellationToken).ConfigureAwait(false);
        }

        private static AesGcm256 CreateCipher(
            string password, Pbkdf2PseudoRandomFunction pseudoRandomFunction, int iterations, byte[] salt)
        {
            var pbkdf2 = new Pbkdf2(_encoder, new Pbkdf2Configuration(
                pseudoRandomFunction, iterations, Pbkdf2Configuration.MinimumSaltSize, PasswordBasedEncryption.DerivedKeySize));
            var derivedKey = pbkdf2.DeriveKey(password.ToUTF8Bytes(), salt);

            try
            {
                return new AesGcm256(_encoder, derivedKey);
            }
            finally
            {
                Array.Clear(derivedKey, 0, derivedKey.Length);
            }
        }

        private static byte[] BuildHeader(Pbkdf2PseudoRandomFunction pseudoRandomFunction, int iterations, byte[] salt)
        {
            var header = new byte[_fixedHeaderSize + salt.Length];

            Array.Copy(_magicBytes, header, _magicBytes.Length);

            header[_magicBytes.Length] = _formatVersion;

            Array.Copy(
                PasswordBasedEncryption.BuildKdfField(pseudoRandomFunction, iterations), 0,
                header, _magicBytes.Length + 1, PasswordBasedEncryption.KdfFieldSize);
            Array.Copy(ChunkedFileCipher.ToLittleEndianBytes(salt.Length), 0, header, _saltSizeOffset, 4);
            Array.Copy(salt, 0, header, _fixedHeaderSize, salt.Length);

            return header;
        }

        private static async Task<(Pbkdf2PseudoRandomFunction PseudoRandomFunction, int Iterations, byte[] Salt)> ReadHeaderAsync(
            Stream inputStream, string paramName, CancellationToken cancellationToken, bool runSynchronously)
        {
            var header = new byte[_fixedHeaderSize];

            if (await FileStreamHelper.ReadExactlyAsync(inputStream, header, _fixedHeaderSize, cancellationToken, runSynchronously)
                .ConfigureAwait(false) != _fixedHeaderSize)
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

            if (header[_magicBytes.Length] != _formatVersion)
            {
                throw PayloadFormat.CreateInvalidPayloadException(paramName);
            }

            var kdfField = new byte[PasswordBasedEncryption.KdfFieldSize];

            Array.Copy(header, _magicBytes.Length + 1, kdfField, 0, kdfField.Length);

            var (pseudoRandomFunction, iterations) = PasswordBasedEncryption.ParseKdfField(kdfField, paramName);
            var saltSize = ChunkedFileCipher.FromLittleEndianBytes(header, _saltSizeOffset);

            if (saltSize < Pbkdf2Configuration.MinimumSaltSize || saltSize > inputStream.Length - inputStream.Position)
            {
                throw PayloadFormat.CreateInvalidPayloadException(paramName);
            }

            var salt = new byte[saltSize];

            if (await FileStreamHelper.ReadExactlyAsync(inputStream, salt, saltSize, cancellationToken, runSynchronously)
                .ConfigureAwait(false) != saltSize)
            {
                throw PayloadFormat.CreateInvalidPayloadException(paramName);
            }

            return (pseudoRandomFunction, iterations, salt);
        }

        #endregion Private methods
    }
}
