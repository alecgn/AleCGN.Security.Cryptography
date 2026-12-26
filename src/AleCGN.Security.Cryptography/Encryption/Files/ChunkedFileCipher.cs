using AleCGN.Security.Cryptography.Helpers;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography.Encryption.Files
{
    /// <summary>
    /// Chunked stream format shared by the file encryption classes, independent of the AEAD cipher in use.
    /// Stream layout: magic (4) | version (1) | file id (8) | chunk size (4, little-endian) | chunks.
    /// Each chunk: payload size (4, little-endian) | self-describing AEAD payload.
    /// Associated data of each chunk: file id (8) | chunk index (4, little-endian) | last chunk flag (1) | bound header.
    /// </summary>
    internal static class ChunkedFileCipher
    {
        internal const int DefaultChunkSizeInKB = 1024;

        private static readonly byte[] _magicBytes = { 0x41, 0x43, 0x46, 0x45 }; // "ACFE"
        private static readonly byte[] _emptyHeader = new byte[0];
        private const byte _formatVersion = 2; // v2: chunks are self-describing AEAD envelopes (see PayloadFormat)
        private const int _fileIdSize = 8;
        private const int _headerSize = 4 + 1 + _fileIdSize + 4;
        private const int _chunkPrefixSize = 4;
        private const int _associatedDataSize = _fileIdSize + 4 + 1;
        private const long _maximumChunkOverhead = 128;
        private const byte _lastChunkFlag = 1;

        /// <param name="inputStream">The content to be encrypted, positioned at its beginning.</param>
        /// <param name="outputStream">The stream that receives the encrypted content.</param>
        /// <param name="chunkSize">The size of the chunks, in bytes.</param>
        /// <param name="encryptChunk">Encrypts a chunk, given its data and associated data.</param>
        /// <param name="boundHeader">Optional bytes, stored by the caller, to be authenticated by every chunk.</param>
        /// <param name="progress">Receives the percentage done.</param>
        /// <param name="cancellationToken">Observed between chunks.</param>
        /// <param name="runSynchronously">Whether to use synchronous I/O, completing before returning.</param>
        internal static async Task EncryptAsync(
            Stream inputStream,
            Stream outputStream,
            int chunkSize,
            Func<byte[], byte[], byte[]> encryptChunk,
            byte[] boundHeader,
            IProgress<int> progress,
            CancellationToken cancellationToken,
            bool runSynchronously)
        {
            var fileId = CryptographyHelper.GenerateSecureRandomBytes(_fileIdSize);
            var buffer = new byte[chunkSize];

            WriteHeader(outputStream, fileId, chunkSize);

            var total = inputStream.Length;
            var remaining = total;
            var chunkIndex = 0;
            var percentageDone = 0;

            while (remaining > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var bytesRead = runSynchronously
                    ? inputStream.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining))
                    : await inputStream.ReadAsync(buffer, 0, (int)Math.Min(buffer.Length, remaining), cancellationToken).ConfigureAwait(false);

                if (bytesRead == 0)
                {
                    break;
                }

                remaining -= bytesRead;

                var chunk = new byte[bytesRead];

                Array.Copy(buffer, 0, chunk, 0, bytesRead);

                var associatedData = BuildChunkAssociatedData(fileId, chunkIndex, isLastChunk: remaining == 0, boundHeader ?? _emptyHeader);
                var encryptedChunk = encryptChunk(chunk, associatedData);
                var chunkPrefix = ToLittleEndianBytes(encryptedChunk.Length);

                await FileStreamHelper.WriteAsync(outputStream, chunkPrefix, cancellationToken, runSynchronously).ConfigureAwait(false);
                await FileStreamHelper.WriteAsync(outputStream, encryptedChunk, cancellationToken, runSynchronously).ConfigureAwait(false);

                chunkIndex++;

                FileStreamHelper.ReportProgress(total, remaining, ref percentageDone, progress);
            }
        }

        /// <param name="inputStream">The encrypted content, positioned at the beginning of the chunked stream.</param>
        /// <param name="outputStream">The stream that receives the decrypted content.</param>
        /// <param name="decryptChunk">Decrypts a chunk, given its payload and associated data.</param>
        /// <param name="boundHeader">The same bytes provided for encryption.</param>
        /// <param name="progress">Receives the percentage done.</param>
        /// <param name="cancellationToken">Observed between chunks.</param>
        /// <param name="runSynchronously">Whether to use synchronous I/O, completing before returning.</param>
        internal static async Task DecryptAsync(
            Stream inputStream,
            Stream outputStream,
            Func<byte[], byte[], byte[]> decryptChunk,
            byte[] boundHeader,
            IProgress<int> progress,
            CancellationToken cancellationToken,
            bool runSynchronously)
        {
            var (fileId, originalChunkSize) = await ReadAndValidateHeaderAsync(inputStream, cancellationToken, runSynchronously).ConfigureAwait(false);

            var total = inputStream.Length;
            var chunkIndex = 0;
            var percentageDone = 0;
            var lastChunkProcessed = false;

            while (inputStream.Position < inputStream.Length)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var encryptedChunk = await ReadChunkAsync(inputStream, originalChunkSize, cancellationToken, runSynchronously).ConfigureAwait(false);
                var isLastChunk = inputStream.Position >= inputStream.Length;
                var associatedData = BuildChunkAssociatedData(fileId, chunkIndex, isLastChunk, boundHeader ?? _emptyHeader);

                // Throws on tag mismatch (tampering, reordering or truncation).
                var decryptedChunk = decryptChunk(encryptedChunk, associatedData);

                await FileStreamHelper.WriteAsync(outputStream, decryptedChunk, cancellationToken, runSynchronously).ConfigureAwait(false);

                chunkIndex++;
                lastChunkProcessed = isLastChunk;

                FileStreamHelper.ReportProgress(total, total - inputStream.Position, ref percentageDone, progress);
            }

            if (!lastChunkProcessed)
            {
                throw PayloadFormat.CreateInvalidPayloadException(nameof(inputStream));
            }
        }

        internal static byte[] ToLittleEndianBytes(int value)
            => new[]
            {
                (byte)(value & 0xFF),
                (byte)((value >> 8) & 0xFF),
                (byte)((value >> 16) & 0xFF),
                (byte)((value >> 24) & 0xFF)
            };

        internal static int FromLittleEndianBytes(byte[] bytes, int offset = 0)
            => bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24);

        private static void WriteHeader(Stream outputStream, byte[] fileId, int chunkSize)
        {
            outputStream.Write(_magicBytes, 0, _magicBytes.Length);
            outputStream.WriteByte(_formatVersion);
            outputStream.Write(fileId, 0, fileId.Length);

            var chunkSizeBytes = ToLittleEndianBytes(chunkSize);

            outputStream.Write(chunkSizeBytes, 0, chunkSizeBytes.Length);
        }

        private static async Task<(byte[] FileId, int OriginalChunkSize)> ReadAndValidateHeaderAsync(
            Stream inputStream, CancellationToken cancellationToken, bool runSynchronously)
        {
            var header = new byte[_headerSize];

            if (await FileStreamHelper.ReadExactlyAsync(inputStream, header, _headerSize, cancellationToken, runSynchronously)
                .ConfigureAwait(false) != _headerSize)
            {
                throw PayloadFormat.CreateInvalidPayloadException(nameof(inputStream));
            }

            for (var index = 0; index < _magicBytes.Length; index++)
            {
                if (header[index] != _magicBytes[index])
                {
                    throw PayloadFormat.CreateInvalidPayloadException(nameof(inputStream));
                }
            }

            if (header[_magicBytes.Length] != _formatVersion)
            {
                throw PayloadFormat.CreateInvalidPayloadException(nameof(inputStream));
            }

            var fileId = new byte[_fileIdSize];

            Array.Copy(header, _magicBytes.Length + 1, fileId, 0, _fileIdSize);

            var originalChunkSize = FromLittleEndianBytes(header, _magicBytes.Length + 1 + _fileIdSize);

            if (originalChunkSize <= 0)
            {
                throw PayloadFormat.CreateInvalidPayloadException(nameof(inputStream));
            }

            return (fileId, originalChunkSize);
        }

        private static async Task<byte[]> ReadChunkAsync(
            Stream inputStream, int originalChunkSize, CancellationToken cancellationToken, bool runSynchronously)
        {
            var chunkPrefix = new byte[_chunkPrefixSize];

            if (await FileStreamHelper.ReadExactlyAsync(inputStream, chunkPrefix, _chunkPrefixSize, cancellationToken, runSynchronously)
                .ConfigureAwait(false) != _chunkPrefixSize)
            {
                throw PayloadFormat.CreateInvalidPayloadException(nameof(inputStream));
            }

            var chunkLength = FromLittleEndianBytes(chunkPrefix);

            // An encrypted chunk is never larger than the original chunk size plus the AEAD
            // envelope overhead (header/field prefixes + nonce + tag, plus the padding in AES-CBC: up to 83 bytes).
            if (chunkLength <= 0 || chunkLength > originalChunkSize + _maximumChunkOverhead || inputStream.Position + chunkLength > inputStream.Length)
            {
                throw PayloadFormat.CreateInvalidPayloadException(nameof(inputStream));
            }

            var encryptedChunk = new byte[chunkLength];

            if (await FileStreamHelper.ReadExactlyAsync(inputStream, encryptedChunk, chunkLength, cancellationToken, runSynchronously)
                .ConfigureAwait(false) != chunkLength)
            {
                throw PayloadFormat.CreateInvalidPayloadException(nameof(inputStream));
            }

            return encryptedChunk;
        }

        private static byte[] BuildChunkAssociatedData(byte[] fileId, int chunkIndex, bool isLastChunk, byte[] boundHeader)
        {
            var associatedData = new byte[_associatedDataSize + boundHeader.Length];

            Array.Copy(fileId, 0, associatedData, 0, _fileIdSize);
            Array.Copy(ToLittleEndianBytes(chunkIndex), 0, associatedData, _fileIdSize, 4);

            associatedData[_fileIdSize + 4] = isLastChunk ? _lastChunkFlag : (byte)0;

            Array.Copy(boundHeader, 0, associatedData, _associatedDataSize, boundHeader.Length);

            return associatedData;
        }
    }
}
