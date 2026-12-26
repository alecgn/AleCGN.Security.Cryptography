using AleCGN.Security.Cryptography.Encoders.Extensions;
using AleCGN.Security.Cryptography.Helpers;
using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.Encoders
{
    /// <summary>
    /// File support shared by the encoders of the library.
    /// </summary>
    public abstract class EncoderBase : IEncoder, IFileEncoder
    {
        // Common multiple of the groups that the encodings convert independently (Base64: 3 bytes, Base32: 5 bytes),
        // so that the encoded blocks can be concatenated and only the last one is padded.
        private const int _encodingGroupSize = 15;

        // Same for decoding (hexadecimal: 2 characters, Base64: 4, Base32: 8).
        private const int _decodingGroupSize = 8;

        private const char _paddingChar = '=';

        // The block processing relies on the group sizes above, so it is not open to other encodings.
        internal EncoderBase() { }

        internal abstract string InvalidStringMessage { get; }

        public abstract string Encode(byte[] data);

        public abstract string Encode(string text);

        public abstract byte[] Decode(string encodedData);

        public void EncodeFile(string inputFilePath, string outputFilePath, int bufferSizeInKB = 64, IProgress<int> progress = null)
            => EncodeFileInternalAsync(inputFilePath, outputFilePath, bufferSizeInKB, progress, CancellationToken.None, runSynchronously: true)
                .GetAwaiter().GetResult();

        public void DecodeFile(string inputFilePath, string outputFilePath, int bufferSizeInKB = 64, IProgress<int> progress = null)
            => DecodeFileInternalAsync(inputFilePath, outputFilePath, bufferSizeInKB, progress, CancellationToken.None, runSynchronously: true)
                .GetAwaiter().GetResult();

        public Task EncodeFileAsync(
            string inputFilePath,
            string outputFilePath,
            int bufferSizeInKB = 64,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default)
            => EncodeFileInternalAsync(inputFilePath, outputFilePath, bufferSizeInKB, progress, cancellationToken, runSynchronously: false);

        public Task DecodeFileAsync(
            string inputFilePath,
            string outputFilePath,
            int bufferSizeInKB = 64,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default)
            => DecodeFileInternalAsync(inputFilePath, outputFilePath, bufferSizeInKB, progress, cancellationToken, runSynchronously: false);

        /// <summary>
        /// Decodes one of the blocks of a file. Constructs that are only valid at the end or at the beginning
        /// of the encoded text must be rejected in the other blocks.
        /// </summary>
        internal virtual byte[] DecodeBlock(string block, bool isFirstBlock, bool isLastBlock)
        {
            if (!isLastBlock && block[block.Length - 1] == _paddingChar)
            {
                throw CreateInvalidStringException(nameof(block));
            }

            return Decode(block);
        }

        internal ArgumentException CreateInvalidStringException(string paramName)
            => CreateFormattedArgumentException(InvalidStringMessage, paramName);

        #region Private methods

        private async Task EncodeFileInternalAsync(
            string inputFilePath,
            string outputFilePath,
            int bufferSizeInKB,
            IProgress<int> progress,
            CancellationToken cancellationToken,
            bool runSynchronously)
        {
            var bufferSize = FileStreamHelper.GetSizeInBytes(bufferSizeInKB, nameof(bufferSizeInKB));
            var buffer = new byte[bufferSize - (bufferSize % _encodingGroupSize)];

            using (var inputStream = FileStreamHelper.OpenInputFile(inputFilePath, bufferSize, runSynchronously, nameof(inputFilePath)))
            using (var outputStream = FileStreamHelper.CreateOutputFile(outputFilePath, bufferSize, runSynchronously))
            {
                var percentageDone = 0;

                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    // Incomplete blocks are only valid at the end of the file.
                    var bytesRead = await FileStreamHelper.ReadExactlyAsync(
                        inputStream, buffer, buffer.Length, cancellationToken, runSynchronously).ConfigureAwait(false);

                    if (bytesRead == 0)
                    {
                        break;
                    }

                    var block = buffer;

                    if (bytesRead < buffer.Length)
                    {
                        block = new byte[bytesRead];

                        Array.Copy(buffer, block, bytesRead);
                    }

                    // UTF-8 without byte order mark; the encoded characters are all ASCII.
                    await FileStreamHelper.WriteAsync(
                        outputStream, Encode(block).ToUTF8Bytes(), cancellationToken, runSynchronously).ConfigureAwait(false);

                    FileStreamHelper.ReportProgress(
                        inputStream.Length, inputStream.Length - inputStream.Position, ref percentageDone, progress);
                }
            }
        }

        private async Task DecodeFileInternalAsync(
            string inputFilePath,
            string outputFilePath,
            int bufferSizeInKB,
            IProgress<int> progress,
            CancellationToken cancellationToken,
            bool runSynchronously)
        {
            var bufferSize = FileStreamHelper.GetSizeInBytes(bufferSizeInKB, nameof(bufferSizeInKB));
            var buffer = new char[bufferSize];
            var block = new char[bufferSize - (bufferSize % _decodingGroupSize)];
            var blockLength = 0;
            var isFirstBlock = true;
            var percentageDone = 0;

            using (var inputStream = FileStreamHelper.OpenInputFile(inputFilePath, bufferSize, runSynchronously, nameof(inputFilePath)))
            using (var reader = new StreamReader(inputStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize))
            using (var outputStream = FileStreamHelper.CreateOutputFile(outputFilePath, bufferSize, runSynchronously))
            {
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    var charsRead = runSynchronously
                        ? reader.Read(buffer, 0, buffer.Length)
                        : await reader.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false);

                    if (charsRead == 0)
                    {
                        break;
                    }

                    for (var index = 0; index < charsRead; index++)
                    {
                        if (IsIgnored(buffer[index]))
                        {
                            continue;
                        }

                        // A full block is only decoded when there is more content, so the last one is always known.
                        if (blockLength == block.Length)
                        {
                            await FileStreamHelper.WriteAsync(
                                outputStream,
                                DecodeBlock(new string(block), isFirstBlock, isLastBlock: false),
                                cancellationToken,
                                runSynchronously).ConfigureAwait(false);

                            blockLength = 0;
                            isFirstBlock = false;
                        }

                        block[blockLength] = buffer[index];
                        blockLength++;
                    }

                    FileStreamHelper.ReportProgress(
                        inputStream.Length, inputStream.Length - inputStream.Position, ref percentageDone, progress);
                }

                if (blockLength == 0)
                {
                    throw CreateInvalidStringException(nameof(inputFilePath));
                }

                await FileStreamHelper.WriteAsync(
                    outputStream,
                    DecodeBlock(new string(block, 0, blockLength), isFirstBlock, isLastBlock: true),
                    cancellationToken,
                    runSynchronously).ConfigureAwait(false);
            }
        }

        private static bool IsIgnored(char value)
            => value == '\n' || value == '\r' || value == ' ' || value == '\t';

        #endregion Private methods
    }
}
