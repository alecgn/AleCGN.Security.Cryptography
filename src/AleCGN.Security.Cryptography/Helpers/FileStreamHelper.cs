using AleCGN.Security.Cryptography.Constants;
using AleCGN.Security.Cryptography.Resources;
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.Helpers
{
    /// <summary>
    /// File access shared by the operations that process files in blocks.
    /// </summary>
    internal static class FileStreamHelper
    {
        internal static int GetSizeInBytes(int sizeInKB, string paramName)
        {
            if (sizeInKB <= 0 || sizeInKB > int.MaxValue / ConstantValues.BytesPerKilobyte)
            {
                ThrowFormattedArgumentException(LibraryResources.Validation_ArgumentOutOfRange, paramName);
            }

            return sizeInKB * ConstantValues.BytesPerKilobyte;
        }

        /// <summary>
        /// Opens a file that must exist and not be empty.
        /// </summary>
        internal static FileStream OpenInputFile(string inputFilePath, int bufferSize, bool runSynchronously, string paramName)
        {
            if (!File.Exists(inputFilePath))
            {
                throw new FileNotFoundException(LibraryResources.Validation_FileNotFound, inputFilePath);
            }

            var inputStream = new FileStream(
                inputFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize,
                runSynchronously ? FileOptions.SequentialScan : FileOptions.SequentialScan | FileOptions.Asynchronous);

            if (inputStream.Length == 0)
            {
                inputStream.Dispose();
                ThrowFormattedArgumentException(LibraryResources.Validation_ArgumentDataNullOrZeroLength, paramName);
            }

            return inputStream;
        }

        internal static FileStream CreateOutputFile(string outputFilePath, int bufferSize, bool runSynchronously)
            => new FileStream(
                outputFilePath, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize,
                runSynchronously ? FileOptions.None : FileOptions.Asynchronous);

        /// <summary>
        /// Reads until the requested amount or the end of the stream is reached, returning the amount read.
        /// </summary>
        internal static async Task<int> ReadExactlyAsync(
            Stream stream, byte[] buffer, int count, CancellationToken cancellationToken, bool runSynchronously)
        {
            var totalBytesRead = 0;

            while (totalBytesRead < count)
            {
                var bytesRead = runSynchronously
                    ? stream.Read(buffer, totalBytesRead, count - totalBytesRead)
                    : await stream.ReadAsync(buffer, totalBytesRead, count - totalBytesRead, cancellationToken).ConfigureAwait(false);

                if (bytesRead == 0)
                {
                    break;
                }

                totalBytesRead += bytesRead;
            }

            return totalBytesRead;
        }

        internal static async Task WriteAsync(
            Stream stream, byte[] data, CancellationToken cancellationToken, bool runSynchronously)
        {
            if (runSynchronously)
            {
                stream.Write(data, 0, data.Length);
            }
            else
            {
                await stream.WriteAsync(data, 0, data.Length, cancellationToken).ConfigureAwait(false);
            }
        }

        internal static void ReportProgress(long total, long remaining, ref int percentageDone, IProgress<int> progress)
            => FileHashingHelper.ReportProgress(
                total, remaining, ref percentageDone, progress is null ? (Action<int>)null : progress.Report);
    }
}
