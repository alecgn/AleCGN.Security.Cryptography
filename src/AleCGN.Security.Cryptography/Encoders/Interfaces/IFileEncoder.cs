using System;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography.Encoders
{
    /// <summary>
    /// Encodes and decodes files of any size, in blocks. The result is identical to encoding the whole content at once.
    /// </summary>
    public interface IFileEncoder
    {
        void EncodeFile(string inputFilePath, string outputFilePath, int bufferSizeInKB = 64, IProgress<int> progress = null);

        /// <summary>
        /// Decodes a text file. Line breaks, spaces and tabs are ignored.
        /// </summary>
        void DecodeFile(string inputFilePath, string outputFilePath, int bufferSizeInKB = 64, IProgress<int> progress = null);

        Task EncodeFileAsync(
            string inputFilePath,
            string outputFilePath,
            int bufferSizeInKB = 64,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default);

        /// <summary>
        /// Decodes a text file. Line breaks, spaces and tabs are ignored.
        /// </summary>
        Task DecodeFileAsync(
            string inputFilePath,
            string outputFilePath,
            int bufferSizeInKB = 64,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default);
    }
}
