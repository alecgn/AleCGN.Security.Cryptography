using System;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography.Signatures
{
    public interface IDigitalSigner
    {
        byte[] SignData(byte[] data);

        string SignText(string text);

        bool VerifySignature(byte[] data, byte[] signature);

        bool VerifyTextSignature(string text, string encodedSignature);

        /// <summary>
        /// Signs the content of a file, read in blocks. The result is interchangeable with SignData for the same content.
        /// </summary>
        byte[] SignFile(string filePath, int bufferSizeInKB = 64);

        bool VerifyFileSignature(string filePath, byte[] signature, int bufferSizeInKB = 64);

        Task<byte[]> SignDataAsync(byte[] data, CancellationToken cancellationToken = default);

        Task<string> SignTextAsync(string text, CancellationToken cancellationToken = default);

        Task<bool> VerifySignatureAsync(byte[] data, byte[] signature, CancellationToken cancellationToken = default);

        Task<bool> VerifyTextSignatureAsync(string text, string encodedSignature, CancellationToken cancellationToken = default);

        Task<byte[]> SignFileAsync(
            string filePath,
            int bufferSizeInKB = 64,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default);

        Task<bool> VerifyFileSignatureAsync(
            string filePath,
            byte[] signature,
            int bufferSizeInKB = 64,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default);
    }
}
