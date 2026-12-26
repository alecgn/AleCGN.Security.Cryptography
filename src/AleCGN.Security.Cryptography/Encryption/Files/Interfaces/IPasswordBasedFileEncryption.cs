using System;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography.Encryption.Files
{
    public interface IPasswordBasedFileEncryption
    {
        void EncryptFile(string inputFilePath, string outputFilePath, string password, IProgress<int> progress = null);

        void DecryptFile(string inputFilePath, string outputFilePath, string password, IProgress<int> progress = null);

        Task EncryptFileAsync(
            string inputFilePath,
            string outputFilePath,
            string password,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default);

        Task DecryptFileAsync(
            string inputFilePath,
            string outputFilePath,
            string password,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default);
    }
}
