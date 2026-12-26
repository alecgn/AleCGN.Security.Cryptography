using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography.KeyEncapsulation
{
    /// <summary>
    /// Key encapsulation mechanism (KEM): the sender, who has the public key, generates a random shared secret and its
    /// encapsulated form; only the owner of the private key can recover the secret from it.
    /// To encrypt content, use <see cref="Encryption.Algorithms.Kem.KemEncryption"/>.
    /// </summary>
    public interface IKeyEncapsulation
    {
        /// <summary>
        /// Name of the algorithm and parameter set, such as "ml-kem-768".
        /// </summary>
        string AlgorithmName { get; }

        byte[] Encapsulate(out byte[] sharedSecret);

        byte[] Decapsulate(byte[] encapsulatedKey);

        string EncapsulateText(out string encodedSharedSecret);

        string DecapsulateText(string encodedEncapsulatedKey);

        Task<KeyEncapsulationResult> EncapsulateAsync(CancellationToken cancellationToken = default);

        Task<byte[]> DecapsulateAsync(byte[] encapsulatedKey, CancellationToken cancellationToken = default);

        Task<EncodedKeyEncapsulationResult> EncapsulateTextAsync(CancellationToken cancellationToken = default);

        Task<string> DecapsulateTextAsync(string encodedEncapsulatedKey, CancellationToken cancellationToken = default);
    }
}
