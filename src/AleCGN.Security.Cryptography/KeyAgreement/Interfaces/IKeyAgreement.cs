using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography.KeyAgreement
{
    /// <summary>
    /// Diffie-Hellman key agreement: two parties obtain the same secret, each one using its own private key and the
    /// public key of the other. Public keys must come from a trusted source, because the agreement does not
    /// authenticate the parties.
    /// </summary>
    public interface IKeyAgreement
    {
        /// <summary>
        /// Computes the raw shared secret, for interoperability. It is not uniformly random, so it must go through a key
        /// derivation function before being used as a key; prefer DeriveKey, which already does that.
        /// </summary>
        byte[] ComputeSharedSecret(string otherPartyPublicKeyPem);

        /// <summary>
        /// Derives a key from the shared secret with HKDF. Both parties must provide the same salt and info.
        /// </summary>
        byte[] DeriveKey(string otherPartyPublicKeyPem, int derivedKeySize, byte[] salt = null, byte[] info = null);

        string DeriveTextKey(string otherPartyPublicKeyPem, int derivedKeySize, string salt = null, string info = null);

        Task<byte[]> ComputeSharedSecretAsync(string otherPartyPublicKeyPem, CancellationToken cancellationToken = default);

        Task<byte[]> DeriveKeyAsync(
            string otherPartyPublicKeyPem,
            int derivedKeySize,
            byte[] salt = null,
            byte[] info = null,
            CancellationToken cancellationToken = default);

        Task<string> DeriveTextKeyAsync(
            string otherPartyPublicKeyPem,
            int derivedKeySize,
            string salt = null,
            string info = null,
            CancellationToken cancellationToken = default);
    }
}
