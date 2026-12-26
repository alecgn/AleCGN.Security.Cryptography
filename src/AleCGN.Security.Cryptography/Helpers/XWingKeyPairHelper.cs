using AleCGN.Security.Cryptography.Helpers;
using AleCGN.Security.Cryptography.KeyEncapsulation;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    /// <summary>
    /// Generates X-Wing key pairs (X25519 + ML-KEM-768), for hybrid post-quantum key encapsulation.
    /// </summary>
    public class XWingKeyPairHelper : IXWingKeyPairHelper
    {
        public AsymmetricKeyPair GenerateKeyPair()
            => XWingPemHelper.CreateKeyPair(CryptographyHelper.GenerateSecureRandomBytes(XWing.PrivateKeySize));

        public Task<AsymmetricKeyPair> GenerateKeyPairAsync(CancellationToken cancellationToken = default)
            => Task.Run(() => GenerateKeyPair(), cancellationToken);
    }
}
