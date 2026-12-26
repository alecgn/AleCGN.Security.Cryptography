using AleCGN.Security.Cryptography.Helpers;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    /// <summary>
    /// Generates Ed25519 key pairs, for signatures.
    /// </summary>
    public class Ed25519KeyPairHelper : IEd25519KeyPairHelper
    {
        public AsymmetricKeyPair GenerateKeyPair()
            => PemKeyHelper.GenerateKeyPair(new Ed25519KeyPairGenerator(), new Ed25519KeyGenerationParameters(SystemSecureRandom.Instance));

        public Task<AsymmetricKeyPair> GenerateKeyPairAsync(
            CancellationToken cancellationToken = default)
            => Task.Run(() => GenerateKeyPair(), cancellationToken);
    }
}
