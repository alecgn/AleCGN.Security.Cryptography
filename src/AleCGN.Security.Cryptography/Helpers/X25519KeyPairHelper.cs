using AleCGN.Security.Cryptography.Helpers;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    /// <summary>
    /// Generates X25519 key pairs, for key agreement.
    /// </summary>
    public class X25519KeyPairHelper : IX25519KeyPairHelper
    {
        public AsymmetricKeyPair GenerateKeyPair()
            => PemKeyHelper.GenerateKeyPair(new X25519KeyPairGenerator(), new X25519KeyGenerationParameters(SystemSecureRandom.Instance));

        public Task<AsymmetricKeyPair> GenerateKeyPairAsync(
            CancellationToken cancellationToken = default)
            => Task.Run(() => GenerateKeyPair(), cancellationToken);
    }
}
