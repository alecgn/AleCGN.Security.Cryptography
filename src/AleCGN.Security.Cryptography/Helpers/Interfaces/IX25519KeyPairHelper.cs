using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    public interface IX25519KeyPairHelper
    {
        AsymmetricKeyPair GenerateKeyPair();

        Task<AsymmetricKeyPair> GenerateKeyPairAsync(
            CancellationToken cancellationToken = default);
    }
}
