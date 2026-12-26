using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    public interface IEd25519KeyPairHelper
    {
        AsymmetricKeyPair GenerateKeyPair();

        Task<AsymmetricKeyPair> GenerateKeyPairAsync(
            CancellationToken cancellationToken = default);
    }
}
