using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    public interface IMlKemKeyPairHelper
    {
        AsymmetricKeyPair GenerateKeyPair(MlKemParameterSets parameterSet = MlKemParameterSets.MlKem768);

        Task<AsymmetricKeyPair> GenerateKeyPairAsync(
            MlKemParameterSets parameterSet = MlKemParameterSets.MlKem768,
            CancellationToken cancellationToken = default);
    }
}
