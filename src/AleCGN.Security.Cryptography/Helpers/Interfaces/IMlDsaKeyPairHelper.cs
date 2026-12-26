using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    public interface IMlDsaKeyPairHelper
    {
        AsymmetricKeyPair GenerateKeyPair(MlDsaParameterSets parameterSet = MlDsaParameterSets.MlDsa65);

        Task<AsymmetricKeyPair> GenerateKeyPairAsync(
            MlDsaParameterSets parameterSet = MlDsaParameterSets.MlDsa65,
            CancellationToken cancellationToken = default);
    }
}
