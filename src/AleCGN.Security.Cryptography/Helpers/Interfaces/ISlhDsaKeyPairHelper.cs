using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    public interface ISlhDsaKeyPairHelper
    {
        AsymmetricKeyPair GenerateKeyPair(SlhDsaParameterSets parameterSet = SlhDsaParameterSets.Sha2_128s);

        Task<AsymmetricKeyPair> GenerateKeyPairAsync(
            SlhDsaParameterSets parameterSet = SlhDsaParameterSets.Sha2_128s,
            CancellationToken cancellationToken = default);
    }
}
