using AleCGN.Security.Cryptography.Helpers;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    /// <summary>
    /// Generates SLH-DSA (FIPS 205) key pairs, for hash-based post-quantum signatures.
    /// </summary>
    public class SlhDsaKeyPairHelper : ISlhDsaKeyPairHelper
    {
        public AsymmetricKeyPair GenerateKeyPair(SlhDsaParameterSets parameterSet = SlhDsaParameterSets.Sha2_128s)
            => PemKeyHelper.GenerateKeyPair(new SlhDsaKeyPairGenerator(), new SlhDsaKeyGenerationParameters(SystemSecureRandom.Instance, SlhDsaParametersHelper.GetParameters(parameterSet)));

        public Task<AsymmetricKeyPair> GenerateKeyPairAsync(
            SlhDsaParameterSets parameterSet = SlhDsaParameterSets.Sha2_128s,
            CancellationToken cancellationToken = default)
            => Task.Run(() => GenerateKeyPair(parameterSet), cancellationToken);
    }
}
