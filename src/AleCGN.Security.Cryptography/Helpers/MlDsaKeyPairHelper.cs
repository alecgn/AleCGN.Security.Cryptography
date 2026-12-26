using AleCGN.Security.Cryptography.Helpers;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    /// <summary>
    /// Generates ML-DSA (FIPS 204) key pairs, for post-quantum signatures.
    /// </summary>
    public class MlDsaKeyPairHelper : IMlDsaKeyPairHelper
    {
        public AsymmetricKeyPair GenerateKeyPair(MlDsaParameterSets parameterSet = MlDsaParameterSets.MlDsa65)
            => PemKeyHelper.GenerateKeyPair(new MLDsaKeyPairGenerator(), new MLDsaKeyGenerationParameters(SystemSecureRandom.Instance, GetParameters(parameterSet)));

        public Task<AsymmetricKeyPair> GenerateKeyPairAsync(
            MlDsaParameterSets parameterSet = MlDsaParameterSets.MlDsa65,
            CancellationToken cancellationToken = default)
            => Task.Run(() => GenerateKeyPair(parameterSet), cancellationToken);

        private static MLDsaParameters GetParameters(MlDsaParameterSets parameterSet)
        {
            switch (parameterSet)
            {
                case MlDsaParameterSets.MlDsa44:
                    return MLDsaParameters.ml_dsa_44;
                case MlDsaParameterSets.MlDsa65:
                    return MLDsaParameters.ml_dsa_65;
                case MlDsaParameterSets.MlDsa87:
                    return MLDsaParameters.ml_dsa_87;
                default:
                    throw new ArgumentOutOfRangeException(nameof(parameterSet));
            }
        }
    }
}
