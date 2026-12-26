using AleCGN.Security.Cryptography.Helpers;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    /// <summary>
    /// Generates ML-KEM (FIPS 203) key pairs, for post-quantum key encapsulation.
    /// </summary>
    public class MlKemKeyPairHelper : IMlKemKeyPairHelper
    {
        public AsymmetricKeyPair GenerateKeyPair(MlKemParameterSets parameterSet = MlKemParameterSets.MlKem768)
            => PemKeyHelper.GenerateKeyPair(new MLKemKeyPairGenerator(), new MLKemKeyGenerationParameters(SystemSecureRandom.Instance, GetParameters(parameterSet)));

        public Task<AsymmetricKeyPair> GenerateKeyPairAsync(
            MlKemParameterSets parameterSet = MlKemParameterSets.MlKem768,
            CancellationToken cancellationToken = default)
            => Task.Run(() => GenerateKeyPair(parameterSet), cancellationToken);

        private static MLKemParameters GetParameters(MlKemParameterSets parameterSet)
        {
            switch (parameterSet)
            {
                case MlKemParameterSets.MlKem512:
                    return MLKemParameters.ml_kem_512;
                case MlKemParameterSets.MlKem768:
                    return MLKemParameters.ml_kem_768;
                case MlKemParameterSets.MlKem1024:
                    return MLKemParameters.ml_kem_1024;
                default:
                    throw new ArgumentOutOfRangeException(nameof(parameterSet));
            }
        }
    }
}
