using AleCGN.Security.Cryptography.Helpers;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Threading;
using System.Threading.Tasks;

namespace AleCGN.Security.Cryptography
{
    /// <summary>
    /// Generates elliptic curve key pairs, for ECDSA signatures or ECDH key agreement.
    /// </summary>
    public class EcdsaKeyPairHelper : IEcdsaKeyPairHelper
    {
        public AsymmetricKeyPair GenerateKeyPair(EcdsaCurves curve = EcdsaCurves.NistP256)
        {
            return PemKeyHelper.GenerateKeyPair(
                new ECKeyPairGenerator(), new ECKeyGenerationParameters(GetCurveOid(curve), SystemSecureRandom.Instance));
        }

        public Task<AsymmetricKeyPair> GenerateKeyPairAsync(
            EcdsaCurves curve = EcdsaCurves.NistP256,
            CancellationToken cancellationToken = default)
            => Task.Run(() => GenerateKeyPair(curve), cancellationToken);

        private static DerObjectIdentifier GetCurveOid(EcdsaCurves curve)
        {
            switch (curve)
            {
                case EcdsaCurves.NistP256:
                    return SecObjectIdentifiers.SecP256r1;
                case EcdsaCurves.NistP384:
                    return SecObjectIdentifiers.SecP384r1;
                case EcdsaCurves.NistP521:
                    return SecObjectIdentifiers.SecP521r1;
                case EcdsaCurves.Secp256k1:
                    return SecObjectIdentifiers.SecP256k1;
                default:
                    throw new ArgumentOutOfRangeException(nameof(curve));
            }
        }
    }
}
