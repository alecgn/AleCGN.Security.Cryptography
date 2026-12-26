using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Helpers;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using System;

namespace AleCGN.Security.Cryptography.Signatures
{
    /// <summary>
    /// ML-DSA digital signatures (FIPS 204, formerly CRYSTALS-Dilithium), resistant to quantum computers.
    /// The parameter set comes from the key and is identified in the signature: "$ml-dsa-65$v=1$&lt;signature&gt;".
    /// Keys are provided as PEM-encoded strings (use <see cref="MlDsaKeyPairHelper"/> to generate them);
    /// the private key is required for signing, the public key for verification.
    /// </summary>
    public class MlDsaSigner : DigitalSignerBase, IMlDsaSigner
    {
        public MlDsaSigner(IEncoder encoder, string privateKeyPem = null, string publicKeyPem = null)
            : base(encoder, privateKeyPem, publicKeyPem, HashAlgorithmKind.SHA512)
        {
        }

        internal override bool IsSupportedKey(AsymmetricKeyParameter key)
            => key is MLDsaKeyParameters;

        protected override byte AlgorithmId => PayloadAlgorithms.MlDsa;

        protected override string AlgorithmFamilyName => "ml-dsa";

        internal override SignatureVariant[] GetVariants(AsymmetricKeyParameter key)
        {
            var parameters = ((MLDsaKeyParameters)key).Parameters;
            var parameterSet = GetParameterSet(parameters);

            return new[]
            {
                new SignatureVariant(
                    (byte)parameterSet,
                    AlgorithmFamilyName + "-" + (int)parameterSet,
                    () => new MLDsaSigner(parameters, deterministic: false))
            };
        }

        private static MlDsaParameterSets GetParameterSet(MLDsaParameters parameters)
        {
            if (parameters.ParameterSet == MLDsaParameters.ml_dsa_44.ParameterSet)
            {
                return MlDsaParameterSets.MlDsa44;
            }

            return parameters.ParameterSet == MLDsaParameters.ml_dsa_65.ParameterSet
                ? MlDsaParameterSets.MlDsa65
                : MlDsaParameterSets.MlDsa87;
        }

        protected override ISigner CreateSigner()
            => throw new NotSupportedException(); // the signer depends on the key: see GetVariants
    }
}
