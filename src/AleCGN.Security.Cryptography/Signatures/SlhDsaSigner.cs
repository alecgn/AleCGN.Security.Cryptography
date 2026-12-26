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
    /// SLH-DSA digital signatures (FIPS 205, formerly SPHINCS+), resistant to quantum computers and based only on the
    /// security of hash functions. Signatures are large and slow to produce; prefer <see cref="MlDsaSigner"/> for general use.
    /// The parameter set comes from the key and is identified in the signature: "$slh-dsa-sha2-128s$v=1$&lt;signature&gt;".
    /// The algorithm requires the whole content in memory, so files are signed with HashSLH-DSA, the pre-hash variant
    /// of the standard: "slh-dsa-sha2-128s-with-sha256".
    /// Keys are provided as PEM-encoded strings (use <see cref="SlhDsaKeyPairHelper"/> to generate them);
    /// the private key is required for signing, the public key for verification.
    /// </summary>
    public class SlhDsaSigner : DigitalSignerBase, ISlhDsaSigner
    {
        public SlhDsaSigner(IEncoder encoder, string privateKeyPem = null, string publicKeyPem = null)
            : base(encoder, privateKeyPem, publicKeyPem, HashAlgorithmKind.SHA512)
        {
        }

        internal override bool IsSupportedKey(AsymmetricKeyParameter key)
            => key is SlhDsaKeyParameters;

        protected override byte AlgorithmId => PayloadAlgorithms.SlhDsa;

        protected override string AlgorithmFamilyName => "slh-dsa";

        private const byte _preHashFlag = 0x80;

        internal override SignatureVariant[] GetVariants(AsymmetricKeyParameter key)
        {
            var parameterSet = SlhDsaParametersHelper.GetParameterSet((SlhDsaKeyParameters)key);
            var parameters = SlhDsaParametersHelper.GetParameters(parameterSet);
            var preHashParameters = SlhDsaParametersHelper.GetPreHashParameters(parameterSet);

            return new[]
            {
                new SignatureVariant(
                    (byte)parameterSet,
                    parameters.Name.ToLowerInvariant(),
                    () => new Org.BouncyCastle.Crypto.Signers.SlhDsaSigner(parameters, deterministic: false)),
                new SignatureVariant(
                    (byte)((byte)parameterSet | _preHashFlag),
                    preHashParameters.Name.ToLowerInvariant(),
                    () => new HashSlhDsaSigner(preHashParameters, deterministic: false))
            };
        }

        protected override ISigner CreateSigner()
            => throw new NotSupportedException(); // the signer depends on the key: see GetVariants
    }
}
