using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace AleCGN.Security.Cryptography.KeyAgreement
{
    /// <summary>
    /// ECDH key agreement over the curves of <see cref="EcdsaCurves"/>.
    /// Keys are provided as PEM-encoded strings (use <see cref="EcdsaKeyPairHelper"/> to generate them, and do not use the
    /// same key pair for signatures); both parties must use the same curve.
    /// </summary>
    public class EcdhKeyAgreement : KeyAgreementBase, IEcdhKeyAgreement
    {
        /// <param name="encoder">Encodes the keys derived by the text methods.</param>
        /// <param name="privateKeyPem">The private key of this party.</param>
        /// <param name="hashAlgorithmKind">Hash algorithm of the HKDF used by the DeriveKey methods.</param>
        public EcdhKeyAgreement(
            IEncoder encoder,
            string privateKeyPem = null,
            HashAlgorithmKind hashAlgorithmKind = HashAlgorithmKind.SHA256)
            : base(encoder, privateKeyPem, hashAlgorithmKind)
        {
        }

        internal override bool IsSupportedPrivateKey(AsymmetricKeyParameter privateKey)
            => privateKey is ECPrivateKeyParameters;

        internal override bool IsCompatiblePublicKey(AsymmetricKeyParameter privateKey, AsymmetricKeyParameter publicKey)
            => publicKey is ECPublicKeyParameters ecPublicKey &&
                ((ECPrivateKeyParameters)privateKey).Parameters.Equals(ecPublicKey.Parameters);

        internal override byte[] Agree(AsymmetricKeyParameter privateKey, AsymmetricKeyParameter publicKey)
        {
            var agreement = new ECDHBasicAgreement();

            agreement.Init(privateKey);

            // The secret is the x coordinate with the size of the curve field, including leading zeros.
            return BigIntegers.AsUnsignedByteArray(agreement.GetFieldSize(), agreement.CalculateAgreement(publicKey));
        }
    }
}
