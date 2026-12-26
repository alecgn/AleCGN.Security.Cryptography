using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;

namespace AleCGN.Security.Cryptography.KeyAgreement
{
    /// <summary>
    /// X25519 key agreement (RFC 7748), the recommended choice for new systems.
    /// Keys are provided as PEM-encoded strings (use <see cref="X25519KeyPairHelper"/> to generate them).
    /// </summary>
    public class X25519KeyAgreement : KeyAgreementBase, IX25519KeyAgreement
    {
        /// <param name="encoder">Encodes the keys derived by the text methods.</param>
        /// <param name="privateKeyPem">The private key of this party.</param>
        /// <param name="hashAlgorithmKind">Hash algorithm of the HKDF used by the DeriveKey methods.</param>
        public X25519KeyAgreement(
            IEncoder encoder,
            string privateKeyPem = null,
            HashAlgorithmKind hashAlgorithmKind = HashAlgorithmKind.SHA256)
            : base(encoder, privateKeyPem, hashAlgorithmKind)
        {
        }

        internal override bool IsSupportedPrivateKey(AsymmetricKeyParameter privateKey)
            => privateKey is X25519PrivateKeyParameters;

        internal override bool IsCompatiblePublicKey(AsymmetricKeyParameter privateKey, AsymmetricKeyParameter publicKey)
            => publicKey is X25519PublicKeyParameters;

        internal override byte[] Agree(AsymmetricKeyParameter privateKey, AsymmetricKeyParameter publicKey)
        {
            var agreement = new X25519Agreement();

            agreement.Init(privateKey);

            var sharedSecret = new byte[agreement.AgreementSize];

            agreement.CalculateAgreement(publicKey, sharedSecret, 0);

            return sharedSecret;
        }
    }
}
