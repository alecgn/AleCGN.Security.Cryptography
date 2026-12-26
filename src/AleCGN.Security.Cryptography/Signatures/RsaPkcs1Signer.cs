using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Helpers;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace AleCGN.Security.Cryptography.Signatures
{
    /// <summary>
    /// RSA digital signatures with PKCS#1 v1.5 padding (RFC 8017), such as the "RS256" of JWT, for compatibility with
    /// systems that require it; prefer <see cref="RsaPssSigner"/>. Produces self-describing signature payloads
    /// such as "$rsa-pkcs1-sha256$v=1$&lt;signature&gt;".
    /// Keys are provided as PEM-encoded strings (use <see cref="RsaKeyPairHelper"/> to generate them);
    /// the private key is required for signing, the public key for verification.
    /// </summary>
    public class RsaPkcs1Signer : DigitalSignerBase, IRsaPkcs1Signer
    {
        public RsaPkcs1Signer(
            IEncoder encoder,
            string privateKeyPem = null,
            string publicKeyPem = null,
            HashAlgorithmKind hashAlgorithmKind = HashAlgorithmKind.SHA256)
            : base(encoder, privateKeyPem, publicKeyPem, hashAlgorithmKind)
        {
        }

        internal override bool IsSupportedKey(AsymmetricKeyParameter key)
            => key is RsaKeyParameters;

        protected override byte AlgorithmId => PayloadAlgorithms.RsaPkcs1;

        protected override string AlgorithmFamilyName => "rsa-pkcs1";

        protected override ISigner CreateSigner()
            => new RsaDigestSigner(DigestHelper.CreateInnerDigest(HashAlgorithm));
    }
}
