using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Helpers;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace AleCGN.Security.Cryptography.Signatures
{
    /// <summary>
    /// RSA-PSS digital signatures (SHA-256 by default), producing self-describing signature
    /// payloads such as "$rsa-pss-sha256$v=1$&lt;signature&gt;".
    /// Keys are provided as PEM-encoded strings (use <see cref="RsaKeyPairHelper"/> to generate them);
    /// the private key is required for signing, the public key for verification.
    /// </summary>
    public class RsaPssSigner : DigitalSignerBase, IRsaPssSigner
    {
        public RsaPssSigner(
            IEncoder encoder,
            string privateKeyPem = null,
            string publicKeyPem = null,
            HashAlgorithmKind hashAlgorithmKind = HashAlgorithmKind.SHA256)
            : base(encoder, privateKeyPem, publicKeyPem, hashAlgorithmKind)
        {
        }

        internal override bool IsSupportedKey(AsymmetricKeyParameter key)
            => key is RsaKeyParameters;

        protected override byte AlgorithmId => PayloadAlgorithms.RsaPss;

        protected override string AlgorithmFamilyName => "rsa-pss";

        protected override ISigner CreateSigner()
            => new PssSigner(new RsaBlindedEngine(), DigestHelper.CreateInnerDigest(HashAlgorithm));
    }
}
