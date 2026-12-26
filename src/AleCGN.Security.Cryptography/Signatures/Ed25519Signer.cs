using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Helpers;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace AleCGN.Security.Cryptography.Signatures
{
    /// <summary>
    /// Ed25519 digital signatures (RFC 8032): small keys and signatures, fast and without parameters to choose.
    /// Data and texts are signed with pure Ed25519 ("$ed25519$v=1$&lt;signature&gt;"). It requires the whole content in
    /// memory, so files are signed with Ed25519ph, the variant that signs the SHA-512 of the content, read in blocks.
    /// Keys are provided as PEM-encoded strings (use <see cref="Ed25519KeyPairHelper"/> to generate them);
    /// the private key is required for signing, the public key for verification.
    /// </summary>
    public class Ed25519Signer : DigitalSignerBase, IEd25519Signer
    {
        public Ed25519Signer(IEncoder encoder, string privateKeyPem = null, string publicKeyPem = null)
            : base(encoder, privateKeyPem, publicKeyPem, HashAlgorithmKind.SHA512)
        {
        }

        internal override bool IsSupportedKey(AsymmetricKeyParameter key)
            => key is Ed25519PrivateKeyParameters || key is Ed25519PublicKeyParameters;

        protected override byte AlgorithmId => PayloadAlgorithms.Ed25519;

        protected override string AlgorithmFamilyName => "ed25519";

        internal override SignatureVariant[] GetVariants(AsymmetricKeyParameter key)
            => new[]
            {
                new SignatureVariant(0, "ed25519", CreateSigner, isDeterministic: true),
                new SignatureVariant(1, "ed25519ph", () => new Ed25519phSigner(new byte[0]), isDeterministic: true)
            };

        protected override ISigner CreateSigner()
            => new Org.BouncyCastle.Crypto.Signers.Ed25519Signer();
    }
}
