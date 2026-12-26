using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Helpers;
using AleCGN.Security.Cryptography.Resources;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.KeyEncapsulation
{
    /// <summary>
    /// ML-KEM key encapsulation (FIPS 203, formerly CRYSTALS-Kyber), resistant to quantum computers.
    /// The parameter set comes from the key. Keys are provided as PEM-encoded strings (use
    /// <see cref="MlKemKeyPairHelper"/> to generate them); the public key is required to encapsulate,
    /// the private key to decapsulate.
    /// Decapsulating a modified key does not throw: by design, it results in an unrelated secret.
    /// </summary>
    public class MlKem : KeyEncapsulationBase, IMlKem
    {
        private readonly MLKemPublicKeyParameters _publicKey;
        private readonly MLKemPrivateKeyParameters _privateKey;

        public MlKem(IEncoder encoder, string publicKeyPem = null, string privateKeyPem = null) : base(encoder)
        {
            if (!string.IsNullOrWhiteSpace(publicKeyPem))
            {
                _publicKey = PemKeyHelper.ReadPublicKey(publicKeyPem, nameof(publicKeyPem)) as MLKemPublicKeyParameters
                    ?? throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKeyType, nameof(publicKeyPem));
            }

            if (!string.IsNullOrWhiteSpace(privateKeyPem))
            {
                _privateKey = PemKeyHelper.ReadPrivateKey(privateKeyPem, nameof(privateKeyPem)) as MLKemPrivateKeyParameters
                    ?? throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKeyType, nameof(privateKeyPem));
            }
        }

        public override string AlgorithmName
            => ((MLKemKeyParameters)_publicKey ?? _privateKey ?? throw CreatePublicKeyNotSetException())
                .Parameters.Name.ToLowerInvariant();

        public override byte[] Encapsulate(out byte[] sharedSecret)
        {
            if (_publicKey is null)
            {
                throw CreatePublicKeyNotSetException();
            }

            return EncapsulateCore(_publicKey, out sharedSecret);
        }

        public override byte[] Decapsulate(byte[] encapsulatedKey)
        {
            if (_privateKey is null)
            {
                throw CreatePrivateKeyNotSetException();
            }

            return DecapsulateCore(_privateKey, encapsulatedKey);
        }

        internal static byte[] EncapsulateCore(MLKemPublicKeyParameters publicKey, out byte[] sharedSecret)
        {
            var encapsulator = new MLKemEncapsulator(publicKey.Parameters);

            encapsulator.Init(new ParametersWithRandom(publicKey, SystemSecureRandom.Instance));

            var encapsulatedKey = new byte[encapsulator.EncapsulationLength];

            sharedSecret = new byte[encapsulator.SecretLength];

            encapsulator.Encapsulate(encapsulatedKey, 0, encapsulatedKey.Length, sharedSecret, 0, sharedSecret.Length);

            return encapsulatedKey;
        }

        internal static byte[] DecapsulateCore(MLKemPrivateKeyParameters privateKey, byte[] encapsulatedKey)
        {
            var decapsulator = new MLKemDecapsulator(privateKey.Parameters);

            decapsulator.Init(privateKey);

            CheckEncapsulatedKey(encapsulatedKey, decapsulator.EncapsulationLength);

            var sharedSecret = new byte[decapsulator.SecretLength];

            decapsulator.Decapsulate(encapsulatedKey, 0, encapsulatedKey.Length, sharedSecret, 0, sharedSecret.Length);

            return sharedSecret;
        }
    }
}
