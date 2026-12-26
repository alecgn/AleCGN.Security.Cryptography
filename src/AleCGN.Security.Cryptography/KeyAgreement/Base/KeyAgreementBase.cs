using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encoders.Extensions;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Helpers;
using AleCGN.Security.Cryptography.KeyDerivation;
using AleCGN.Security.Cryptography.Resources;
using Org.BouncyCastle.Crypto;
using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.KeyAgreement
{
    public abstract class KeyAgreementBase : IKeyAgreement
    {
        private readonly IEncoder _encoder;
        private readonly HashAlgorithmKind _hashAlgorithmKind;
        private readonly AsymmetricKeyParameter _privateKey;

        internal KeyAgreementBase(IEncoder encoder, string privateKeyPem, HashAlgorithmKind hashAlgorithmKind)
        {
            _encoder = encoder;
            _hashAlgorithmKind = hashAlgorithmKind;

            if (!string.IsNullOrWhiteSpace(privateKeyPem))
            {
                _privateKey = PemKeyHelper.ReadPrivateKey(privateKeyPem, nameof(privateKeyPem));

                if (!IsSupportedPrivateKey(_privateKey))
                {
                    throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKeyType, nameof(privateKeyPem));
                }
            }
        }

        internal abstract bool IsSupportedPrivateKey(AsymmetricKeyParameter privateKey);

        /// <summary>
        /// Whether the public key is of the same algorithm (and curve) of the private key.
        /// </summary>
        internal abstract bool IsCompatiblePublicKey(AsymmetricKeyParameter privateKey, AsymmetricKeyParameter publicKey);

        internal abstract byte[] Agree(AsymmetricKeyParameter privateKey, AsymmetricKeyParameter publicKey);

        public byte[] ComputeSharedSecret(string otherPartyPublicKeyPem)
        {
            if (string.IsNullOrWhiteSpace(otherPartyPublicKeyPem))
            {
                ThrowFormattedArgumentException(
                    LibraryResources.Validation_ArgumentStringNullEmpytOrWhitespace, nameof(otherPartyPublicKeyPem));
            }

            if (_privateKey is null)
            {
                throw new CryptographicException(LibraryResources.Validation_PrivateKeyNotSet);
            }

            var publicKey = PemKeyHelper.ReadPublicKey(otherPartyPublicKeyPem, nameof(otherPartyPublicKeyPem));

            if (!IsCompatiblePublicKey(_privateKey, publicKey))
            {
                throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKeyType, nameof(otherPartyPublicKeyPem));
            }

            try
            {
                return Agree(_privateKey, publicKey);
            }
            catch (InvalidOperationException)
            {
                // Public keys that force a predictable secret.
                throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKey, nameof(otherPartyPublicKeyPem));
            }
        }

        public byte[] DeriveKey(string otherPartyPublicKeyPem, int derivedKeySize, byte[] salt = null, byte[] info = null)
        {
            var sharedSecret = ComputeSharedSecret(otherPartyPublicKeyPem);

            try
            {
                return new Hkdf(_encoder, _hashAlgorithmKind).DeriveKey(sharedSecret, derivedKeySize, salt, info);
            }
            finally
            {
                Array.Clear(sharedSecret, 0, sharedSecret.Length);
            }
        }

        public string DeriveTextKey(string otherPartyPublicKeyPem, int derivedKeySize, string salt = null, string info = null)
            => _encoder.Encode(DeriveKey(
                otherPartyPublicKeyPem,
                derivedKeySize,
                string.IsNullOrEmpty(salt) ? null : salt.ToUTF8Bytes(),
                string.IsNullOrEmpty(info) ? null : info.ToUTF8Bytes()));

        public Task<byte[]> ComputeSharedSecretAsync(string otherPartyPublicKeyPem, CancellationToken cancellationToken = default)
            => Task.Run(() => ComputeSharedSecret(otherPartyPublicKeyPem), cancellationToken);

        public Task<byte[]> DeriveKeyAsync(
            string otherPartyPublicKeyPem,
            int derivedKeySize,
            byte[] salt = null,
            byte[] info = null,
            CancellationToken cancellationToken = default)
            => Task.Run(() => DeriveKey(otherPartyPublicKeyPem, derivedKeySize, salt, info), cancellationToken);

        public Task<string> DeriveTextKeyAsync(
            string otherPartyPublicKeyPem,
            int derivedKeySize,
            string salt = null,
            string info = null,
            CancellationToken cancellationToken = default)
            => Task.Run(() => DeriveTextKey(otherPartyPublicKeyPem, derivedKeySize, salt, info), cancellationToken);
    }
}
