using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Resources;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.KeyEncapsulation
{
    public abstract class KeyEncapsulationBase : IKeyEncapsulation
    {
        private readonly IEncoder _encoder;

        protected KeyEncapsulationBase(IEncoder encoder)
        {
            _encoder = encoder;
        }

        public abstract string AlgorithmName { get; }

        public abstract byte[] Encapsulate(out byte[] sharedSecret);

        public abstract byte[] Decapsulate(byte[] encapsulatedKey);

        public string EncapsulateText(out string encodedSharedSecret)
        {
            var encapsulatedKey = Encapsulate(out var sharedSecret);

            encodedSharedSecret = _encoder.Encode(sharedSecret);

            return _encoder.Encode(encapsulatedKey);
        }

        public string DecapsulateText(string encodedEncapsulatedKey)
            => _encoder.Encode(Decapsulate(_encoder.Decode(encodedEncapsulatedKey)));

        public Task<KeyEncapsulationResult> EncapsulateAsync(CancellationToken cancellationToken = default)
            => Task.Run(() =>
            {
                var encapsulatedKey = Encapsulate(out var sharedSecret);

                return new KeyEncapsulationResult(encapsulatedKey, sharedSecret);
            }, cancellationToken);

        public Task<byte[]> DecapsulateAsync(byte[] encapsulatedKey, CancellationToken cancellationToken = default)
            => Task.Run(() => Decapsulate(encapsulatedKey), cancellationToken);

        public Task<EncodedKeyEncapsulationResult> EncapsulateTextAsync(CancellationToken cancellationToken = default)
            => Task.Run(() =>
            {
                var encodedEncapsulatedKey = EncapsulateText(out var encodedSharedSecret);

                return new EncodedKeyEncapsulationResult(encodedEncapsulatedKey, encodedSharedSecret);
            }, cancellationToken);

        public Task<string> DecapsulateTextAsync(string encodedEncapsulatedKey, CancellationToken cancellationToken = default)
            => Task.Run(() => DecapsulateText(encodedEncapsulatedKey), cancellationToken);

        protected static void CheckEncapsulatedKey(byte[] encapsulatedKey, int expectedSize)
        {
            if (encapsulatedKey is null || encapsulatedKey.Length != expectedSize)
            {
                throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidEncapsulatedKey, nameof(encapsulatedKey));
            }
        }

        protected static CryptographicException CreatePublicKeyNotSetException()
            => new CryptographicException(LibraryResources.Validation_PublicKeyNotSet);

        protected static CryptographicException CreatePrivateKeyNotSetException()
            => new CryptographicException(LibraryResources.Validation_PrivateKeyNotSet);
    }
}
