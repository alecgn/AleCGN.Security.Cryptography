using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encoders.Extensions;
using AleCGN.Security.Cryptography.Helpers;
using AleCGN.Security.Cryptography.Resources;
using Org.BouncyCastle.Crypto.Generators;
using System;
using System.Threading;
using System.Threading.Tasks;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.KeyDerivation
{
    /// <summary>
    /// scrypt (RFC 7914) key derivation, a widely available memory-hard algorithm. Prefer <see cref="Argon2id"/>
    /// when both are options. The cost factor, block size, parallelism, salt size and derived key size are
    /// driven by the <see cref="ScryptConfiguration"/> provided in the constructor.
    /// </summary>
    public class Scrypt : IScrypt
    {
        private readonly IEncoder _encoder;
        private readonly ScryptConfiguration _configuration;

        public Scrypt(IEncoder encoder) : this(encoder, ScryptConfiguration.Default) { }

        public Scrypt(IEncoder encoder, ScryptConfiguration configuration)
        {
            if (configuration is null)
            {
                throw new ArgumentNullException(nameof(configuration));
            }

            _encoder = encoder;
            _configuration = configuration;
        }

        public byte[] DeriveKey(byte[] password, out byte[] salt)
        {
            salt = CryptographyHelper.GenerateSecureRandomBytes(_configuration.SaltSize);

            return DeriveKey(password, salt);
        }

        public byte[] DeriveKey(byte[] password, byte[] salt)
        {
            CheckInputData(password, nameof(password));
            CheckInputData(salt, nameof(salt));

            return SCrypt.Generate(
                password,
                salt,
                _configuration.CostFactor,
                _configuration.BlockSize,
                _configuration.Parallelism,
                _configuration.DerivedKeySize);
        }

        public string DeriveTextKey(string password, out string encodedSalt)
        {
            CheckInputText(password, nameof(password));

            var derivedKey = DeriveKey(password.ToUTF8Bytes(), out var salt);

            encodedSalt = _encoder.Encode(salt);

            return _encoder.Encode(derivedKey);
        }

        public string DeriveTextKey(string password, string encodedSalt)
        {
            CheckInputText(password, nameof(password));
            CheckInputText(encodedSalt, nameof(encodedSalt));

            var derivedKey = DeriveKey(password.ToUTF8Bytes(), _encoder.Decode(encodedSalt));

            return _encoder.Encode(derivedKey);
        }

        public bool VerifyKey(byte[] password, byte[] salt, byte[] expectedDerivedKey)
        {
            CheckInputData(expectedDerivedKey, nameof(expectedDerivedKey));

            var derivedKey = DeriveKey(password, salt);

            return CryptographyHelper.FixedTimeEquals(derivedKey, expectedDerivedKey);
        }

        public bool VerifyTextKey(string password, string encodedSalt, string encodedExpectedDerivedKey)
        {
            CheckInputText(password, nameof(password));
            CheckInputText(encodedSalt, nameof(encodedSalt));
            CheckInputText(encodedExpectedDerivedKey, nameof(encodedExpectedDerivedKey));

            return VerifyKey(
                password.ToUTF8Bytes(),
                _encoder.Decode(encodedSalt),
                _encoder.Decode(encodedExpectedDerivedKey)
            );
        }

        public Task<KeyDerivationResult> DeriveKeyAsync(byte[] password, CancellationToken cancellationToken = default)
            => Task.Run(() =>
            {
                var key = DeriveKey(password, out var salt);

                return new KeyDerivationResult(key, salt);
            }, cancellationToken);

        public Task<byte[]> DeriveKeyAsync(byte[] password, byte[] salt, CancellationToken cancellationToken = default)
            => Task.Run(() => DeriveKey(password, salt), cancellationToken);

        public Task<EncodedKeyDerivationResult> DeriveTextKeyAsync(string password, CancellationToken cancellationToken = default)
            => Task.Run(() =>
            {
                var encodedKey = DeriveTextKey(password, out var encodedSalt);

                return new EncodedKeyDerivationResult(encodedKey, encodedSalt);
            }, cancellationToken);

        public Task<string> DeriveTextKeyAsync(string password, string encodedSalt, CancellationToken cancellationToken = default)
            => Task.Run(() => DeriveTextKey(password, encodedSalt), cancellationToken);

        public Task<bool> VerifyKeyAsync(byte[] password, byte[] salt, byte[] expectedDerivedKey, CancellationToken cancellationToken = default)
            => Task.Run(() => VerifyKey(password, salt, expectedDerivedKey), cancellationToken);

        public Task<bool> VerifyTextKeyAsync(string password, string encodedSalt, string encodedExpectedDerivedKey, CancellationToken cancellationToken = default)
            => Task.Run(() => VerifyTextKey(password, encodedSalt, encodedExpectedDerivedKey), cancellationToken);

        private void CheckInputData(byte[] inputData, string paramName)
        {
            if (inputData == null || inputData.Length == 0)
            {
                ThrowFormattedArgumentException(LibraryResources.Validation_ArgumentDataNullOrZeroLength, paramName);
            }
        }

        private void CheckInputText(string inputText, string paramName)
        {
            if (string.IsNullOrWhiteSpace(inputText))
            {
                ThrowFormattedArgumentException(LibraryResources.Validation_ArgumentStringNullEmpytOrWhitespace, paramName);
            }
        }
    }
}
