using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encoders.Extensions;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Aes;
using AleCGN.Security.Cryptography.Helpers;
using AleCGN.Security.Cryptography.KeyDerivation;
using AleCGN.Security.Cryptography.KeyEncapsulation;
using AleCGN.Security.Cryptography.Resources;
using System;
using System.Threading;
using System.Threading.Tasks;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.Encryption.Algorithms.Kem
{
    /// <summary>
    /// Public-key encryption of contents of any kind with a key encapsulation mechanism, such as
    /// <see cref="MlKem"/> (post-quantum) or <see cref="XWing"/> (hybrid): each operation encapsulates a new
    /// secret, from which HKDF-SHA256 derives the AES-256-GCM key that encrypts the content.
    /// To encrypt files, provide this class to <see cref="Files.EnvelopeFileEncryption"/>.
    /// </summary>
    public class KemEncryption : IKemEncryption
    {
        private const int _fieldCount = 5; // kem name | encapsulated key | nonce | tag | ciphertext
        private const int _keySize = 32;
        private const string _algorithmNameSuffix = "-aes256-gcm";

        private readonly IEncoder _encoder;
        private readonly IKeyEncapsulation _keyEncapsulation;

        public KemEncryption(IEncoder encoder, IKeyEncapsulation keyEncapsulation)
        {
            if (keyEncapsulation is null)
            {
                throw new ArgumentNullException(nameof(keyEncapsulation));
            }

            _encoder = encoder;
            _keyEncapsulation = keyEncapsulation;
        }

        public byte[] EncryptData(byte[] data)
        {
            if (data is null || data.Length == 0)
            {
                ThrowFormattedArgumentException(LibraryResources.Validation_ArgumentDataNullOrZeroLength, nameof(data));
            }

            var encapsulatedKey = _keyEncapsulation.Encapsulate(out var sharedSecret);

            using (var aesGcm256 = CreateCipher(sharedSecret))
            {
                var aesPayload = aesGcm256.EncryptData(data, BuildAssociatedData(encapsulatedKey));
                var aesFields = PayloadFormat.GetFields(
                    aesPayload,
                    PayloadFormat.ParseBinary(aesPayload, PayloadAlgorithms.Aes256Gcm, 3, nameof(data)));

                return PayloadFormat.BuildBinary(
                    PayloadAlgorithms.KemAes256Gcm,
                    _keyEncapsulation.AlgorithmName.ToUTF8Bytes(),
                    encapsulatedKey,
                    aesFields[0],   // nonce
                    aesFields[1],   // tag
                    aesFields[2]    // ciphertext
                );
            }
        }

        public string EncryptText(string text)
        {
            CheckInputText(text, nameof(text));

            var payload = EncryptData(text.ToUTF8Bytes());
            var fields = PayloadFormat.GetFields(
                payload,
                PayloadFormat.ParseBinary(payload, PayloadAlgorithms.KemAes256Gcm, _fieldCount, nameof(text)));

            // The KEM name is part of the algorithm name.
            return PayloadFormat.BuildString(GetAlgorithmName(), null, fields[1], fields[2], fields[3], fields[4]);
        }

        public byte[] DecryptData(byte[] encryptedData)
        {
            if (encryptedData is null || encryptedData.Length == 0)
            {
                ThrowFormattedArgumentException(LibraryResources.Validation_ArgumentDataNullOrZeroLength, nameof(encryptedData));
            }

            var fields = PayloadFormat.GetFields(
                encryptedData,
                PayloadFormat.ParseBinary(encryptedData, PayloadAlgorithms.KemAes256Gcm, _fieldCount, nameof(encryptedData)));

            if (fields[0].ToUTF8String() != _keyEncapsulation.AlgorithmName)
            {
                throw PayloadFormat.CreateInvalidPayloadException(nameof(encryptedData));
            }

            return DecryptCore(fields[1], fields[2], fields[3], fields[4]);
        }

        public string DecryptText(string encryptedText)
        {
            CheckInputText(encryptedText, nameof(encryptedText));

            var (_, fields) = PayloadFormat.ParseString(
                encryptedText, GetAlgorithmName(), _fieldCount - 1, hasParameters: false, nameof(encryptedText));

            return DecryptCore(fields[0], fields[1], fields[2], fields[3]).ToUTF8String();
        }

        public Task<byte[]> EncryptDataAsync(byte[] data, CancellationToken cancellationToken = default)
            => Task.Run(() => EncryptData(data), cancellationToken);

        public Task<string> EncryptTextAsync(string text, CancellationToken cancellationToken = default)
            => Task.Run(() => EncryptText(text), cancellationToken);

        public Task<byte[]> DecryptDataAsync(byte[] encryptedData, CancellationToken cancellationToken = default)
            => Task.Run(() => DecryptData(encryptedData), cancellationToken);

        public Task<string> DecryptTextAsync(string encryptedText, CancellationToken cancellationToken = default)
            => Task.Run(() => DecryptText(encryptedText), cancellationToken);

        private byte[] DecryptCore(byte[] encapsulatedKey, byte[] nonce, byte[] tag, byte[] ciphertext)
        {
            var sharedSecret = _keyEncapsulation.Decapsulate(encapsulatedKey);
            var aesPayload = PayloadFormat.BuildBinary(PayloadAlgorithms.Aes256Gcm, nonce, tag, ciphertext);

            using (var aesGcm256 = CreateCipher(sharedSecret))
            {
                return aesGcm256.DecryptData(aesPayload, BuildAssociatedData(encapsulatedKey));
            }
        }

        private AesGcm256 CreateCipher(byte[] sharedSecret)
        {
            var key = new Hkdf(_encoder).DeriveKey(sharedSecret, _keySize, info: GetAlgorithmName().ToUTF8Bytes());

            try
            {
                return new AesGcm256(_encoder, key);
            }
            finally
            {
                Array.Clear(sharedSecret, 0, sharedSecret.Length);
                Array.Clear(key, 0, key.Length);
            }
        }

        /// <summary>
        /// Binds the algorithm and the encapsulated key to the ciphertext.
        /// </summary>
        private byte[] BuildAssociatedData(byte[] encapsulatedKey)
        {
            var algorithmName = GetAlgorithmName().ToUTF8Bytes();
            var associatedData = new byte[algorithmName.Length + encapsulatedKey.Length];

            Array.Copy(algorithmName, associatedData, algorithmName.Length);
            Array.Copy(encapsulatedKey, 0, associatedData, algorithmName.Length, encapsulatedKey.Length);

            return associatedData;
        }

        private string GetAlgorithmName()
            => _keyEncapsulation.AlgorithmName + _algorithmNameSuffix;

        private static void CheckInputText(string inputText, string paramName)
        {
            if (string.IsNullOrWhiteSpace(inputText))
            {
                ThrowFormattedArgumentException(LibraryResources.Validation_ArgumentStringNullEmpytOrWhitespace, paramName);
            }
        }
    }
}
