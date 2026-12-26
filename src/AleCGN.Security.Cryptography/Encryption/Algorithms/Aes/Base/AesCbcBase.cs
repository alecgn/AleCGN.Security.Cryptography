using AleCGN.Security.Cryptography.Constants;
using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encoders.Extensions;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Aes.Helpers;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Helpers;
using AleCGN.Security.Cryptography.KeyDerivation;
using AleCGN.Security.Cryptography.Resources;
using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.Encryption.Algorithms.Aes
{
    /// <summary>
    /// Authenticated AES-CBC (PKCS#7 padding), in the encrypt-then-MAC composition of RFC 7518 (section 5.2):
    /// AES-128 + HMAC-SHA256, AES-192 + HMAC-SHA384 and AES-256 + HMAC-SHA512. CBC by itself does not detect
    /// modified content, so the tag is always verified, in fixed time, before anything is decrypted.
    /// The independent MAC and encryption keys required by the composition are derived with HKDF from the
    /// provided key, which has the usual size of the AES variant.
    /// </summary>
    public abstract class AesCbcBase : IAesCbcBase
    {
        #region Fields

        private const int _ivSize = 16;
        private const int _blockSize = 16;
        private const int _fieldCount = 3; // iv | tag | ciphertext
        private readonly IEncoder _encoder;
        private readonly AesKeySizes _aesKeySize;
        private byte[] _macKey;
        private byte[] _encryptionKey;
        private bool _disposed;

        #endregion Fields


        #region Constructors

        public AesCbcBase(AesKeySizes aesKeySize, IEncoder encoder)
        {
            _aesKeySize = aesKeySize;
            _encoder = encoder;
        }

        public AesCbcBase(AesKeySizes aesKeySize, IEncoder encoder, byte[] key)
            : this(aesKeySize, encoder)
        {
            SetOrUpdateKey(key);
        }

        public AesCbcBase(AesKeySizes aesKeySize, IEncoder encoder, string encodedKey)
            : this(aesKeySize, encoder)
        {
            SetOrUpdateKey(encodedKey);
        }

        #endregion Constructors


        #region Public methods

        #region Encryption

        public byte[] EncryptData(byte[] data)
            => EncryptData(data, null);

        public byte[] EncryptData(byte[] data, byte[] associatedData)
        {
            CheckInputData(data, nameof(data));
            CheckKeySet();

            var iv = CryptographyHelper.GenerateSecureRandomBytes(_ivSize);
            byte[] ciphertext;

            using (var aes = CreateAes(iv))
            using (var encryptor = aes.CreateEncryptor())
            {
                ciphertext = encryptor.TransformFinalBlock(data, 0, data.Length);
            }

            var tag = ComputeTag(associatedData, iv, ciphertext);

            // Self-describing envelope with explicit fields: iv | tag | ciphertext.
            return PayloadFormat.BuildBinary(GetAlgorithmId(), iv, tag, ciphertext);
        }

        public string EncryptText(string text)
            => EncryptText(text, null);

        public string EncryptText(string text, byte[] associatedData)
        {
            CheckInputText(text, nameof(text));

            var payload = EncryptData(text.ToUTF8Bytes(), associatedData);
            var fields = PayloadFormat.ParseBinary(payload, GetAlgorithmId(), _fieldCount, nameof(text));

            return PayloadFormat.BuildString(GetAlgorithmName(), null, PayloadFormat.GetFields(payload, fields));
        }

        #endregion Encryption


        #region Decryption

        public byte[] DecryptData(byte[] encryptedDataWithMetadata)
            => DecryptData(encryptedDataWithMetadata, null);

        public byte[] DecryptData(byte[] encryptedDataWithMetadata, byte[] associatedData)
        {
            CheckInputData(encryptedDataWithMetadata, nameof(encryptedDataWithMetadata));
            CheckKeySet();

            var fields = PayloadFormat.ParseBinary(
                encryptedDataWithMetadata, GetAlgorithmId(), _fieldCount, nameof(encryptedDataWithMetadata));

            if (fields[0].Length != _ivSize ||
                fields[1].Length != GetTagSize() ||
                fields[2].Length == 0 ||
                fields[2].Length % _blockSize != 0)
            {
                throw PayloadFormat.CreateInvalidPayloadException(nameof(encryptedDataWithMetadata));
            }

            var iv = PayloadFormat.GetField(encryptedDataWithMetadata, fields[0]);
            var tag = PayloadFormat.GetField(encryptedDataWithMetadata, fields[1]);
            var ciphertext = PayloadFormat.GetField(encryptedDataWithMetadata, fields[2]);

            // Must come before the decryption: revealing padding errors of unauthenticated content
            // would allow it to be decrypted without the key (padding oracle).
            if (!CryptographyHelper.FixedTimeEquals(ComputeTag(associatedData, iv, ciphertext), tag))
            {
                throw new CryptographicException(LibraryResources.Validation_AuthenticationTagMismatch);
            }

            using (var aes = CreateAes(iv))
            using (var decryptor = aes.CreateDecryptor())
            {
                return decryptor.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
            }
        }

        public string DecryptText(string encryptedTextWithMetadata)
            => DecryptText(encryptedTextWithMetadata, null);

        public string DecryptText(string encryptedTextWithMetadata, byte[] associatedData)
        {
            CheckInputText(encryptedTextWithMetadata, nameof(encryptedTextWithMetadata));

            var (_, fields) = PayloadFormat.ParseString(
                encryptedTextWithMetadata, GetAlgorithmName(), _fieldCount, hasParameters: false, nameof(encryptedTextWithMetadata));

            var payload = PayloadFormat.BuildBinary(GetAlgorithmId(), fields);

            return DecryptData(payload, associatedData).ToUTF8String();
        }

        #endregion Decryption


        #region Async

        public Task<byte[]> EncryptDataAsync(byte[] data, CancellationToken cancellationToken = default)
            => EncryptDataAsync(data, null, cancellationToken);

        public Task<byte[]> EncryptDataAsync(byte[] data, byte[] associatedData, CancellationToken cancellationToken = default)
            => Task.Run(() => EncryptData(data, associatedData), cancellationToken);

        public Task<string> EncryptTextAsync(string text, CancellationToken cancellationToken = default)
            => EncryptTextAsync(text, null, cancellationToken);

        public Task<string> EncryptTextAsync(string text, byte[] associatedData, CancellationToken cancellationToken = default)
            => Task.Run(() => EncryptText(text, associatedData), cancellationToken);

        public Task<byte[]> DecryptDataAsync(byte[] encryptedDataWithMetadata, CancellationToken cancellationToken = default)
            => DecryptDataAsync(encryptedDataWithMetadata, null, cancellationToken);

        public Task<byte[]> DecryptDataAsync(byte[] encryptedDataWithMetadata, byte[] associatedData, CancellationToken cancellationToken = default)
            => Task.Run(() => DecryptData(encryptedDataWithMetadata, associatedData), cancellationToken);

        public Task<string> DecryptTextAsync(string encryptedTextWithMetadata, CancellationToken cancellationToken = default)
            => DecryptTextAsync(encryptedTextWithMetadata, null, cancellationToken);

        public Task<string> DecryptTextAsync(string encryptedTextWithMetadata, byte[] associatedData, CancellationToken cancellationToken = default)
            => Task.Run(() => DecryptText(encryptedTextWithMetadata, associatedData), cancellationToken);

        #endregion Async


        #region Key set/update

        public void SetOrUpdateKey(byte[] key)
        {
            AesHelper.ValidateAESKey(key, _aesKeySize);

            // Only the derived keys are kept, so mutations to the caller's array do not affect the keys in use.
            ReplaceKeys(key);
        }

        public void SetOrUpdateKey(string encodedKey)
        {
            var newKey = _encoder.Decode(encodedKey);

            AesHelper.ValidateAESKey(newKey, _aesKeySize);

            ReplaceKeys(newKey);

            Array.Clear(newKey, 0, newKey.Length);
        }

        #endregion Key set/update


        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            ClearKeys();

            _disposed = true;
        }

        #endregion Public methods


        #region Private methods

        private byte GetAlgorithmId()
        {
            switch (_aesKeySize)
            {
                case AesKeySizes.KeySize128Bits:
                    return PayloadAlgorithms.Aes128CbcHmacSha256;
                case AesKeySizes.KeySize192Bits:
                    return PayloadAlgorithms.Aes192CbcHmacSha384;
                default:
                    return PayloadAlgorithms.Aes256CbcHmacSha512;
            }
        }

        private string GetAlgorithmName()
        {
            switch (_aesKeySize)
            {
                case AesKeySizes.KeySize128Bits:
                    return PayloadAlgorithms.Aes128CbcHmacSha256Name;
                case AesKeySizes.KeySize192Bits:
                    return PayloadAlgorithms.Aes192CbcHmacSha384Name;
                default:
                    return PayloadAlgorithms.Aes256CbcHmacSha512Name;
            }
        }

        private HashAlgorithmKind GetHashAlgorithmKind()
        {
            switch (_aesKeySize)
            {
                case AesKeySizes.KeySize128Bits:
                    return HashAlgorithmKind.SHA256;
                case AesKeySizes.KeySize192Bits:
                    return HashAlgorithmKind.SHA384;
                default:
                    return HashAlgorithmKind.SHA512;
            }
        }

        /// <summary>
        /// The tag is the first half of the HMAC (RFC 7518), which is always the same size as the AES key.
        /// </summary>
        private int GetTagSize()
            => _aesKeySize.ToBytesSize();

        private System.Security.Cryptography.Aes CreateAes(byte[] iv)
        {
            var aes = System.Security.Cryptography.Aes.Create();

            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = _encryptionKey;
            aes.IV = iv;

            return aes;
        }

        private HMAC CreateHmac()
        {
            switch (_aesKeySize)
            {
                case AesKeySizes.KeySize128Bits:
                    return new HMACSHA256(_macKey);
                case AesKeySizes.KeySize192Bits:
                    return new HMACSHA384(_macKey);
                default:
                    return new HMACSHA512(_macKey);
            }
        }

        /// <summary>
        /// HMAC(associated data | iv | ciphertext | size of the associated data in bits, as a big-endian 64-bit integer), truncated.
        /// </summary>
        private byte[] ComputeTag(byte[] associatedData, byte[] iv, byte[] ciphertext)
        {
            var associatedDataBitsSize = (associatedData?.Length ?? 0) * (long)ConstantValues.BitsPerByte;
            var associatedDataBitsSizeBytes = new byte[sizeof(long)];

            for (var index = 0; index < associatedDataBitsSizeBytes.Length; index++)
            {
                associatedDataBitsSizeBytes[associatedDataBitsSizeBytes.Length - 1 - index] =
                    (byte)(associatedDataBitsSize >> (index * ConstantValues.BitsPerByte));
            }

            using (var hmac = CreateHmac())
            {
                if (associatedData != null)
                {
                    hmac.TransformBlock(associatedData, 0, associatedData.Length, null, 0);
                }

                hmac.TransformBlock(iv, 0, iv.Length, null, 0);
                hmac.TransformBlock(ciphertext, 0, ciphertext.Length, null, 0);
                hmac.TransformFinalBlock(associatedDataBitsSizeBytes, 0, associatedDataBitsSizeBytes.Length);

                var tag = new byte[GetTagSize()];

                Array.Copy(hmac.Hash, tag, tag.Length);

                return tag;
            }
        }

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

        private void CheckKeySet()
        {
            if (_encryptionKey == null || _encryptionKey.Length == 0)
            {
                throw new CryptographicException(LibraryResources.Validation_AESKeyNotSet);
            }
        }

        private void ReplaceKeys(byte[] newKey)
        {
            var keySize = _aesKeySize.ToBytesSize();
            var derivedKeys = new Hkdf(_encoder, GetHashAlgorithmKind()).DeriveKey(
                newKey, keySize * 2, info: GetAlgorithmName().ToUTF8Bytes());

            ClearKeys();

            // Same order of RFC 7518: MAC key | encryption key.
            _macKey = new byte[keySize];
            _encryptionKey = new byte[keySize];

            Array.Copy(derivedKeys, 0, _macKey, 0, keySize);
            Array.Copy(derivedKeys, keySize, _encryptionKey, 0, keySize);
            Array.Clear(derivedKeys, 0, derivedKeys.Length);
        }

        private void ClearKeys()
        {
            if (_encryptionKey != null)
            {
                Array.Clear(_macKey, 0, _macKey.Length);
                Array.Clear(_encryptionKey, 0, _encryptionKey.Length);

                _macKey = null;
                _encryptionKey = null;
            }
        }

        #endregion Private methods
    }
}
