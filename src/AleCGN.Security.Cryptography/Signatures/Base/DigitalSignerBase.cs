using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encoders.Extensions;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Helpers;
using AleCGN.Security.Cryptography.Resources;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.Signatures
{
    public abstract class DigitalSignerBase : IDigitalSigner
    {
        private readonly IEncoder _encoder;
        private readonly HashAlgorithmKind _hashAlgorithmKind;
        private readonly AsymmetricKeyParameter _publicKey;
        private readonly AsymmetricKeyParameter _privateKey;

        protected DigitalSignerBase(IEncoder encoder, string privateKeyPem, string publicKeyPem, HashAlgorithmKind hashAlgorithmKind)
        {
            _encoder = encoder;
            _hashAlgorithmKind = hashAlgorithmKind;

            if (!string.IsNullOrWhiteSpace(privateKeyPem))
            {
                _privateKey = CheckKeyType(PemKeyHelper.ReadPrivateKey(privateKeyPem, nameof(privateKeyPem)), nameof(privateKeyPem));
            }

            if (!string.IsNullOrWhiteSpace(publicKeyPem))
            {
                _publicKey = CheckKeyType(PemKeyHelper.ReadPublicKey(publicKeyPem, nameof(publicKeyPem)), nameof(publicKeyPem));
            }
        }

        protected HashAlgorithmKind HashAlgorithm => _hashAlgorithmKind;

        protected abstract byte AlgorithmId { get; }

        protected abstract string AlgorithmFamilyName { get; }

        protected abstract ISigner CreateSigner();

        internal virtual bool IsSupportedKey(AsymmetricKeyParameter key)
            => true;

        /// <summary>
        /// The forms of the algorithm accepted in the verification for a key. The first one signs data and texts and the
        /// last one signs files; they differ in algorithms that cannot process the content in blocks by themselves.
        /// </summary>
        internal virtual SignatureVariant[] GetVariants(AsymmetricKeyParameter key)
            => new[]
            {
                new SignatureVariant(
                    (byte)_hashAlgorithmKind,
                    AlgorithmFamilyName + "-" + DigestHelper.GetAlgorithmToken(_hashAlgorithmKind),
                    CreateSigner)
            };

        public byte[] SignData(byte[] data)
        {
            CheckInputData(data, nameof(data));

            var variant = GetSigningVariant(forFile: false);

            // Self-describing envelope: variant (digest, parameter set or mode) | signature.
            return PayloadFormat.BuildBinary(AlgorithmId, new[] { variant.Id }, SignCore(variant, data));
        }

        public string SignText(string text)
        {
            CheckInputText(text, nameof(text));

            var variant = GetSigningVariant(forFile: false);

            return PayloadFormat.BuildString(variant.Name, null, SignCore(variant, text.ToUTF8Bytes()));
        }

        public bool VerifySignature(byte[] data, byte[] signature)
        {
            CheckInputData(data, nameof(data));
            CheckInputData(signature, nameof(signature));
            CheckPublicKeySet();

            return TryParseSignature(signature, out var variant, out var rawSignature) && VerifyCore(variant, data, rawSignature);
        }

        public bool VerifyTextSignature(string text, string encodedSignature)
        {
            CheckInputText(text, nameof(text));
            CheckInputText(encodedSignature, nameof(encodedSignature));
            CheckPublicKeySet();

            foreach (var variant in GetVariants(_publicKey))
            {
                byte[][] fields;

                try
                {
                    (_, fields) = PayloadFormat.ParseString(
                        encodedSignature, variant.Name, 1, hasParameters: false, nameof(encodedSignature));
                }
                catch (ArgumentException)
                {
                    // Malformed signatures must fail verification, not throw.
                    continue;
                }

                return VerifyCore(variant, text.ToUTF8Bytes(), fields[0]);
            }

            return false;
        }

        public byte[] SignFile(string filePath, int bufferSizeInKB = 64)
            => SignFileInternalAsync(filePath, bufferSizeInKB, null, CancellationToken.None, runSynchronously: true)
                .GetAwaiter().GetResult();

        public bool VerifyFileSignature(string filePath, byte[] signature, int bufferSizeInKB = 64)
            => VerifyFileSignatureInternalAsync(filePath, signature, bufferSizeInKB, null, CancellationToken.None, runSynchronously: true)
                .GetAwaiter().GetResult();

        public Task<byte[]> SignDataAsync(byte[] data, CancellationToken cancellationToken = default)
            => Task.Run(() => SignData(data), cancellationToken);

        public Task<string> SignTextAsync(string text, CancellationToken cancellationToken = default)
            => Task.Run(() => SignText(text), cancellationToken);

        public Task<bool> VerifySignatureAsync(byte[] data, byte[] signature, CancellationToken cancellationToken = default)
            => Task.Run(() => VerifySignature(data, signature), cancellationToken);

        public Task<bool> VerifyTextSignatureAsync(string text, string encodedSignature, CancellationToken cancellationToken = default)
            => Task.Run(() => VerifyTextSignature(text, encodedSignature), cancellationToken);

        public Task<byte[]> SignFileAsync(
            string filePath,
            int bufferSizeInKB = 64,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default)
            => SignFileInternalAsync(filePath, bufferSizeInKB, progress, cancellationToken, runSynchronously: false);

        public Task<bool> VerifyFileSignatureAsync(
            string filePath,
            byte[] signature,
            int bufferSizeInKB = 64,
            IProgress<int> progress = null,
            CancellationToken cancellationToken = default)
            => VerifyFileSignatureInternalAsync(filePath, signature, bufferSizeInKB, progress, cancellationToken, runSynchronously: false);

        private async Task<byte[]> SignFileInternalAsync(
            string filePath, int bufferSizeInKB, IProgress<int> progress, CancellationToken cancellationToken, bool runSynchronously)
        {
            var bufferSize = FileStreamHelper.GetSizeInBytes(bufferSizeInKB, nameof(bufferSizeInKB));

            using (var fileStream = FileStreamHelper.OpenInputFile(filePath, bufferSize, runSynchronously, nameof(filePath)))
            {
                var variant = GetSigningVariant(forFile: true);
                var signer = CreateInitializedSigner(variant, forSigning: true);

                await UpdateWithFileAsync(signer, fileStream, bufferSize, progress, cancellationToken, runSynchronously).ConfigureAwait(false);

                return PayloadFormat.BuildBinary(AlgorithmId, new[] { variant.Id }, signer.GenerateSignature());
            }
        }

        private async Task<bool> VerifyFileSignatureInternalAsync(
            string filePath, byte[] signature, int bufferSizeInKB, IProgress<int> progress, CancellationToken cancellationToken, bool runSynchronously)
        {
            var bufferSize = FileStreamHelper.GetSizeInBytes(bufferSizeInKB, nameof(bufferSizeInKB));

            CheckInputData(signature, nameof(signature));
            CheckPublicKeySet();

            using (var fileStream = FileStreamHelper.OpenInputFile(filePath, bufferSize, runSynchronously, nameof(filePath)))
            {
                if (!TryParseSignature(signature, out var variant, out var rawSignature))
                {
                    return false;
                }

                var signer = CreateInitializedSigner(variant, forSigning: false);

                await UpdateWithFileAsync(signer, fileStream, bufferSize, progress, cancellationToken, runSynchronously).ConfigureAwait(false);

                return VerifyRawSignature(signer, rawSignature);
            }
        }

        private static async Task UpdateWithFileAsync(
            ISigner signer, Stream fileStream, int bufferSize, IProgress<int> progress, CancellationToken cancellationToken, bool runSynchronously)
        {
            var buffer = new byte[bufferSize];
            var percentageDone = 0;

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var bytesRead = await FileStreamHelper.ReadExactlyAsync(
                    fileStream, buffer, buffer.Length, cancellationToken, runSynchronously).ConfigureAwait(false);

                if (bytesRead == 0)
                {
                    break;
                }

                signer.BlockUpdate(buffer, 0, bytesRead);

                FileStreamHelper.ReportProgress(
                    fileStream.Length, fileStream.Length - fileStream.Position, ref percentageDone, progress);
            }
        }

        private bool TryParseSignature(byte[] signature, out SignatureVariant variant, out byte[] rawSignature)
        {
            variant = null;
            rawSignature = null;

            (int Offset, int Length)[] fields;

            try
            {
                fields = PayloadFormat.ParseBinary(signature, AlgorithmId, 2, nameof(signature));
            }
            catch (ArgumentException)
            {
                // Malformed signatures must fail verification, not throw.
                return false;
            }

            if (fields[0].Length != 1)
            {
                return false;
            }

            variant = Array.Find(GetVariants(_publicKey), candidate => candidate.Id == signature[fields[0].Offset]);
            rawSignature = PayloadFormat.GetField(signature, fields[1]);

            return variant != null;
        }

        private SignatureVariant GetSigningVariant(bool forFile)
        {
            if (_privateKey is null)
            {
                throw new CryptographicException(LibraryResources.Validation_PrivateKeyNotSet);
            }

            var variants = GetVariants(_privateKey);

            return variants[forFile ? variants.Length - 1 : 0];
        }

        private void CheckPublicKeySet()
        {
            if (_publicKey is null)
            {
                throw new CryptographicException(LibraryResources.Validation_PublicKeyNotSet);
            }
        }

        private AsymmetricKeyParameter CheckKeyType(AsymmetricKeyParameter key, string paramName)
            => IsSupportedKey(key)
                ? key
                : throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKeyType, paramName);

        private ISigner CreateInitializedSigner(SignatureVariant variant, bool forSigning)
        {
            var signer = variant.CreateSigner();

            var key = forSigning ? _privateKey : _publicKey;

            signer.Init(
                forSigning,
                forSigning && !variant.IsDeterministic ? (ICipherParameters)new ParametersWithRandom(key, SystemSecureRandom.Instance) : key);

            return signer;
        }

        private byte[] SignCore(SignatureVariant variant, byte[] data)
        {
            var signer = CreateInitializedSigner(variant, forSigning: true);

            signer.BlockUpdate(data, 0, data.Length);

            return signer.GenerateSignature();
        }

        private bool VerifyCore(SignatureVariant variant, byte[] data, byte[] rawSignature)
        {
            var signer = CreateInitializedSigner(variant, forSigning: false);

            signer.BlockUpdate(data, 0, data.Length);

            return VerifyRawSignature(signer, rawSignature);
        }

        private static bool VerifyRawSignature(ISigner signer, byte[] rawSignature)
        {
            try
            {
                return signer.VerifySignature(rawSignature);
            }
            catch
            {
                return false;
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
    }
}
