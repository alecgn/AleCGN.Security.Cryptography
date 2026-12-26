using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Helpers;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using System;

namespace AleCGN.Security.Cryptography.KeyEncapsulation
{
    /// <summary>
    /// X-Wing hybrid key encapsulation (draft-connolly-cfrg-xwing-kem): combines X25519 and ML-KEM-768, so the secret
    /// remains safe if either of them is broken. Recommended while post-quantum algorithms are recent.
    /// Keys are provided as PEM-encoded strings (use <see cref="XWingKeyPairHelper"/> to generate them); the public key
    /// is required to encapsulate, the private key to decapsulate.
    /// Decapsulating a modified key does not throw: by design, it results in an unrelated secret.
    /// </summary>
    public class XWing : KeyEncapsulationBase, IXWing
    {
        internal const int PrivateKeySize = 32;
        internal const int PublicKeySize = _mlKemPublicKeySize + _x25519Size;

        private const int _mlKemPublicKeySize = 1184;
        private const int _mlKemEncapsulatedKeySize = 1088;
        private const int _mlKemSeedSize = 64;
        private const int _x25519Size = 32;
        private const int _sharedSecretSize = 32;

        // The ASCII art of an X-Wing: \.//^\
        private static readonly byte[] _label = { 0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C };

        private readonly byte[] _publicKey;
        private readonly byte[] _privateKey;

        public XWing(IEncoder encoder, string publicKeyPem = null, string privateKeyPem = null) : base(encoder)
        {
            if (!string.IsNullOrWhiteSpace(publicKeyPem))
            {
                _publicKey = XWingPemHelper.ReadPublicKey(publicKeyPem, nameof(publicKeyPem));
            }

            if (!string.IsNullOrWhiteSpace(privateKeyPem))
            {
                _privateKey = XWingPemHelper.ReadPrivateKey(privateKeyPem, nameof(privateKeyPem));
            }
        }

        public override string AlgorithmName => "x-wing";

        public override byte[] Encapsulate(out byte[] sharedSecret)
        {
            if (_publicKey is null)
            {
                throw CreatePublicKeyNotSetException();
            }

            var mlKemPublicKey = MLKemPublicKeyParameters.FromEncoding(
                MLKemParameters.ml_kem_768, GetRange(_publicKey, 0, _mlKemPublicKeySize));
            var x25519PublicKey = GetRange(_publicKey, _mlKemPublicKeySize, _x25519Size);
            var ephemeralPrivateKey = new X25519PrivateKeyParameters(CryptographyHelper.GenerateSecureRandomBytes(_x25519Size), 0);
            var ephemeralPublicKey = ephemeralPrivateKey.GeneratePublicKey().GetEncoded();
            var mlKemEncapsulatedKey = MlKem.EncapsulateCore(mlKemPublicKey, out var mlKemSecret);

            sharedSecret = Combine(
                mlKemSecret, Agree(ephemeralPrivateKey, x25519PublicKey), ephemeralPublicKey, x25519PublicKey);

            var encapsulatedKey = new byte[_mlKemEncapsulatedKeySize + _x25519Size];

            Array.Copy(mlKemEncapsulatedKey, encapsulatedKey, _mlKemEncapsulatedKeySize);
            Array.Copy(ephemeralPublicKey, 0, encapsulatedKey, _mlKemEncapsulatedKeySize, _x25519Size);

            return encapsulatedKey;
        }

        public override byte[] Decapsulate(byte[] encapsulatedKey)
        {
            if (_privateKey is null)
            {
                throw CreatePrivateKeyNotSetException();
            }

            CheckEncapsulatedKey(encapsulatedKey, _mlKemEncapsulatedKeySize + _x25519Size);

            var (mlKemPrivateKey, x25519PrivateKey) = ExpandPrivateKey(_privateKey);
            var ephemeralPublicKey = GetRange(encapsulatedKey, _mlKemEncapsulatedKeySize, _x25519Size);
            var mlKemSecret = MlKem.DecapsulateCore(mlKemPrivateKey, GetRange(encapsulatedKey, 0, _mlKemEncapsulatedKeySize));

            return Combine(
                mlKemSecret,
                Agree(x25519PrivateKey, ephemeralPublicKey),
                ephemeralPublicKey,
                x25519PrivateKey.GeneratePublicKey().GetEncoded());
        }

        internal static byte[] GetPublicKey(byte[] privateKey)
        {
            var (mlKemPrivateKey, x25519PrivateKey) = ExpandPrivateKey(privateKey);
            var publicKey = new byte[PublicKeySize];

            Array.Copy(mlKemPrivateKey.GetPublicKeyEncoded(), publicKey, _mlKemPublicKeySize);
            Array.Copy(x25519PrivateKey.GeneratePublicKey().GetEncoded(), 0, publicKey, _mlKemPublicKeySize, _x25519Size);

            return publicKey;
        }

        private static (MLKemPrivateKeyParameters MlKem, X25519PrivateKeyParameters X25519) ExpandPrivateKey(byte[] privateKey)
        {
            var expandedKey = new byte[_mlKemSeedSize + _x25519Size];
            var shake256 = new ShakeDigest(256);

            shake256.BlockUpdate(privateKey, 0, privateKey.Length);
            shake256.OutputFinal(expandedKey, 0, expandedKey.Length);

            return (
                MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, GetRange(expandedKey, 0, _mlKemSeedSize)),
                new X25519PrivateKeyParameters(expandedKey, _mlKemSeedSize));
        }

        /// <summary>
        /// X25519 without rejecting the all-zero result, as specified by X-Wing.
        /// </summary>
        private static byte[] Agree(X25519PrivateKeyParameters privateKey, byte[] publicKey)
        {
            var secret = new byte[_x25519Size];

            Org.BouncyCastle.Math.EC.Rfc7748.X25519.ScalarMult(privateKey.GetEncoded(), 0, publicKey, 0, secret, 0);

            return secret;
        }

        private static byte[] Combine(byte[] mlKemSecret, byte[] x25519Secret, byte[] ephemeralPublicKey, byte[] x25519PublicKey)
        {
            var sharedSecret = new byte[_sharedSecretSize];
            var sha3 = new Sha3Digest(256);

            foreach (var input in new[] { mlKemSecret, x25519Secret, ephemeralPublicKey, x25519PublicKey, _label })
            {
                sha3.BlockUpdate(input, 0, input.Length);
            }

            sha3.DoFinal(sharedSecret, 0);

            return sharedSecret;
        }

        private static byte[] GetRange(byte[] data, int offset, int count)
        {
            var range = new byte[count];

            Array.Copy(data, offset, range, 0, count);

            return range;
        }
    }
}
