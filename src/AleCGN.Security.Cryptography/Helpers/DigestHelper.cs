using AleCGN.Security.Cryptography.Hash;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using System.Security.Cryptography;

namespace AleCGN.Security.Cryptography.Helpers
{
    internal static class DigestHelper
    {
        internal static IDigest CreateDigest(HashAlgorithmKind hashAlgorithmKind)
        {
            switch (hashAlgorithmKind)
            {
                case HashAlgorithmKind.MD5:
                    return new MD5Digest();
                case HashAlgorithmKind.SHA1:
                    return new Sha1Digest();
                case HashAlgorithmKind.SHA256:
                    return new Sha256Digest();
                case HashAlgorithmKind.SHA384:
                    return new Sha384Digest();
                case HashAlgorithmKind.SHA512:
                    return new Sha512Digest();
                case HashAlgorithmKind.SHA3_256:
                    return new Sha3Digest(256);
                case HashAlgorithmKind.SHA3_384:
                    return new Sha3Digest(384);
                case HashAlgorithmKind.SHA3_512:
                    return new Sha3Digest(512);
                case HashAlgorithmKind.BLAKE2b:
                    return new Blake2bDigest(512);
                case HashAlgorithmKind.BLAKE3:
                    return new Blake3Digest(256);
                default:
                    throw new CryptographicException($"Unsupported hash algorithm: {hashAlgorithmKind}.");
            }
        }

        /// <summary>
        /// Digest to be used inside another algorithm (HMAC, HKDF, RSA, ...). There are no standards for these
        /// combinations with the BLAKE family, so they are rejected.
        /// </summary>
        internal static IDigest CreateInnerDigest(HashAlgorithmKind hashAlgorithmKind)
        {
            if (hashAlgorithmKind == HashAlgorithmKind.BLAKE2b || hashAlgorithmKind == HashAlgorithmKind.BLAKE3)
            {
                throw new CryptographicException($"Unsupported hash algorithm for this operation: {hashAlgorithmKind}.");
            }

            return CreateDigest(hashAlgorithmKind);
        }

        internal static string GetAlgorithmToken(HashAlgorithmKind hashAlgorithmKind)
        {
            switch (hashAlgorithmKind)
            {
                case HashAlgorithmKind.MD5:
                    return "md5";
                case HashAlgorithmKind.SHA1:
                    return "sha1";
                case HashAlgorithmKind.SHA256:
                    return "sha256";
                case HashAlgorithmKind.SHA384:
                    return "sha384";
                case HashAlgorithmKind.SHA512:
                    return "sha512";
                case HashAlgorithmKind.SHA3_256:
                    return "sha3-256";
                case HashAlgorithmKind.SHA3_384:
                    return "sha3-384";
                case HashAlgorithmKind.SHA3_512:
                    return "sha3-512";
                case HashAlgorithmKind.BLAKE2b:
                    return "blake2b";
                case HashAlgorithmKind.BLAKE3:
                    return "blake3";
                default:
                    throw new CryptographicException($"Unsupported hash algorithm: {hashAlgorithmKind}.");
            }
        }

        internal static HashAlgorithmName GetHashAlgorithmName(HashAlgorithmKind hashAlgorithmKind)
        {
            switch (hashAlgorithmKind)
            {
                case HashAlgorithmKind.MD5:
                    return HashAlgorithmName.MD5;
                case HashAlgorithmKind.SHA1:
                    return HashAlgorithmName.SHA1;
                case HashAlgorithmKind.SHA256:
                    return HashAlgorithmName.SHA256;
                case HashAlgorithmKind.SHA384:
                    return HashAlgorithmName.SHA384;
                case HashAlgorithmKind.SHA512:
                    return HashAlgorithmName.SHA512;
                default:
                    throw new CryptographicException($"Unsupported hash algorithm: {hashAlgorithmKind}.");
            }
        }
    }
}
