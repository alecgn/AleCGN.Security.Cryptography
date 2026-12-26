using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.KeyDerivation;

namespace AleCGN.Security.Cryptography.CLI.Options
{
    internal static class Choices
    {
        public static readonly (string Name, EncoderBase Value)[] Encoders =
        [
            ("base64", new Base64Encoder()),
            ("base64url", new Base64UrlEncoder()),
            ("base32", new Base32Encoder()),
            ("hex", new HexadecimalEncoder())
        ];

        public static readonly (string Name, HashAlgorithmKind Value)[] HashAlgorithms =
        [
            ("md5", HashAlgorithmKind.MD5),
            ("sha1", HashAlgorithmKind.SHA1),
            ("sha256", HashAlgorithmKind.SHA256),
            ("sha384", HashAlgorithmKind.SHA384),
            ("sha512", HashAlgorithmKind.SHA512),
            ("sha3-256", HashAlgorithmKind.SHA3_256),
            ("sha3-384", HashAlgorithmKind.SHA3_384),
            ("sha3-512", HashAlgorithmKind.SHA3_512),
            ("blake2b", HashAlgorithmKind.BLAKE2b),
            ("blake3", HashAlgorithmKind.BLAKE3)
        ];

        /// <summary>
        /// Hash algorithms that can be used inside others (HMAC, HKDF, RSA and signatures).
        /// </summary>
        public static readonly (string Name, HashAlgorithmKind Value)[] InnerHashAlgorithms =
            [.. HashAlgorithms.Where(algorithm => algorithm.Value is not (HashAlgorithmKind.BLAKE2b or HashAlgorithmKind.BLAKE3))];

        public static readonly (string Name, Pbkdf2PseudoRandomFunction Value)[] PseudoRandomFunctions =
        [
            ("sha1", Pbkdf2PseudoRandomFunction.HMACSHA1),
            ("sha256", Pbkdf2PseudoRandomFunction.HMACSHA256),
            ("sha384", Pbkdf2PseudoRandomFunction.HMACSHA384),
            ("sha512", Pbkdf2PseudoRandomFunction.HMACSHA512)
        ];

        public static ChoiceOption<EncoderBase> CreateEncodingOption(string description, string? defaultChoice)
            => new("--encoding", "-e", description, Encoders, defaultChoice);
    }
}
