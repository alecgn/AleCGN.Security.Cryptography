namespace AleCGN.Security.Cryptography.Hash
{
    /// <summary>
    /// The values are part of the RSA and signature payloads: never change them, only append new ones.
    /// </summary>
    public enum HashAlgorithmKind
    {
        MD5,
        SHA1,
        SHA256,
        SHA384,
        SHA512,
        SHA3_256,
        SHA3_384,
        SHA3_512,
        BLAKE2b,
        BLAKE3
    }
}
