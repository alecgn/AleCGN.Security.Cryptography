using AleCGN.Security.Cryptography.Encoders;

namespace AleCGN.Security.Cryptography.Hash
{
    /// <summary>
    /// SHA3-384 (FIPS 202).
    /// </summary>
    public class SHA3_384 : HashBase, ISHA3_384
    {
        public SHA3_384(IEncoder encoder) : base(encoder, HashAlgorithmKind.SHA3_384) { }
    }
}
