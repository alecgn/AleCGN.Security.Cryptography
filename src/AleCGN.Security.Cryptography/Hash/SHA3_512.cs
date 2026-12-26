using AleCGN.Security.Cryptography.Encoders;

namespace AleCGN.Security.Cryptography.Hash
{
    /// <summary>
    /// SHA3-512 (FIPS 202).
    /// </summary>
    public class SHA3_512 : HashBase, ISHA3_512
    {
        public SHA3_512(IEncoder encoder) : base(encoder, HashAlgorithmKind.SHA3_512) { }
    }
}
