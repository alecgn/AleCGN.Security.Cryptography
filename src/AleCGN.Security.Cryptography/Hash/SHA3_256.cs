using AleCGN.Security.Cryptography.Encoders;

namespace AleCGN.Security.Cryptography.Hash
{
    /// <summary>
    /// SHA3-256 (FIPS 202).
    /// </summary>
    public class SHA3_256 : HashBase, ISHA3_256
    {
        public SHA3_256(IEncoder encoder) : base(encoder, HashAlgorithmKind.SHA3_256) { }
    }
}
