using AleCGN.Security.Cryptography.Encoders;

namespace AleCGN.Security.Cryptography.Hash
{
    /// <summary>
    /// BLAKE3 with 256-bit output.
    /// </summary>
    public class BLAKE3 : HashBase, IBLAKE3
    {
        public BLAKE3(IEncoder encoder) : base(encoder, HashAlgorithmKind.BLAKE3) { }
    }
}
