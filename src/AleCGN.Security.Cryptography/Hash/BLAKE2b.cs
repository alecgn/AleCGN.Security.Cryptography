using AleCGN.Security.Cryptography.Encoders;

namespace AleCGN.Security.Cryptography.Hash
{
    /// <summary>
    /// BLAKE2b (RFC 7693) with 512-bit output.
    /// </summary>
    public class BLAKE2b : HashBase, IBLAKE2b
    {
        public BLAKE2b(IEncoder encoder) : base(encoder, HashAlgorithmKind.BLAKE2b) { }
    }
}
