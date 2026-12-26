using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;

namespace AleCGN.Security.Cryptography.Hmac
{
    public class HMACSHA3_256 : HmacBase, IHMACSHA3_256
    {
        public HMACSHA3_256(IEncoder encoder) : base(encoder, HashAlgorithmKind.SHA3_256) { }

        public HMACSHA3_256(IEncoder encoder, byte[] key) : base(encoder, HashAlgorithmKind.SHA3_256, key) { }

        public HMACSHA3_256(IEncoder encoder, string encodedKey) : base(encoder, HashAlgorithmKind.SHA3_256, encodedKey) { }
    }
}
