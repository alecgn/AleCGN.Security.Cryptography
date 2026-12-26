using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;

namespace AleCGN.Security.Cryptography.Hmac
{
    public class HMACSHA3_384 : HmacBase, IHMACSHA3_384
    {
        public HMACSHA3_384(IEncoder encoder) : base(encoder, HashAlgorithmKind.SHA3_384) { }

        public HMACSHA3_384(IEncoder encoder, byte[] key) : base(encoder, HashAlgorithmKind.SHA3_384, key) { }

        public HMACSHA3_384(IEncoder encoder, string encodedKey) : base(encoder, HashAlgorithmKind.SHA3_384, encodedKey) { }
    }
}
