using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;

namespace AleCGN.Security.Cryptography.Hmac
{
    public class HMACSHA3_512 : HmacBase, IHMACSHA3_512
    {
        public HMACSHA3_512(IEncoder encoder) : base(encoder, HashAlgorithmKind.SHA3_512) { }

        public HMACSHA3_512(IEncoder encoder, byte[] key) : base(encoder, HashAlgorithmKind.SHA3_512, key) { }

        public HMACSHA3_512(IEncoder encoder, string encodedKey) : base(encoder, HashAlgorithmKind.SHA3_512, encodedKey) { }
    }
}
