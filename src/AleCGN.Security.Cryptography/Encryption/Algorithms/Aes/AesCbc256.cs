using AleCGN.Security.Cryptography.Encoders;

namespace AleCGN.Security.Cryptography.Encryption.Algorithms.Aes
{
    public class AesCbc256 : AesCbcBase, IAesCbc256
    {
        private const AesKeySizes _aesKeySize = AesKeySizes.KeySize256Bits;


        public AesCbc256(IEncoder encoder) : base(_aesKeySize, encoder) { }

        public AesCbc256(IEncoder encoder, byte[] key) : base(_aesKeySize, encoder, key) { }

        public AesCbc256(IEncoder encoder, string encodedKey) : base(_aesKeySize, encoder, encodedKey) { }
    }
}