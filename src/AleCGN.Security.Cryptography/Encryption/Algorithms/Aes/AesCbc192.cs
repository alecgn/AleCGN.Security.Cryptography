using AleCGN.Security.Cryptography.Encoders;

namespace AleCGN.Security.Cryptography.Encryption.Algorithms.Aes
{
    public class AesCbc192 : AesCbcBase, IAesCbc192
    {
        private const AesKeySizes _aesKeySize = AesKeySizes.KeySize192Bits;


        public AesCbc192(IEncoder encoder) : base(_aesKeySize, encoder) { }

        public AesCbc192(IEncoder encoder, byte[] key) : base(_aesKeySize, encoder, key) { }

        public AesCbc192(IEncoder encoder, string encodedKey) : base(_aesKeySize, encoder, encodedKey) { }
    }
}