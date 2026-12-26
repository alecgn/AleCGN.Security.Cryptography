using AleCGN.Security.Cryptography.Encoders;

namespace AleCGN.Security.Cryptography.Encryption.Algorithms.Aes
{
    public class AesCbc128 : AesCbcBase, IAesCbc128
    {
        private const AesKeySizes _aesKeySize = AesKeySizes.KeySize128Bits;

        
        public AesCbc128(IEncoder encoder) : base(_aesKeySize, encoder) { }

        public AesCbc128(IEncoder encoder, byte[] key) : base(_aesKeySize, encoder, key) { }

        public AesCbc128(IEncoder encoder, string encodedKey) : base(_aesKeySize, encoder, encodedKey) { }
    }
}