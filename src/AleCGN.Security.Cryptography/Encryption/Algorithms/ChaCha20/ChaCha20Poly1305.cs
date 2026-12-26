using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Helpers;

namespace AleCGN.Security.Cryptography.Encryption.Algorithms.ChaCha20
{
    /// <summary>
    /// ChaCha20-Poly1305 (RFC 8439) authenticated encryption with a 256-bit key.
    /// A good alternative to AES-GCM on hardware without AES acceleration.
    /// </summary>
    public class ChaCha20Poly1305 : ChaCha20Poly1305Base, IChaCha20Poly1305
    {
        private const int _nonceSize = 12;

        public ChaCha20Poly1305(IEncoder encoder)
            : base(encoder, _nonceSize, PayloadAlgorithms.ChaCha20Poly1305, PayloadAlgorithms.ChaCha20Poly1305Name) { }

        public ChaCha20Poly1305(IEncoder encoder, byte[] key) : this(encoder)
        {
            SetOrUpdateKey(key);
        }

        public ChaCha20Poly1305(IEncoder encoder, string encodedKey) : this(encoder)
        {
            SetOrUpdateKey(encodedKey);
        }
    }
}
