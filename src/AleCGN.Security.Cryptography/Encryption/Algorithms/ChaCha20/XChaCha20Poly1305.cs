using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Helpers;
using System;

namespace AleCGN.Security.Cryptography.Encryption.Algorithms.ChaCha20
{
    /// <summary>
    /// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) authenticated encryption with a 256-bit key and a 192-bit nonce:
    /// random nonces never collide in practice, so the number of encryptions with the same key is not a concern.
    /// The first 16 bytes of the nonce derive a subkey (HChaCha20), and ChaCha20-Poly1305 uses the remaining 8.
    /// </summary>
    public class XChaCha20Poly1305 : ChaCha20Poly1305Base, IXChaCha20Poly1305
    {
        private const int _nonceSize = 24;

        public XChaCha20Poly1305(IEncoder encoder)
            : base(encoder, _nonceSize, PayloadAlgorithms.XChaCha20Poly1305, PayloadAlgorithms.XChaCha20Poly1305Name) { }

        public XChaCha20Poly1305(IEncoder encoder, byte[] key) : this(encoder)
        {
            SetOrUpdateKey(key);
        }

        public XChaCha20Poly1305(IEncoder encoder, string encodedKey) : this(encoder)
        {
            SetOrUpdateKey(encodedKey);
        }

        internal override (byte[] Key, byte[] Nonce) GetCipherKeyAndNonce(byte[] key, byte[] nonce)
        {
            var cipherNonce = new byte[12]; // 4 zero bytes | last 8 bytes of the nonce

            Array.Copy(nonce, 16, cipherNonce, 4, 8);

            return (HChaCha20.DeriveSubkey(key, nonce), cipherNonce);
        }
    }
}
