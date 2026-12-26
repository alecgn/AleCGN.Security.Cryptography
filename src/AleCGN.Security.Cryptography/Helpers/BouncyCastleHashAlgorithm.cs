using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Security.Cryptography;

namespace AleCGN.Security.Cryptography.Helpers
{
    /// <summary>
    /// Exposes BouncyCastle digests and HMACs as <see cref="HashAlgorithm"/>, for the algorithms that are not
    /// natively available in all supported frameworks and operating systems.
    /// </summary>
    internal sealed class BouncyCastleHashAlgorithm : HashAlgorithm
    {
        private readonly Action<byte[], int, int> _update;
        private readonly Action<byte[]> _doFinal;
        private readonly Action _reset;

        internal BouncyCastleHashAlgorithm(IDigest digest)
        {
            HashSizeValue = digest.GetDigestSize() * 8;
            _update = digest.BlockUpdate;
            _doFinal = output => digest.DoFinal(output, 0);
            _reset = digest.Reset;
        }

        internal BouncyCastleHashAlgorithm(IDigest digest, byte[] hmacKey)
        {
            var hmac = new HMac(digest);

            hmac.Init(new KeyParameter(hmacKey));

            HashSizeValue = hmac.GetMacSize() * 8;
            _update = hmac.BlockUpdate;
            _doFinal = output => hmac.DoFinal(output, 0);
            _reset = hmac.Reset;
        }

        public override void Initialize()
            => _reset();

        protected override void HashCore(byte[] array, int ibStart, int cbSize)
            => _update(array, ibStart, cbSize);

        protected override byte[] HashFinal()
        {
            var hash = new byte[HashSizeValue / 8];

            _doFinal(hash);

            return hash;
        }
    }
}
