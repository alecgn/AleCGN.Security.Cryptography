namespace AleCGN.Security.Cryptography.Encryption.Algorithms.ChaCha20
{
    /// <summary>
    /// HChaCha20 (draft-irtf-cfrg-xchacha, section 2.2): the ChaCha20 permutation used as a key derivation function.
    /// </summary>
    internal static class HChaCha20
    {
        private const int _doubleRounds = 10;

        /// <param name="key">The 32-byte key.</param>
        /// <param name="nonce">Only the first 16 bytes are used.</param>
        internal static byte[] DeriveSubkey(byte[] key, byte[] nonce)
        {
            var state = new uint[16];

            // "expand 32-byte k"
            state[0] = 0x61707865;
            state[1] = 0x3320646e;
            state[2] = 0x79622d32;
            state[3] = 0x6b206574;

            for (var index = 0; index < 8; index++)
            {
                state[4 + index] = ReadLittleEndian(key, index * 4);
            }

            for (var index = 0; index < 4; index++)
            {
                state[12 + index] = ReadLittleEndian(nonce, index * 4);
            }

            for (var round = 0; round < _doubleRounds; round++)
            {
                QuarterRound(state, 0, 4, 8, 12);
                QuarterRound(state, 1, 5, 9, 13);
                QuarterRound(state, 2, 6, 10, 14);
                QuarterRound(state, 3, 7, 11, 15);
                QuarterRound(state, 0, 5, 10, 15);
                QuarterRound(state, 1, 6, 11, 12);
                QuarterRound(state, 2, 7, 8, 13);
                QuarterRound(state, 3, 4, 9, 14);
            }

            var subkey = new byte[32];

            for (var index = 0; index < 4; index++)
            {
                WriteLittleEndian(state[index], subkey, index * 4);
                WriteLittleEndian(state[12 + index], subkey, 16 + (index * 4));
            }

            return subkey;
        }

        private static void QuarterRound(uint[] state, int a, int b, int c, int d)
        {
            unchecked
            {
                state[a] += state[b];
                state[d] = RotateLeft(state[d] ^ state[a], 16);
                state[c] += state[d];
                state[b] = RotateLeft(state[b] ^ state[c], 12);
                state[a] += state[b];
                state[d] = RotateLeft(state[d] ^ state[a], 8);
                state[c] += state[d];
                state[b] = RotateLeft(state[b] ^ state[c], 7);
            }
        }

        private static uint RotateLeft(uint value, int bits)
            => (value << bits) | (value >> (32 - bits));

        private static uint ReadLittleEndian(byte[] data, int offset)
            => data[offset] | ((uint)data[offset + 1] << 8) | ((uint)data[offset + 2] << 16) | ((uint)data[offset + 3] << 24);

        private static void WriteLittleEndian(uint value, byte[] data, int offset)
        {
            data[offset] = (byte)value;
            data[offset + 1] = (byte)(value >> 8);
            data[offset + 2] = (byte)(value >> 16);
            data[offset + 3] = (byte)(value >> 24);
        }
    }
}
