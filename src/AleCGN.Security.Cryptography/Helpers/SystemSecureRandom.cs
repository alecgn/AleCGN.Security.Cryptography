using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;

namespace AleCGN.Security.Cryptography.Helpers
{
    /// <summary>
    /// Makes BouncyCastle use the random number generator of the operating system directly, as the rest of the library
    /// does, instead of its own generator (which is only seeded by the system and is not one of the NIST SP 800-90A designs).
    /// </summary>
    internal static class SystemSecureRandom
    {
        internal static SecureRandom Instance { get; } = new SecureRandom(new SystemRandomGenerator());

        private sealed class SystemRandomGenerator : IRandomGenerator
        {
            public void AddSeedMaterial(byte[] seed)
            {
                // The operating system manages its own entropy.
            }

            public void AddSeedMaterial(long seed)
            {
            }

#if !NETSTANDARD2_0
            public void AddSeedMaterial(System.ReadOnlySpan<byte> seed)
            {
            }

            public void NextBytes(System.Span<byte> bytes)
                => System.Security.Cryptography.RandomNumberGenerator.Fill(bytes);
#endif

            public void NextBytes(byte[] bytes)
                => NextBytes(bytes, 0, bytes.Length);

            public void NextBytes(byte[] bytes, int start, int len)
                => System.Array.Copy(CryptographyHelper.GenerateSecureRandomBytes(len), 0, bytes, start, len);
        }
    }
}
