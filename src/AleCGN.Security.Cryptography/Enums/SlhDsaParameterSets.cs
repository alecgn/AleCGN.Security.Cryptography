namespace AleCGN.Security.Cryptography
{
    /// <summary>
    /// SLH-DSA (FIPS 205) parameter sets. The "s" variants have smaller signatures; the "f" variants sign faster.
    /// The values are part of the signature payloads: never change them, only append new ones.
    /// </summary>
    public enum SlhDsaParameterSets
    {
        Sha2_128s = 0,
        Sha2_128f = 1,
        Sha2_192s = 2,
        Sha2_192f = 3,
        Sha2_256s = 4,
        Sha2_256f = 5,
        Shake_128s = 6,
        Shake_128f = 7,
        Shake_192s = 8,
        Shake_192f = 9,
        Shake_256s = 10,
        Shake_256f = 11
    }
}
