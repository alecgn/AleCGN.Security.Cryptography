namespace AleCGN.Security.Cryptography.KeyEncapsulation
{
    /// <summary>
    /// Result of an async key encapsulation (the async counterpart of Encapsulate, which has an out parameter).
    /// </summary>
    public class KeyEncapsulationResult
    {
        public KeyEncapsulationResult(byte[] encapsulatedKey, byte[] sharedSecret)
        {
            EncapsulatedKey = encapsulatedKey;
            SharedSecret = sharedSecret;
        }


        /// <summary>
        /// Not secret: to be sent to the owner of the private key.
        /// </summary>
        public byte[] EncapsulatedKey { get; }

        public byte[] SharedSecret { get; }
    }

    /// <summary>
    /// Result of an async key encapsulation with both values encoded by the configured IEncoder.
    /// </summary>
    public class EncodedKeyEncapsulationResult
    {
        public EncodedKeyEncapsulationResult(string encodedEncapsulatedKey, string encodedSharedSecret)
        {
            EncodedEncapsulatedKey = encodedEncapsulatedKey;
            EncodedSharedSecret = encodedSharedSecret;
        }


        public string EncodedEncapsulatedKey { get; }

        public string EncodedSharedSecret { get; }
    }
}
