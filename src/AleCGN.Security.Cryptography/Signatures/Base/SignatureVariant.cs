using Org.BouncyCastle.Crypto;
using System;

namespace AleCGN.Security.Cryptography.Signatures
{
    /// <summary>
    /// One of the forms of a signature algorithm, identified in the signature payloads.
    /// </summary>
    internal sealed class SignatureVariant
    {
        /// <param name="id">Identifier in the binary payload: hash algorithm, parameter set or mode.</param>
        /// <param name="name">Full algorithm name in the string payload.</param>
        /// <param name="createSigner">Creates the signer of this form.</param>
        /// <param name="isDeterministic">Whether the algorithm does not use random numbers to sign.</param>
        internal SignatureVariant(byte id, string name, Func<ISigner> createSigner, bool isDeterministic = false)
        {
            Id = id;
            Name = name;
            CreateSigner = createSigner;
            IsDeterministic = isDeterministic;
        }


        internal byte Id { get; }

        internal string Name { get; }

        internal Func<ISigner> CreateSigner { get; }

        internal bool IsDeterministic { get; }
    }
}
