using AleCGN.Security.Cryptography.KeyEncapsulation;
using AleCGN.Security.Cryptography.Resources;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Utilities.IO.Pem;
using System;
using System.IO;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.Helpers
{
    /// <summary>
    /// PEM encoding of X-Wing keys, not supported by BouncyCastle: SubjectPublicKeyInfo and PKCS#8 with the raw keys.
    /// </summary>
    internal static class XWingPemHelper
    {
        private const string _publicKeyType = "PUBLIC KEY";
        private const string _privateKeyType = "PRIVATE KEY";

        private static readonly AlgorithmIdentifier _algorithm =
            new AlgorithmIdentifier(new DerObjectIdentifier("1.3.6.1.4.1.62253.25722"));

        internal static AsymmetricKeyPair CreateKeyPair(byte[] privateKey)
            => new AsymmetricKeyPair(
                WritePem(_publicKeyType, new SubjectPublicKeyInfo(_algorithm, XWing.GetPublicKey(privateKey)).GetEncoded()),
                WritePem(_privateKeyType, new DerSequence(DerInteger.Zero, _algorithm, new DerOctetString(privateKey)).GetEncoded()));

        internal static byte[] ReadPublicKey(string pem, string paramName)
        {
            var pemObject = ReadPem(pem, paramName);

            if (pemObject.Type == _privateKeyType)
            {
                return XWing.GetPublicKey(ReadPrivateKey(pemObject, paramName));
            }

            return ReadKey(pemObject, _publicKeyType, XWing.PublicKeySize, paramName, content =>
            {
                var keyInfo = SubjectPublicKeyInfo.GetInstance(content);

                return (keyInfo.Algorithm, keyInfo.PublicKey.GetOctets());
            });
        }

        internal static byte[] ReadPrivateKey(string pem, string paramName)
            => ReadPrivateKey(ReadPem(pem, paramName), paramName);

        private static byte[] ReadPrivateKey(PemObject pemObject, string paramName)
            => ReadKey(pemObject, _privateKeyType, XWing.PrivateKeySize, paramName, content =>
            {
                var keyInfo = PrivateKeyInfo.GetInstance(content);

                return (keyInfo.PrivateKeyAlgorithm, keyInfo.PrivateKey.GetOctets());
            });

        private static byte[] ReadKey(
            PemObject pemObject,
            string expectedType,
            int expectedSize,
            string paramName,
            Func<byte[], (AlgorithmIdentifier Algorithm, byte[] Key)> parse)
        {
            if (pemObject.Type != expectedType)
            {
                throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKeyType, paramName);
            }

            AlgorithmIdentifier algorithm;
            byte[] key;

            try
            {
                (algorithm, key) = parse(pemObject.Content);
            }
            catch
            {
                throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKey, paramName);
            }

            if (!algorithm.Algorithm.Equals(_algorithm.Algorithm))
            {
                throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKeyType, paramName);
            }

            return key.Length == expectedSize
                ? key
                : throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKey, paramName);
        }

        private static PemObject ReadPem(string pem, string paramName)
        {
            try
            {
                using (var stringReader = new StringReader(pem))
                using (var pemReader = new PemReader(stringReader))
                {
                    return pemReader.ReadPemObject() ?? throw new InvalidDataException();
                }
            }
            catch
            {
                throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKey, paramName);
            }
        }

        private static string WritePem(string type, byte[] content)
        {
            using (var stringWriter = new StringWriter())
            {
                using (var pemWriter = new PemWriter(stringWriter))
                {
                    pemWriter.WriteObject(new PemObject(type, content));
                }

                return stringWriter.ToString();
            }
        }
    }
}
