using AleCGN.Security.Cryptography.Resources;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.OpenSsl;
using System.IO;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.Helpers
{
    internal static class PemKeyHelper
    {
        internal static AsymmetricKeyParameter ReadPublicKey(string publicKeyPem, string paramName)
        {
            var pemObject = ReadPemObject(publicKeyPem, paramName);

            if (pemObject is AsymmetricCipherKeyPair keyPair)
            {
                return keyPair.Public;
            }

            if (pemObject is AsymmetricKeyParameter keyParameter)
            {
                var publicKey = keyParameter.IsPrivate ? ExtractPublicKey(keyParameter) : keyParameter;

                if (publicKey != null)
                {
                    return publicKey;
                }
            }

            throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKey, paramName);
        }

        internal static AsymmetricKeyParameter ReadPrivateKey(string privateKeyPem, string paramName)
        {
            var pemObject = ReadPemObject(privateKeyPem, paramName);

            if (pemObject is AsymmetricCipherKeyPair keyPair)
            {
                return keyPair.Private;
            }

            if (pemObject is AsymmetricKeyParameter keyParameter && keyParameter.IsPrivate)
            {
                return keyParameter;
            }

            throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKey, paramName);
        }

        internal static AsymmetricKeyPair GenerateKeyPair(IAsymmetricCipherKeyPairGenerator generator, KeyGenerationParameters parameters)
        {
            generator.Init(parameters);

            var keyPair = generator.GenerateKeyPair();

            return new AsymmetricKeyPair(WritePem(keyPair.Public), WritePem(keyPair.Private));
        }

        private static AsymmetricKeyParameter ExtractPublicKey(AsymmetricKeyParameter privateKey)
        {
            switch (privateKey)
            {
                case RsaPrivateCrtKeyParameters rsaPrivateKey:
                    return new RsaKeyParameters(false, rsaPrivateKey.Modulus, rsaPrivateKey.PublicExponent);
                case ECPrivateKeyParameters ecPrivateKey:
                    return new ECPublicKeyParameters(
                        ecPrivateKey.AlgorithmName,
                        new FixedPointCombMultiplier().Multiply(ecPrivateKey.Parameters.G, ecPrivateKey.D).Normalize(),
                        ecPrivateKey.PublicKeyParamSet);
                case Ed25519PrivateKeyParameters ed25519PrivateKey:
                    return ed25519PrivateKey.GeneratePublicKey();
                case X25519PrivateKeyParameters x25519PrivateKey:
                    return x25519PrivateKey.GeneratePublicKey();
                case MLKemPrivateKeyParameters mlKemPrivateKey:
                    return mlKemPrivateKey.GetPublicKey();
                case MLDsaPrivateKeyParameters mlDsaPrivateKey:
                    return mlDsaPrivateKey.GetPublicKey();
                case SlhDsaPrivateKeyParameters slhDsaPrivateKey:
                    return slhDsaPrivateKey.GetPublicKey();
                default:
                    return null;
            }
        }

        internal static string WritePem(object keyObject)
        {
            using (var stringWriter = new StringWriter())
            {
                var pemWriter = new PemWriter(stringWriter);

                pemWriter.WriteObject(keyObject);
                pemWriter.Writer.Flush();

                return stringWriter.ToString();
            }
        }

        /// <summary>
        /// Elliptic curve keys must identify a named curve (RFC 5480, section 2.1.1). Explicit parameters allow forged
        /// curves that look like the expected one.
        /// </summary>
        private static bool HasExplicitCurveParameters(object pemObject)
        {
            var key = pemObject is AsymmetricCipherKeyPair keyPair ? keyPair.Private : pemObject as AsymmetricKeyParameter;

            return key is ECKeyParameters ecKey && ecKey.PublicKeyParamSet is null;
        }

        private static object ReadPemObject(string pem, string paramName)
        {
            object pemObject;

            try
            {
                using (var stringReader = new StringReader(pem))
                {
                    pemObject = new PemReader(stringReader).ReadObject();
                }
            }
            catch
            {
                throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKey, paramName);
            }

            if (pemObject is null || HasExplicitCurveParameters(pemObject))
            {
                throw CreateFormattedArgumentException(LibraryResources.Validation_InvalidPemKey, paramName);
            }

            return pemObject;
        }
    }
}
