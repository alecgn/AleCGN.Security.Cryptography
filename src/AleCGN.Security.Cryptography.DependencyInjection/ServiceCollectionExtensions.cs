using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Aes;
using AleCGN.Security.Cryptography.Encryption.Algorithms.ChaCha20;
using AleCGN.Security.Cryptography.Encryption.Algorithms.Rsa;
using AleCGN.Security.Cryptography.Encryption.Files;
using AleCGN.Security.Cryptography.Encryption.PasswordBased;
using AleCGN.Security.Cryptography.Encryption.WindowsSelfManaged;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.Hmac;
using AleCGN.Security.Cryptography.KeyAgreement;
using AleCGN.Security.Cryptography.KeyDerivation;
using AleCGN.Security.Cryptography.KeyEncapsulation;
using AleCGN.Security.Cryptography.Signatures;
using Microsoft.Extensions.DependencyInjection;
using System;

namespace AleCGN.Security.Cryptography.DependencyInjection
{
    public static class ServiceCollectionExtensions
    {
        /// <summary>
        /// Registers all AleCGN.Security.Cryptography services as singletons.
        /// Keyed services (AES-GCM, AES-CBC, (X)ChaCha20-Poly1305, HMAC and all asymmetric algorithms) are registered with the keys
        /// provided via <see cref="AleCGNCryptographyOptions"/> when available; otherwise they are
        /// registered keyless and SetOrUpdateKey(...) must be called before use.
        /// </summary>
        public static IServiceCollection AddAleCGNCryptography(
            this IServiceCollection services,
            Action<AleCGNCryptographyOptions> configureOptions = null)
        {
            if (services is null)
            {
                throw new ArgumentNullException(nameof(services));
            }

            var options = new AleCGNCryptographyOptions();

            configureOptions?.Invoke(options);

            services.AddSingleton<IEncoder>(_ => CreateEncoder(options.Encoder));
            services.AddSingleton<IFileEncoder>(_ => CreateEncoder(options.Encoder));

            AddHashes(services);
            AddHmacs(services, options);
            AddKeyDerivation(services, options);
            AddSymmetricEncryption(services, options);
            AddAsymmetric(services, options);

            return services;
        }

        private static EncoderBase CreateEncoder(EncoderKind encoderKind)
        {
            switch (encoderKind)
            {
                case EncoderKind.Base64:
                    return new Base64Encoder();
                case EncoderKind.Base64Url:
                    return new Base64UrlEncoder();
                case EncoderKind.Base32:
                    return new Base32Encoder();
                case EncoderKind.Hexadecimal:
                    return new HexadecimalEncoder();
                default:
                    throw new ArgumentOutOfRangeException(nameof(encoderKind));
            }
        }

        private static void AddHashes(IServiceCollection services)
        {
            services.AddSingleton<IMD5, MD5>();
            services.AddSingleton<ISHA1, SHA1>();
            services.AddSingleton<ISHA256, SHA256>();
            services.AddSingleton<ISHA384, SHA384>();
            services.AddSingleton<ISHA512, SHA512>();
            services.AddSingleton<ISHA3_256, SHA3_256>();
            services.AddSingleton<ISHA3_384, SHA3_384>();
            services.AddSingleton<ISHA3_512, SHA3_512>();
            services.AddSingleton<IBLAKE2b, BLAKE2b>();
            services.AddSingleton<IBLAKE3, BLAKE3>();
        }

        private static void AddHmacs(IServiceCollection services, AleCGNCryptographyOptions options)
        {
            services.AddSingleton<IHMACMD5>(serviceProvider => CreateHmac(
                new HMACMD5(serviceProvider.GetRequiredService<IEncoder>()), options.HmacKey));
            services.AddSingleton<IHMACSHA1>(serviceProvider => CreateHmac(
                new HMACSHA1(serviceProvider.GetRequiredService<IEncoder>()), options.HmacKey));
            services.AddSingleton<IHMACSHA256>(serviceProvider => CreateHmac(
                new HMACSHA256(serviceProvider.GetRequiredService<IEncoder>()), options.HmacKey));
            services.AddSingleton<IHMACSHA384>(serviceProvider => CreateHmac(
                new HMACSHA384(serviceProvider.GetRequiredService<IEncoder>()), options.HmacKey));
            services.AddSingleton<IHMACSHA512>(serviceProvider => CreateHmac(
                new HMACSHA512(serviceProvider.GetRequiredService<IEncoder>()), options.HmacKey));
            services.AddSingleton<IHMACSHA3_256>(serviceProvider => CreateHmac(
                new HMACSHA3_256(serviceProvider.GetRequiredService<IEncoder>()), options.HmacKey));
            services.AddSingleton<IHMACSHA3_384>(serviceProvider => CreateHmac(
                new HMACSHA3_384(serviceProvider.GetRequiredService<IEncoder>()), options.HmacKey));
            services.AddSingleton<IHMACSHA3_512>(serviceProvider => CreateHmac(
                new HMACSHA3_512(serviceProvider.GetRequiredService<IEncoder>()), options.HmacKey));
        }

        private static THmac CreateHmac<THmac>(THmac hmac, byte[] key) where THmac : IHmac
        {
            if (key != null)
            {
                hmac.SetOrUpdateKey(key);
            }

            return hmac;
        }

        private static void AddKeyDerivation(IServiceCollection services, AleCGNCryptographyOptions options)
        {
            services.AddSingleton<ISymmetricKeyHelper, SymmetricKeyHelper>();
            services.AddSingleton<IPbkdf2>(serviceProvider => new Pbkdf2(
                serviceProvider.GetRequiredService<IEncoder>(), options.Pbkdf2Configuration));
            services.AddSingleton<IArgon2id>(serviceProvider => new Argon2id(
                serviceProvider.GetRequiredService<IEncoder>(), options.Argon2idConfiguration));
            services.AddSingleton<IScrypt>(serviceProvider => new Scrypt(
                serviceProvider.GetRequiredService<IEncoder>(), options.ScryptConfiguration));
            services.AddSingleton<IHkdf, Hkdf>();
            services.AddSingleton<IPasswordHasher>(_ => CreatePasswordHasher(options));
        }

        private static PasswordHasher CreatePasswordHasher(AleCGNCryptographyOptions options)
        {
            switch (options.PasswordHashing)
            {
                case PasswordHashingKind.Argon2id:
                    return new PasswordHasher(options.Argon2idConfiguration);
                case PasswordHashingKind.Pbkdf2:
                    return new PasswordHasher(options.Pbkdf2Configuration);
                case PasswordHashingKind.Scrypt:
                    return new PasswordHasher(options.ScryptConfiguration);
                case PasswordHashingKind.Bcrypt:
                    return new PasswordHasher(options.BcryptConfiguration);
                default:
                    throw new ArgumentOutOfRangeException(nameof(options));
            }
        }

        private static void AddSymmetricEncryption(IServiceCollection services, AleCGNCryptographyOptions options)
        {
            services.AddSingleton<IAesGcm128>(serviceProvider => options.AesGcm128Key is null
                ? new AesGcm128(serviceProvider.GetRequiredService<IEncoder>())
                : new AesGcm128(serviceProvider.GetRequiredService<IEncoder>(), options.AesGcm128Key));
            services.AddSingleton<IAesGcm192>(serviceProvider => options.AesGcm192Key is null
                ? new AesGcm192(serviceProvider.GetRequiredService<IEncoder>())
                : new AesGcm192(serviceProvider.GetRequiredService<IEncoder>(), options.AesGcm192Key));
            services.AddSingleton<IAesGcm256>(serviceProvider => options.AesGcm256Key is null
                ? new AesGcm256(serviceProvider.GetRequiredService<IEncoder>())
                : new AesGcm256(serviceProvider.GetRequiredService<IEncoder>(), options.AesGcm256Key));
            services.AddSingleton<IAesCbc128>(serviceProvider => options.AesCbc128Key is null
                ? new AesCbc128(serviceProvider.GetRequiredService<IEncoder>())
                : new AesCbc128(serviceProvider.GetRequiredService<IEncoder>(), options.AesCbc128Key));
            services.AddSingleton<IAesCbc192>(serviceProvider => options.AesCbc192Key is null
                ? new AesCbc192(serviceProvider.GetRequiredService<IEncoder>())
                : new AesCbc192(serviceProvider.GetRequiredService<IEncoder>(), options.AesCbc192Key));
            services.AddSingleton<IAesCbc256>(serviceProvider => options.AesCbc256Key is null
                ? new AesCbc256(serviceProvider.GetRequiredService<IEncoder>())
                : new AesCbc256(serviceProvider.GetRequiredService<IEncoder>(), options.AesCbc256Key));
            services.AddSingleton<IChaCha20Poly1305>(serviceProvider => options.ChaCha20Poly1305Key is null
                ? new ChaCha20Poly1305(serviceProvider.GetRequiredService<IEncoder>())
                : new ChaCha20Poly1305(serviceProvider.GetRequiredService<IEncoder>(), options.ChaCha20Poly1305Key));
            services.AddSingleton<IXChaCha20Poly1305>(serviceProvider => options.XChaCha20Poly1305Key is null
                ? new XChaCha20Poly1305(serviceProvider.GetRequiredService<IEncoder>())
                : new XChaCha20Poly1305(serviceProvider.GetRequiredService<IEncoder>(), options.XChaCha20Poly1305Key));

            services.AddSingleton<IPasswordBasedEncryption>(serviceProvider => new PasswordBasedEncryption(
                serviceProvider.GetRequiredService<IEncoder>(), options.Pbkdf2Configuration));
            services.AddSingleton<IFileEncryption>(serviceProvider => new FileEncryption(
                serviceProvider.GetRequiredService<IAesGcm256>(), options.FileEncryptionChunkSizeInKB));

            services.AddSingleton<IPasswordBasedFileEncryption>(_ => new PasswordBasedFileEncryption(
                options.Pbkdf2Configuration, options.FileEncryptionChunkSizeInKB));

            if (options.DataProtectionConfiguration != null)
            {
#pragma warning disable CA1416 // Registration is opt-in via options and only valid on Windows.
                services.AddSingleton<IDataProtection>(serviceProvider => new DataProtection(
                    serviceProvider.GetRequiredService<IEncoder>(), options.DataProtectionConfiguration));
#pragma warning restore CA1416
            }
        }

        private static void AddAsymmetric(IServiceCollection services, AleCGNCryptographyOptions options)
        {
            services.AddSingleton<IRsaKeyPairHelper, RsaKeyPairHelper>();
            services.AddSingleton<IEcdsaKeyPairHelper, EcdsaKeyPairHelper>();
            services.AddSingleton<IEd25519KeyPairHelper, Ed25519KeyPairHelper>();
            services.AddSingleton<IX25519KeyPairHelper, X25519KeyPairHelper>();
            services.AddSingleton<IMlKemKeyPairHelper, MlKemKeyPairHelper>();
            services.AddSingleton<IMlDsaKeyPairHelper, MlDsaKeyPairHelper>();
            services.AddSingleton<ISlhDsaKeyPairHelper, SlhDsaKeyPairHelper>();
            services.AddSingleton<IXWingKeyPairHelper, XWingKeyPairHelper>();

            services.AddSingleton<IRsaOaepEncryption>(serviceProvider => new RsaOaepEncryption(
                serviceProvider.GetRequiredService<IEncoder>(), options.RsaPublicKeyPem, options.RsaPrivateKeyPem));
            services.AddSingleton<IRsaPssSigner>(serviceProvider => new RsaPssSigner(
                serviceProvider.GetRequiredService<IEncoder>(), options.RsaPrivateKeyPem, options.RsaPublicKeyPem));
            services.AddSingleton<IEcdsaSigner>(serviceProvider => new EcdsaSigner(
                serviceProvider.GetRequiredService<IEncoder>(), options.EcdsaPrivateKeyPem, options.EcdsaPublicKeyPem));
            services.AddSingleton<IRsaPkcs1Signer>(serviceProvider => new RsaPkcs1Signer(
                serviceProvider.GetRequiredService<IEncoder>(), options.RsaPrivateKeyPem, options.RsaPublicKeyPem));
            services.AddSingleton<IEd25519Signer>(serviceProvider => new Ed25519Signer(
                serviceProvider.GetRequiredService<IEncoder>(), options.Ed25519PrivateKeyPem, options.Ed25519PublicKeyPem));
            services.AddSingleton<IMlDsaSigner>(serviceProvider => new MlDsaSigner(
                serviceProvider.GetRequiredService<IEncoder>(), options.MlDsaPrivateKeyPem, options.MlDsaPublicKeyPem));
            services.AddSingleton<ISlhDsaSigner>(serviceProvider => new SlhDsaSigner(
                serviceProvider.GetRequiredService<IEncoder>(), options.SlhDsaPrivateKeyPem, options.SlhDsaPublicKeyPem));
            services.AddSingleton<IX25519KeyAgreement>(serviceProvider => new X25519KeyAgreement(
                serviceProvider.GetRequiredService<IEncoder>(), options.X25519PrivateKeyPem));
            services.AddSingleton<IEcdhKeyAgreement>(serviceProvider => new EcdhKeyAgreement(
                serviceProvider.GetRequiredService<IEncoder>(), options.EcdhPrivateKeyPem));
            services.AddSingleton<IMlKem>(serviceProvider => new MlKem(
                serviceProvider.GetRequiredService<IEncoder>(), options.MlKemPublicKeyPem, options.MlKemPrivateKeyPem));
            services.AddSingleton<IXWing>(serviceProvider => new XWing(
                serviceProvider.GetRequiredService<IEncoder>(), options.XWingPublicKeyPem, options.XWingPrivateKeyPem));
        }
    }
}
