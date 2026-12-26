using AleCGN.Security.Cryptography.Encryption.WindowsSelfManaged;
using AleCGN.Security.Cryptography.KeyDerivation;

namespace AleCGN.Security.Cryptography.DependencyInjection
{
    public enum EncoderKind
    {
        Base64,
        Base64Url,
        Base32,
        Hexadecimal
    }

    public enum PasswordHashingKind
    {
        Argon2id,
        Pbkdf2,
        Scrypt,
        Bcrypt
    }

    public class AleCGNCryptographyOptions
    {
        /// <summary>
        /// Encoder used by all registered services to encode/decode strings. Default: Base64.
        /// </summary>
        public EncoderKind Encoder { get; set; } = EncoderKind.Base64;

        /// <summary>
        /// PBKDF2 configuration used by IPbkdf2, IPasswordBasedEncryption and IPasswordBasedFileEncryption. Default: OWASP recommendation.
        /// </summary>
        public Pbkdf2Configuration Pbkdf2Configuration { get; set; } = Pbkdf2Configuration.Default;

        /// <summary>
        /// Argon2id configuration used by IArgon2id and IPasswordHasher. Default: OWASP recommendation.
        /// </summary>
        public Argon2idConfiguration Argon2idConfiguration { get; set; } = Argon2idConfiguration.Default;

        /// <summary>
        /// scrypt configuration used by IScrypt and IPasswordHasher. Default: OWASP recommendation.
        /// </summary>
        public ScryptConfiguration ScryptConfiguration { get; set; } = ScryptConfiguration.Default;

        /// <summary>
        /// bcrypt configuration used by IPasswordHasher. Default: cost 12.
        /// </summary>
        public BcryptConfiguration BcryptConfiguration { get; set; } = BcryptConfiguration.Default;

        /// <summary>
        /// Algorithm used by IPasswordHasher. Default: Argon2id.
        /// </summary>
        public PasswordHashingKind PasswordHashing { get; set; } = PasswordHashingKind.Argon2id;

        /// <summary>
        /// Shortcut to select PBKDF2 or Argon2id (the default) in <see cref="PasswordHashing"/>.
        /// </summary>
        public bool UsePbkdf2ForPasswordHashing
        {
            get => PasswordHashing == PasswordHashingKind.Pbkdf2;
            set => PasswordHashing = value ? PasswordHashingKind.Pbkdf2 : PasswordHashingKind.Argon2id;
        }

        /// <summary>
        /// Optional keys: when set, the corresponding services are registered already keyed;
        /// otherwise they are registered keyless and SetOrUpdateKey(...) must be called before use.
        /// </summary>
        public byte[] AesGcm128Key { get; set; }

        public byte[] AesGcm192Key { get; set; }

        public byte[] AesGcm256Key { get; set; }

        public byte[] AesCbc128Key { get; set; }

        public byte[] AesCbc192Key { get; set; }

        public byte[] AesCbc256Key { get; set; }

        public byte[] ChaCha20Poly1305Key { get; set; }

        public byte[] XChaCha20Poly1305Key { get; set; }

        public byte[] HmacKey { get; set; }

        /// <summary>
        /// When set, IDataProtection is registered (Windows-only, DPAPI).
        /// </summary>
        public DataProtectionConfiguration DataProtectionConfiguration { get; set; }

        /// <summary>
        /// Optional PEM keys: when set, the corresponding asymmetric services are registered with them.
        /// The RSA keys are used by IRsaOaepEncryption, IRsaPssSigner and IRsaPkcs1Signer.
        /// </summary>
        public string RsaPublicKeyPem { get; set; }

        public string RsaPrivateKeyPem { get; set; }

        public string EcdsaPublicKeyPem { get; set; }

        public string EcdsaPrivateKeyPem { get; set; }

        public string Ed25519PublicKeyPem { get; set; }

        public string Ed25519PrivateKeyPem { get; set; }

        public string MlDsaPublicKeyPem { get; set; }

        public string MlDsaPrivateKeyPem { get; set; }

        public string SlhDsaPublicKeyPem { get; set; }

        public string SlhDsaPrivateKeyPem { get; set; }

        public string MlKemPublicKeyPem { get; set; }

        public string MlKemPrivateKeyPem { get; set; }

        public string XWingPublicKeyPem { get; set; }

        public string XWingPrivateKeyPem { get; set; }

        public string X25519PrivateKeyPem { get; set; }

        public string EcdhPrivateKeyPem { get; set; }

        /// <summary>
        /// Chunk size used by IFileEncryption and IPasswordBasedFileEncryption to encrypt files. Default: 1 MB.
        /// </summary>
        public int FileEncryptionChunkSizeInKB { get; set; } = 1024;
    }
}
