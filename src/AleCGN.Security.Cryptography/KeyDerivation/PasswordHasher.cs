using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Encoders.Extensions;
using AleCGN.Security.Cryptography.Helpers;
using AleCGN.Security.Cryptography.Resources;
using Org.BouncyCastle.Crypto.Generators;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using static AleCGN.Security.Cryptography.Helpers.ExceptionHelper;

namespace AleCGN.Security.Cryptography.KeyDerivation
{
    /// <summary>
    /// Password hashing with self-contained hash strings in the PHC format:
    /// "$argon2id$v=19$m=19456,t=2,p=1$&lt;salt&gt;$&lt;hash&gt;", "$scrypt$ln=17,r=8,p=1$&lt;salt&gt;$&lt;hash&gt;" or
    /// "$pbkdf2-sha256$i=600000$&lt;salt&gt;$&lt;hash&gt;"; and in the standard format of bcrypt: "$2b$12$&lt;salt and hash&gt;".
    /// The salt and all parameters are embedded in the produced string, so a single value can be stored
    /// and verified later, even after the configured parameters change (use <see cref="NeedsRehash"/> to
    /// detect stored hashes with outdated parameters).
    /// </summary>
    public class PasswordHasher : IPasswordHasher
    {
        private const string _argon2idIdentifier = "argon2id";
        private const string _pbkdf2IdentifierPrefix = "pbkdf2-";
        private const int _argon2Version = 19;
        private const string _scryptIdentifier = "scrypt";
        private const string _bcryptVersion = "2b";
        private const int _bcryptMaximumPasswordSize = 72;
        private const int _bcryptSaltSize = 16;
        private const int _bcryptEncodedSaltLength = 22;
        private const int _bcryptEncodedHashLength = 31;
        private const string _bcryptAlphabet = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        private const string _base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

        private readonly Pbkdf2Configuration _pbkdf2Configuration;
        private readonly Argon2idConfiguration _argon2idConfiguration;
        private readonly ScryptConfiguration _scryptConfiguration;
        private readonly BcryptConfiguration _bcryptConfiguration;

        /// <summary>
        /// Uses Argon2id with the OWASP-recommended default configuration.
        /// </summary>
        public PasswordHasher() : this(Argon2idConfiguration.Default) { }

        public PasswordHasher(Argon2idConfiguration configuration)
        {
            if (configuration is null)
            {
                throw new ArgumentNullException(nameof(configuration));
            }

            _argon2idConfiguration = configuration;
        }

        public PasswordHasher(Pbkdf2Configuration configuration)
        {
            if (configuration is null)
            {
                throw new ArgumentNullException(nameof(configuration));
            }

            _pbkdf2Configuration = configuration;
        }

        public PasswordHasher(ScryptConfiguration configuration)
        {
            if (configuration is null)
            {
                throw new ArgumentNullException(nameof(configuration));
            }

            _scryptConfiguration = configuration;
        }

        /// <summary>
        /// Uses bcrypt, for compatibility with other systems. Passwords with more than 72 bytes are rejected,
        /// because the algorithm would ignore the exceeding part.
        /// </summary>
        public PasswordHasher(BcryptConfiguration configuration)
        {
            if (configuration is null)
            {
                throw new ArgumentNullException(nameof(configuration));
            }

            _bcryptConfiguration = configuration;
        }

        public string HashPassword(string password)
        {
            CheckInputText(password, nameof(password));

            if (_argon2idConfiguration != null)
            {
                var salt = CryptographyHelper.GenerateSecureRandomBytes(_argon2idConfiguration.SaltSize);
                var derivedKey = DeriveArgon2id(password, salt, _argon2idConfiguration);

                return string.Format(
                    CultureInfo.InvariantCulture,
                    "${0}$v={1}$m={2},t={3},p={4}${5}${6}",
                    _argon2idIdentifier,
                    _argon2Version,
                    _argon2idConfiguration.MemorySizeInKB,
                    _argon2idConfiguration.Iterations,
                    _argon2idConfiguration.Parallelism,
                    ToUnpaddedBase64(salt),
                    ToUnpaddedBase64(derivedKey)
                );
            }

            if (_scryptConfiguration != null)
            {
                var salt = CryptographyHelper.GenerateSecureRandomBytes(_scryptConfiguration.SaltSize);
                var derivedKey = DeriveScrypt(password, salt, _scryptConfiguration);

                return string.Format(
                    CultureInfo.InvariantCulture,
                    "${0}$ln={1},r={2},p={3}${4}${5}",
                    _scryptIdentifier,
                    GetBase2Logarithm(_scryptConfiguration.CostFactor),
                    _scryptConfiguration.BlockSize,
                    _scryptConfiguration.Parallelism,
                    ToUnpaddedBase64(salt),
                    ToUnpaddedBase64(derivedKey)
                );
            }

            if (_bcryptConfiguration != null)
            {
                if (password.ToUTF8Bytes().Length > _bcryptMaximumPasswordSize)
                {
                    throw new ArgumentException(LibraryResources.Validation_BcryptPasswordSize, nameof(password));
                }

                return OpenBsdBCrypt.Generate(
                    _bcryptVersion,
                    password.ToCharArray(),
                    CryptographyHelper.GenerateSecureRandomBytes(_bcryptSaltSize),
                    _bcryptConfiguration.Cost);
            }
            else
            {
                var salt = CryptographyHelper.GenerateSecureRandomBytes(_pbkdf2Configuration.SaltSize);
                var derivedKey = DerivePbkdf2(password, salt, _pbkdf2Configuration);

                return string.Format(
                    CultureInfo.InvariantCulture,
                    "${0}{1}$i={2}${3}${4}",
                    _pbkdf2IdentifierPrefix,
                    GetPbkdf2PrfIdentifier(_pbkdf2Configuration.PseudoRandomFunction),
                    _pbkdf2Configuration.Iterations,
                    ToUnpaddedBase64(salt),
                    ToUnpaddedBase64(derivedKey)
                );
            }
        }

        public bool VerifyPassword(string password, string hashedPassword)
        {
            CheckInputText(password, nameof(password));

            var parsedHash = ParseHashedPassword(hashedPassword);

            byte[] computedKey;

            switch (parsedHash.Algorithm)
            {
                case PasswordHashAlgorithm.Argon2id:
                    computedKey = DeriveArgon2id(password, parsedHash.Salt, new Argon2idConfiguration(
                        parsedHash.MemorySizeInKB,
                        parsedHash.Iterations,
                        parsedHash.Parallelism,
                        Pbkdf2Configuration.MinimumSaltSize,
                        parsedHash.ExpectedKey.Length));
                    break;
                case PasswordHashAlgorithm.Scrypt:
                    computedKey = DeriveScrypt(password, parsedHash.Salt, new ScryptConfiguration(
                        1 << parsedHash.Cost,
                        parsedHash.BlockSize,
                        parsedHash.Parallelism,
                        Pbkdf2Configuration.MinimumSaltSize,
                        parsedHash.ExpectedKey.Length));
                    break;
                case PasswordHashAlgorithm.Bcrypt:
                    if (password.ToUTF8Bytes().Length > _bcryptMaximumPasswordSize)
                    {
                        // The algorithm would only compare the first 72 bytes.
                        return false;
                    }

                    computedKey = GetBcryptEncodedHash(OpenBsdBCrypt.Generate(
                        _bcryptVersion, password.ToCharArray(), parsedHash.Salt, parsedHash.Cost));
                    break;
                default:
                    computedKey = DerivePbkdf2(password, parsedHash.Salt, new Pbkdf2Configuration(
                        parsedHash.PseudoRandomFunction,
                        parsedHash.Iterations,
                        Pbkdf2Configuration.MinimumSaltSize,
                        parsedHash.ExpectedKey.Length));
                    break;
            }

            return CryptographyHelper.FixedTimeEquals(computedKey, parsedHash.ExpectedKey);
        }

        public bool NeedsRehash(string hashedPassword)
        {
            var parsedHash = ParseHashedPassword(hashedPassword);

            if (_argon2idConfiguration != null)
            {
                return parsedHash.Algorithm != PasswordHashAlgorithm.Argon2id ||
                    parsedHash.MemorySizeInKB != _argon2idConfiguration.MemorySizeInKB ||
                    parsedHash.Iterations != _argon2idConfiguration.Iterations ||
                    parsedHash.Parallelism != _argon2idConfiguration.Parallelism ||
                    parsedHash.Salt.Length != _argon2idConfiguration.SaltSize ||
                    parsedHash.ExpectedKey.Length != _argon2idConfiguration.DerivedKeySize;
            }

            if (_scryptConfiguration != null)
            {
                return parsedHash.Algorithm != PasswordHashAlgorithm.Scrypt ||
                    1 << parsedHash.Cost != _scryptConfiguration.CostFactor ||
                    parsedHash.BlockSize != _scryptConfiguration.BlockSize ||
                    parsedHash.Parallelism != _scryptConfiguration.Parallelism ||
                    parsedHash.Salt.Length != _scryptConfiguration.SaltSize ||
                    parsedHash.ExpectedKey.Length != _scryptConfiguration.DerivedKeySize;
            }

            if (_bcryptConfiguration != null)
            {
                return parsedHash.Algorithm != PasswordHashAlgorithm.Bcrypt || parsedHash.Cost != _bcryptConfiguration.Cost;
            }

            return parsedHash.Algorithm != PasswordHashAlgorithm.Pbkdf2 ||
                parsedHash.PseudoRandomFunction != _pbkdf2Configuration.PseudoRandomFunction ||
                parsedHash.Iterations != _pbkdf2Configuration.Iterations ||
                parsedHash.Salt.Length != _pbkdf2Configuration.SaltSize ||
                parsedHash.ExpectedKey.Length != _pbkdf2Configuration.DerivedKeySize;
        }

        public Task<string> HashPasswordAsync(string password, CancellationToken cancellationToken = default)
            => Task.Run(() => HashPassword(password), cancellationToken);

        public Task<bool> VerifyPasswordAsync(string password, string hashedPassword, CancellationToken cancellationToken = default)
            => Task.Run(() => VerifyPassword(password, hashedPassword), cancellationToken);

        public Task<bool> NeedsRehashAsync(string hashedPassword, CancellationToken cancellationToken = default)
            => Task.Run(() => NeedsRehash(hashedPassword), cancellationToken);

        #region Private methods

        private enum PasswordHashAlgorithm
        {
            Argon2id,
            Pbkdf2,
            Scrypt,
            Bcrypt
        }

        private class ParsedPasswordHash
        {
            public PasswordHashAlgorithm Algorithm;
            public int Cost;
            public int BlockSize;
            public Pbkdf2PseudoRandomFunction PseudoRandomFunction;
            public int MemorySizeInKB;
            public int Iterations;
            public int Parallelism;
            public byte[] Salt;
            public byte[] ExpectedKey;
        }

        private static byte[] DeriveArgon2id(string password, byte[] salt, Argon2idConfiguration configuration)
        {
            var argon2id = new Argon2id(new Base64Encoder(), configuration);

            return argon2id.DeriveKey(password.ToUTF8Bytes(), salt);
        }

        private static byte[] DerivePbkdf2(string password, byte[] salt, Pbkdf2Configuration configuration)
        {
            var pbkdf2 = new Pbkdf2(new Base64Encoder(), configuration);

            return pbkdf2.DeriveKey(password.ToUTF8Bytes(), salt);
        }

        private static byte[] DeriveScrypt(string password, byte[] salt, ScryptConfiguration configuration)
        {
            var scrypt = new Scrypt(new Base64Encoder(), configuration);

            return scrypt.DeriveKey(password.ToUTF8Bytes(), salt);
        }

        private static ParsedPasswordHash ParseHashedPassword(string hashedPassword)
        {
            if (string.IsNullOrWhiteSpace(hashedPassword))
            {
                throw CreateInvalidHashException(nameof(hashedPassword));
            }

            var parts = hashedPassword.Split('$');

            if (parts.Length == 4 && parts[0].Length == 0 && (parts[1] == "2a" || parts[1] == "2b" || parts[1] == "2y"))
            {
                return ParseBcryptHash(parts, nameof(hashedPassword));
            }

            // Expected: "" | identifier | parameters... | salt | hash
            if (parts.Length < 5 || parts[0].Length != 0)
            {
                throw CreateInvalidHashException(nameof(hashedPassword));
            }

            var parsedHash = new ParsedPasswordHash
            {
                Salt = FromUnpaddedBase64(parts[parts.Length - 2], nameof(hashedPassword)),
                ExpectedKey = FromUnpaddedBase64(parts[parts.Length - 1], nameof(hashedPassword))
            };

            if (parts[1] == _argon2idIdentifier)
            {
                // $argon2id$v=19$m=...,t=...,p=...$salt$hash
                if (parts.Length != 6 || parts[2] != $"v={_argon2Version}")
                {
                    throw CreateInvalidHashException(nameof(hashedPassword));
                }

                parsedHash.Algorithm = PasswordHashAlgorithm.Argon2id;

                foreach (var (name, value) in ParseParameters(parts[3], nameof(hashedPassword)))
                {
                    switch (name)
                    {
                        case "m":
                            parsedHash.MemorySizeInKB = value;
                            break;
                        case "t":
                            parsedHash.Iterations = value;
                            break;
                        case "p":
                            parsedHash.Parallelism = value;
                            break;
                        default:
                            throw CreateInvalidHashException(nameof(hashedPassword));
                    }
                }

                if (parsedHash.MemorySizeInKB <= 0 || parsedHash.Iterations <= 0 || parsedHash.Parallelism <= 0)
                {
                    throw CreateInvalidHashException(nameof(hashedPassword));
                }
            }
            else if (parts[1] == _scryptIdentifier)
            {
                // $scrypt$ln=...,r=...,p=...$salt$hash
                if (parts.Length != 5)
                {
                    throw CreateInvalidHashException(nameof(hashedPassword));
                }

                parsedHash.Algorithm = PasswordHashAlgorithm.Scrypt;

                foreach (var (name, value) in ParseParameters(parts[2], nameof(hashedPassword)))
                {
                    switch (name)
                    {
                        case "ln":
                            parsedHash.Cost = value;
                            break;
                        case "r":
                            parsedHash.BlockSize = value;
                            break;
                        case "p":
                            parsedHash.Parallelism = value;
                            break;
                        default:
                            throw CreateInvalidHashException(nameof(hashedPassword));
                    }
                }

                if (parsedHash.Cost <= 0 || parsedHash.Cost > 30 || parsedHash.BlockSize <= 0 || parsedHash.Parallelism <= 0)
                {
                    throw CreateInvalidHashException(nameof(hashedPassword));
                }
            }
            else if (parts[1].StartsWith(_pbkdf2IdentifierPrefix, StringComparison.Ordinal))
            {
                parsedHash.Algorithm = PasswordHashAlgorithm.Pbkdf2;

                // $pbkdf2-sha256$i=...$salt$hash
                if (parts.Length != 5)
                {
                    throw CreateInvalidHashException(nameof(hashedPassword));
                }

                parsedHash.PseudoRandomFunction = ParsePbkdf2PrfIdentifier(
                    parts[1].Substring(_pbkdf2IdentifierPrefix.Length), nameof(hashedPassword));

                var iterationsPart = parts[2];

                if (!iterationsPart.StartsWith("i=", StringComparison.Ordinal) ||
                    !int.TryParse(iterationsPart.Substring(2), NumberStyles.None, CultureInfo.InvariantCulture, out var iterations) ||
                    iterations <= 0)
                {
                    throw CreateInvalidHashException(nameof(hashedPassword));
                }

                parsedHash.Iterations = iterations;
            }
            else
            {
                throw CreateInvalidHashException(nameof(hashedPassword));
            }

            return parsedHash;
        }

        private static ParsedPasswordHash ParseBcryptHash(string[] parts, string paramName)
        {
            // $2b$<two-digit cost>$<22-character salt><31-character hash>
            if (parts[2].Length != 2 ||
                !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var cost) ||
                cost < BcryptConfiguration.MinimumCost ||
                cost > BcryptConfiguration.MaximumCost ||
                parts[3].Length != _bcryptEncodedSaltLength + _bcryptEncodedHashLength)
            {
                throw CreateInvalidHashException(paramName);
            }

            // Same as Base64, but with a different alphabet.
            var encodedSalt = new char[_bcryptEncodedSaltLength];

            for (var index = 0; index < parts[3].Length; index++)
            {
                var value = _bcryptAlphabet.IndexOf(parts[3][index]);

                if (value < 0)
                {
                    throw CreateInvalidHashException(paramName);
                }

                if (index < encodedSalt.Length)
                {
                    encodedSalt[index] = _base64Alphabet[value];
                }
            }

            return new ParsedPasswordHash
            {
                Algorithm = PasswordHashAlgorithm.Bcrypt,
                Cost = cost,
                Salt = FromUnpaddedBase64(new string(encodedSalt), paramName),
                ExpectedKey = GetBcryptEncodedHash(parts[3])
            };
        }

        private static byte[] GetBcryptEncodedHash(string bcryptHash)
            => bcryptHash.Substring(bcryptHash.Length - _bcryptEncodedHashLength).ToUTF8Bytes();

        private static List<(string Name, int Value)> ParseParameters(string parameters, string paramName)
        {
            var result = new List<(string Name, int Value)>();

            foreach (var parameter in parameters.Split(','))
            {
                var keyValue = parameter.Split('=');

                if (keyValue.Length != 2 || !int.TryParse(keyValue[1], NumberStyles.None, CultureInfo.InvariantCulture, out var value))
                {
                    throw CreateInvalidHashException(paramName);
                }

                result.Add((keyValue[0], value));
            }

            return result;
        }

        private static int GetBase2Logarithm(int powerOfTwo)
        {
            var logarithm = 0;

            while (powerOfTwo > 1)
            {
                powerOfTwo >>= 1;
                logarithm++;
            }

            return logarithm;
        }

        private static string GetPbkdf2PrfIdentifier(Pbkdf2PseudoRandomFunction pseudoRandomFunction)
        {
            switch (pseudoRandomFunction)
            {
                case Pbkdf2PseudoRandomFunction.HMACSHA1:
                    return "sha1";
                case Pbkdf2PseudoRandomFunction.HMACSHA256:
                    return "sha256";
                case Pbkdf2PseudoRandomFunction.HMACSHA384:
                    return "sha384";
                case Pbkdf2PseudoRandomFunction.HMACSHA512:
                    return "sha512";
                default:
                    throw new ArgumentOutOfRangeException(nameof(pseudoRandomFunction));
            }
        }

        private static Pbkdf2PseudoRandomFunction ParsePbkdf2PrfIdentifier(string identifier, string paramName)
        {
            switch (identifier)
            {
                case "sha1":
                    return Pbkdf2PseudoRandomFunction.HMACSHA1;
                case "sha256":
                    return Pbkdf2PseudoRandomFunction.HMACSHA256;
                case "sha384":
                    return Pbkdf2PseudoRandomFunction.HMACSHA384;
                case "sha512":
                    return Pbkdf2PseudoRandomFunction.HMACSHA512;
                default:
                    throw CreateInvalidHashException(paramName);
            }
        }

        private static string ToUnpaddedBase64(byte[] data)
            => Convert.ToBase64String(data).TrimEnd('=');

        private static byte[] FromUnpaddedBase64(string base64String, string paramName)
        {
            var paddingLength = (4 - (base64String.Length % 4)) % 4;

            if (base64String.Length == 0 || paddingLength == 3)
            {
                throw CreateInvalidHashException(paramName);
            }

            try
            {
                return Convert.FromBase64String(base64String + new string('=', paddingLength));
            }
            catch (FormatException)
            {
                throw CreateInvalidHashException(paramName);
            }
        }

        private static ArgumentException CreateInvalidHashException(string paramName)
            => CreateFormattedArgumentException(LibraryResources.Validation_InvalidPasswordHash, paramName);

        private static void CheckInputText(string inputText, string paramName)
        {
            if (string.IsNullOrWhiteSpace(inputText))
            {
                ThrowFormattedArgumentException(LibraryResources.Validation_ArgumentStringNullEmpytOrWhitespace, paramName);
            }
        }

        #endregion Private methods
    }
}
