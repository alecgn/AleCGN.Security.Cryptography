using AleCGN.Security.Cryptography.KeyDerivation;
using System.CommandLine;

namespace AleCGN.Security.Cryptography.CLI.Options
{
    /// <summary>
    /// PBKDF2 cost options, with the library defaults.
    /// </summary>
    internal sealed class Pbkdf2Options
    {
        private static readonly Pbkdf2Configuration _defaults = Pbkdf2Configuration.Default;

        private readonly ChoiceOption<Pbkdf2PseudoRandomFunction> _pseudoRandomFunction = new(
            "--prf", null, "HMAC hash algorithm used as pseudo-random function.", Choices.PseudoRandomFunctions, "sha256");

        private readonly Option<int> _iterations = NumberOptions.Create(
            "--iterations", "Number of iterations.", _defaults.Iterations, 1, int.MaxValue);

        private readonly Option<int> _saltSize = SizeOptions.CreateSaltSize(_defaults.SaltSize);

        public Pbkdf2Options(Command command)
        {
            command.Options.Add(_pseudoRandomFunction);
            command.Options.Add(_iterations);
            command.Options.Add(_saltSize);
        }

        public Pbkdf2Configuration Read(ParseResult parseResult, int? derivedKeySize = null)
            => new(
                _pseudoRandomFunction.Read(parseResult),
                parseResult.GetValue(_iterations),
                parseResult.GetValue(_saltSize),
                derivedKeySize ?? _defaults.DerivedKeySize);
    }

    /// <summary>
    /// Argon2id cost options, with the library defaults.
    /// </summary>
    internal sealed class Argon2idOptions
    {
        private static readonly Argon2idConfiguration _defaults = Argon2idConfiguration.Default;

        private readonly Option<int> _memorySize = NumberOptions.Create(
            "--memory", "Memory size, in KB.", _defaults.MemorySizeInKB, 8, int.MaxValue);

        private readonly Option<int> _iterations = NumberOptions.Create(
            "--iterations", "Number of iterations.", _defaults.Iterations, 1, int.MaxValue);

        private readonly Option<int> _parallelism = NumberOptions.Create(
            "--parallelism", "Degree of parallelism.", _defaults.Parallelism, 1, 255);

        private readonly Option<int> _saltSize = SizeOptions.CreateSaltSize(_defaults.SaltSize);

        public Argon2idOptions(Command command)
        {
            command.Options.Add(_memorySize);
            command.Options.Add(_iterations);
            command.Options.Add(_parallelism);
            command.Options.Add(_saltSize);
        }

        public Argon2idConfiguration Read(ParseResult parseResult, int? derivedKeySize = null)
            => new(
                parseResult.GetValue(_memorySize),
                parseResult.GetValue(_iterations),
                parseResult.GetValue(_parallelism),
                parseResult.GetValue(_saltSize),
                derivedKeySize ?? _defaults.DerivedKeySize);
    }

    /// <summary>
    /// scrypt cost options, with the library defaults.
    /// </summary>
    internal sealed class ScryptOptions
    {
        private static readonly ScryptConfiguration _defaults = ScryptConfiguration.Default;

        private readonly Option<int> _costFactor = NumberOptions.Create(
            "--cost-factor", "CPU/memory cost (N), a power of 2. The memory in use is 128 * N * block size, in bytes.", _defaults.CostFactor, 2, 1 << 30);

        private readonly Option<int> _blockSize = NumberOptions.Create(
            "--block-size", "Block size (r).", _defaults.BlockSize, 1, int.MaxValue);

        private readonly Option<int> _parallelism = NumberOptions.Create(
            "--parallelism", "Parallelism (p).", _defaults.Parallelism, 1, int.MaxValue);

        private readonly Option<int> _saltSize = SizeOptions.CreateSaltSize(_defaults.SaltSize);

        public ScryptOptions(Command command)
        {
            command.Options.Add(_costFactor);
            command.Options.Add(_blockSize);
            command.Options.Add(_parallelism);
            command.Options.Add(_saltSize);
        }

        public ScryptConfiguration Read(ParseResult parseResult, int? derivedKeySize = null)
            => new(
                parseResult.GetValue(_costFactor),
                parseResult.GetValue(_blockSize),
                parseResult.GetValue(_parallelism),
                parseResult.GetValue(_saltSize),
                derivedKeySize ?? _defaults.DerivedKeySize);
    }

    /// <summary>
    /// bcrypt cost option, with the library default.
    /// </summary>
    internal sealed class BcryptOptions
    {
        private readonly Option<int> _cost = NumberOptions.Create(
            "--cost", "Base-2 logarithm of the number of iterations.", BcryptConfiguration.Default.Cost, 4, 31);

        public BcryptOptions(Command command)
        {
            command.Options.Add(_cost);
        }

        public BcryptConfiguration Read(ParseResult parseResult)
            => new(parseResult.GetValue(_cost));
    }

    internal static class SizeOptions
    {
        private const int _maximumSize = 1024 * 1024;

        public static Option<int> CreateSaltSize(int defaultValue)
            => NumberOptions.Create("--salt-size", "Size of the random salt, in bytes.", defaultValue, 8, _maximumSize);

        public static Option<int> CreateKeySize()
            => NumberOptions.Create("--key-size", "Size of the derived key, in bytes.", 32, 1, _maximumSize);
    }
}
