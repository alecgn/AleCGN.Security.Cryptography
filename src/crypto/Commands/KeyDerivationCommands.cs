using AleCGN.Security.Cryptography.CLI.Infrastructure;
using AleCGN.Security.Cryptography.CLI.Options;
using AleCGN.Security.Cryptography.Encoders;
using AleCGN.Security.Cryptography.Hash;
using AleCGN.Security.Cryptography.KeyDerivation;
using System.CommandLine;

namespace AleCGN.Security.Cryptography.CLI.Commands
{
    internal static class KeyDerivationCommands
    {
        public static Command Create()
            => new("kdf", "Derive keys from passwords (PBKDF2, Argon2id, scrypt) or from other keys (HKDF).")
            {
                CreatePbkdf2(),
                CreateArgon2id(),
                CreateScrypt(),
                CreateHkdf()
            };

        private static Command CreatePbkdf2()
        {
            var command = new Command("pbkdf2", "Derive or verify a key from a password with PBKDF2 (RFC 8018).");
            var options = new PasswordDerivationOptions(command);
            var pbkdf2Options = new Pbkdf2Options(command);

            command.SetAction((parseResult, cancellationToken) => RunAsync(options, parseResult, (encoder, keySize) =>
            {
                var pbkdf2 = new Pbkdf2(encoder, pbkdf2Options.Read(parseResult, keySize));

                return new PasswordDerivation(
                    password => pbkdf2.DeriveTextKeyAsync(password, cancellationToken),
                    (password, salt) => pbkdf2.DeriveTextKeyAsync(password, salt, cancellationToken),
                    (password, salt, expectedKey) => pbkdf2.VerifyTextKeyAsync(password, salt, expectedKey, cancellationToken));
            }));

            return command;
        }

        private static Command CreateArgon2id()
        {
            var command = new Command("argon2id", "Derive or verify a key from a password with Argon2id (RFC 9106).");
            var options = new PasswordDerivationOptions(command);
            var argon2idOptions = new Argon2idOptions(command);

            command.SetAction((parseResult, cancellationToken) => RunAsync(options, parseResult, (encoder, keySize) =>
            {
                var argon2id = new Argon2id(encoder, argon2idOptions.Read(parseResult, keySize));

                return new PasswordDerivation(
                    password => argon2id.DeriveTextKeyAsync(password, cancellationToken),
                    (password, salt) => argon2id.DeriveTextKeyAsync(password, salt, cancellationToken),
                    (password, salt, expectedKey) => argon2id.VerifyTextKeyAsync(password, salt, expectedKey, cancellationToken));
            }));

            return command;
        }

        private static Command CreateScrypt()
        {
            var command = new Command("scrypt", "Derive or verify a key from a password with scrypt (RFC 7914).");
            var options = new PasswordDerivationOptions(command);
            var scryptOptions = new ScryptOptions(command);

            command.SetAction((parseResult, cancellationToken) => RunAsync(options, parseResult, (encoder, keySize) =>
            {
                var scrypt = new Scrypt(encoder, scryptOptions.Read(parseResult, keySize));

                return new PasswordDerivation(
                    password => scrypt.DeriveTextKeyAsync(password, cancellationToken),
                    (password, salt) => scrypt.DeriveTextKeyAsync(password, salt, cancellationToken),
                    (password, salt, expectedKey) => scrypt.VerifyTextKeyAsync(password, salt, expectedKey, cancellationToken));
            }));

            return command;
        }

        private static Command CreateHkdf()
        {
            var command = new Command("hkdf", "Derive a key from strong key material with HKDF (RFC 5869). Not suitable for passwords.");
            var key = new KeyOptions(command, allowUtf8Key: true);
            var algorithm = new ChoiceOption<HashAlgorithmKind>("--algorithm", "-a", "Hash algorithm.", Choices.InnerHashAlgorithms, "sha256");
            var keySize = SizeOptions.CreateKeySize();
            var salt = new Option<string?>("--salt") { Description = "Optional salt, encoded according to --encoding.", HelpName = "salt" };
            var info = new Option<string?>("--info")
            {
                Description = "Text that identifies the purpose of the key; different texts produce independent keys.",
                HelpName = "text"
            };
            var encoding = Choices.CreateEncodingOption("Encoding of the derived key and of --salt.", "base64");

            command.Options.Add(algorithm);
            command.Options.Add(keySize);
            command.Options.Add(salt);
            command.Options.Add(info);
            command.Options.Add(encoding);

            command.SetAction(async (parseResult, cancellationToken) =>
            {
                var encoder = encoding.Read(parseResult);
                var derivedKey = await new Hkdf(encoder, algorithm.Read(parseResult)).DeriveKeyAsync(
                    key.Read(parseResult),
                    parseResult.GetValue(keySize),
                    parseResult.GetValue(salt) is { } encodedSalt ? encoder.Decode(encodedSalt) : null,
                    parseResult.GetValue(info) is { } text ? TextFormat.StrictUtf8.GetBytes(text) : null,
                    cancellationToken);

                Console.WriteLine(encoder.Encode(derivedKey));

                return ExitCode.Success;
            });

            return command;
        }

        private static async Task<int> RunAsync(
            PasswordDerivationOptions options, ParseResult parseResult, Func<IEncoder, int, PasswordDerivation> createDerivation)
        {
            var encoder = options.Encoding.Read(parseResult);
            var salt = parseResult.GetValue(options.Salt);
            var expectedKey = parseResult.GetValue(options.Verify);
            var keySize = expectedKey is null ? parseResult.GetValue(options.KeySize) : encoder.Decode(expectedKey).Length;
            var derivation = createDerivation(encoder, keySize);
            var password = options.Password.Read(parseResult);

            if (expectedKey is not null)
            {
                return Verification.Report(await derivation.Verify(password, salt!, expectedKey));
            }

            string derivedKey;

            if (salt is null)
            {
                var result = await derivation.DeriveWithRandomSalt(password);

                derivedKey = result.EncodedKey;
                salt = result.EncodedSalt;
            }
            else
            {
                derivedKey = await derivation.Derive(password, salt);
            }

            Console.WriteLine($"Key: {derivedKey}");
            Console.WriteLine($"Salt: {salt}");

            return ExitCode.Success;
        }

        /// <summary>
        /// Common shape of <see cref="IPbkdf2"/>, <see cref="IArgon2id"/> and <see cref="IScrypt"/>.
        /// </summary>
        private sealed record PasswordDerivation(
            Func<string, Task<EncodedKeyDerivationResult>> DeriveWithRandomSalt,
            Func<string, string, Task<string>> Derive,
            Func<string, string, string, Task<bool>> Verify);

        private sealed class PasswordDerivationOptions
        {
            public PasswordDerivationOptions(Command command)
            {
                Password = new PasswordOptions(command, confirm: false);

                command.Options.Add(Salt);
                command.Options.Add(KeySize);
                command.Options.Add(Encoding);
                command.Options.Add(Verify);
                command.Validators.Add(result =>
                {
                    if (result.GetResult(Verify) is not null && result.GetResult(Salt) is null)
                    {
                        result.AddError("Option --verify requires --salt.");
                    }
                });
            }

            public PasswordOptions Password { get; }

            public Option<string?> Salt { get; } = new("--salt")
            {
                Description = "Salt, encoded according to --encoding (default: a new random salt).",
                HelpName = "salt"
            };

            public Option<int> KeySize { get; } = SizeOptions.CreateKeySize();

            public ChoiceOption<EncoderBase> Encoding { get; } = Choices.CreateEncodingOption(
                "Encoding of the derived key, of --salt and of --verify.", "base64");

            public Option<string?> Verify { get; } = new("--verify", "-c")
            {
                Description = "Expected key to compare with the derived one. Exit code: 0 = match, 2 = no match.",
                HelpName = "expected"
            };
        }
    }
}
