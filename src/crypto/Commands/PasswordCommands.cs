using AleCGN.Security.Cryptography.CLI.Infrastructure;
using AleCGN.Security.Cryptography.CLI.Options;
using AleCGN.Security.Cryptography.KeyDerivation;
using System.CommandLine;

namespace AleCGN.Security.Cryptography.CLI.Commands
{
    /// <summary>
    /// Password storage with self-contained hashes (PHC format).
    /// </summary>
    internal static class PasswordCommands
    {
        public static Command Create()
            => new("password", "Hash and verify passwords for storage (self-contained PHC format).")
            {
                CreateHash(),
                CreateVerify(),
                CreateNeedsRehash()
            };

        private static Command CreateHash()
        {
            var command = new Command("hash", "Generate the hash of a password.");

            AddAlgorithms(command, subcommand =>
            {
                var password = new PasswordOptions(subcommand, confirm: true);

                return async (hasher, parseResult, cancellationToken) =>
                {
                    Console.WriteLine(await hasher.HashPasswordAsync(password.Read(parseResult), cancellationToken));

                    return ExitCode.Success;
                };
            });

            return command;
        }

        private static Command CreateVerify()
        {
            var command = new Command("verify", "Verify a password against a stored hash. Exit code: 0 = match, 2 = no match.");
            var password = new PasswordOptions(command, confirm: false);
            var hashedPassword = CreateHashedPasswordOption();

            command.Options.Add(hashedPassword);

            command.SetAction(async (parseResult, cancellationToken) =>
            {
                // The algorithm and its parameters are read from the stored hash.
                var isValid = await new PasswordHasher().VerifyPasswordAsync(
                    password.Read(parseResult), parseResult.GetRequiredValue(hashedPassword), cancellationToken);

                return Verification.Report(isValid);
            });

            return command;
        }

        private static Command CreateNeedsRehash()
        {
            const string description = "Check whether a stored hash differs from the given parameters. Exit code: 0 = up to date, 2 = needs rehash.";

            var command = new Command("needs-rehash", description);

            AddAlgorithms(command, CreateHandler);

            return command;

            static RunHasher CreateHandler(Command subcommand)
            {
                var hashedPassword = CreateHashedPasswordOption();

                subcommand.Options.Add(hashedPassword);

                return async (hasher, parseResult, cancellationToken) =>
                {
                    var needsRehash = await hasher.NeedsRehashAsync(parseResult.GetRequiredValue(hashedPassword), cancellationToken);

                    return Verification.Report(!needsRehash, "UP TO DATE", "NEEDS REHASH");
                };
            }
        }

        private delegate Task<int> RunHasher(IPasswordHasher hasher, ParseResult parseResult, CancellationToken cancellationToken);

        /// <summary>
        /// Adds a subcommand for each algorithm, with its own cost options.
        /// </summary>
        private static void AddAlgorithms(Command command, Func<Command, RunHasher> configure)
        {
            Add("argon2id", "Argon2id (recommended).", subcommand =>
            {
                var options = new Argon2idOptions(subcommand);

                return parseResult => new PasswordHasher(options.Read(parseResult));
            });
            Add("scrypt", "scrypt.", subcommand =>
            {
                var options = new ScryptOptions(subcommand);

                return parseResult => new PasswordHasher(options.Read(parseResult));
            });
            Add("bcrypt", "bcrypt, for compatibility with other systems (passwords of up to 72 bytes).", subcommand =>
            {
                var options = new BcryptOptions(subcommand);

                return parseResult => new PasswordHasher(options.Read(parseResult));
            });
            Add("pbkdf2", "PBKDF2 (e.g. for FIPS-constrained environments).", subcommand =>
            {
                var options = new Pbkdf2Options(subcommand);

                return parseResult => new PasswordHasher(options.Read(parseResult));
            });

            void Add(string name, string description, Func<Command, Func<ParseResult, IPasswordHasher>> addOptions)
            {
                var subcommand = new Command(name, description);
                var run = configure(subcommand);
                var createHasher = addOptions(subcommand);

                subcommand.SetAction((parseResult, cancellationToken) => run(createHasher(parseResult), parseResult, cancellationToken));
                command.Subcommands.Add(subcommand);
            }
        }

        private static Option<string> CreateHashedPasswordOption()
            => new("--hash", "-s")
            {
                Description = "Stored password hash. Use single quotes in PowerShell and Unix shells, because it contains \"$\".",
                HelpName = "phc-hash",
                Required = true
            };
    }
}
