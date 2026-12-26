using AleCGN.Security.Cryptography.CLI.Infrastructure;
using System.CommandLine;

namespace AleCGN.Security.Cryptography.CLI.Options
{
    /// <summary>
    /// "--password" and "--password-file" options; when both are omitted, the password is prompted.
    /// </summary>
    internal sealed class PasswordOptions
    {
        private readonly bool _confirm;

        private readonly Option<string?> _password = new("--password", "-p")
        {
            Description = "Password. When omitted, it is prompted without being displayed, which keeps it out of the shell history.",
            HelpName = "password"
        };

        private readonly Option<string?> _passwordFile = new("--password-file")
        {
            Description = "Text file containing the password (its final line break is ignored).",
            HelpName = "path"
        };

        /// <param name="command">The command that receives the options.</param>
        /// <param name="confirm">Whether a prompted password must be typed twice.</param>
        public PasswordOptions(Command command, bool confirm)
        {
            _confirm = confirm;

            command.Options.Add(_password);
            command.Options.Add(_passwordFile);
            command.Validators.Add(result =>
            {
                if (result.GetResult(_password) is not null && result.GetResult(_passwordFile) is not null)
                {
                    result.AddError("Options --password and --password-file cannot be used together.");
                }
            });
        }

        public string Read(ParseResult parseResult)
        {
            var password = parseResult.GetValue(_password);

            if (password is null)
            {
                password = parseResult.GetValue(_passwordFile) is { } path
                    ? TextFormat.TrimFinalLineBreak(File.ReadAllText(path))
                    : SecretPrompt.ReadPassword(_confirm);
            }

            // The library does not accept blank passwords.
            return string.IsNullOrWhiteSpace(password) ? throw new CliException("The password is empty.") : password;
        }
    }
}
