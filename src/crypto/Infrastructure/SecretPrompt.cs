using System.Text;

namespace AleCGN.Security.Cryptography.CLI.Infrastructure
{
    internal static class SecretPrompt
    {
        /// <summary>
        /// Reads a password from the console without echoing it.
        /// </summary>
        public static string ReadPassword(bool confirm)
        {
            if (Console.IsInputRedirected)
            {
                throw new CliException("No password provided: use --password or --password-file.");
            }

            var password = ReadHidden("Password: ");

            if (confirm && ReadHidden("Confirm password: ") != password)
            {
                throw new CliException("The passwords do not match.");
            }

            return password;
        }

        private static string ReadHidden(string label)
        {
            Console.Error.Write(label);

            var secret = new StringBuilder();

            while (true)
            {
                var key = Console.ReadKey(intercept: true);

                if (key.Key == ConsoleKey.Enter)
                {
                    Console.Error.WriteLine();

                    return secret.ToString();
                }

                if (key.Key == ConsoleKey.Backspace)
                {
                    if (secret.Length > 0)
                    {
                        secret.Length--;
                    }
                }
                else if (!char.IsControl(key.KeyChar))
                {
                    secret.Append(key.KeyChar);
                }
            }
        }
    }
}
