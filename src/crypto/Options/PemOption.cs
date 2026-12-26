using AleCGN.Security.Cryptography.CLI.Infrastructure;
using System.CommandLine;

namespace AleCGN.Security.Cryptography.CLI.Options
{
    /// <summary>
    /// Required option with the path of a PEM file.
    /// </summary>
    internal sealed class PemOption : Option<string>
    {
        public PemOption(string name, string description) : base(name)
        {
            Description = description;
            HelpName = "path";
            Required = true;
        }

        public static PemOption CreatePublicKey()
            => new("--public-key", "PEM file with the public key.");

        public static PemOption CreatePrivateKey()
            => new("--private-key", "PEM file with the private key.");

        public string Read(ParseResult parseResult)
        {
            var path = parseResult.GetRequiredValue(this);

            if (!File.Exists(path))
            {
                throw new CliException($"File not found: {path}");
            }

            var pem = File.ReadAllText(path);

            // The library treats a blank PEM as "key not provided".
            return string.IsNullOrWhiteSpace(pem) ? throw new CliException($"The PEM file is empty: {path}") : pem;
        }
    }
}
