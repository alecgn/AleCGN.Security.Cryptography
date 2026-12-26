using AleCGN.Security.Cryptography.CLI.Infrastructure;
using System.CommandLine;

namespace AleCGN.Security.Cryptography.CLI.Options
{
    /// <summary>
    /// "--output" and "--force" options.
    /// </summary>
    internal sealed class OutputOptions
    {
        private readonly Option<string?> _output;

        private readonly Option<bool> _force = new("--force")
        {
            Description = "Overwrite the output file if it already exists."
        };

        public OutputOptions(Command command, string description)
        {
            _output = new Option<string?>("--output", "-o") { Description = description, HelpName = "path" };

            command.Options.Add(_output);
            command.Options.Add(_force);
        }

        public string? ReadPath(ParseResult parseResult)
            => parseResult.GetValue(_output);

        public bool ReadForce(ParseResult parseResult)
            => parseResult.GetValue(_force);

        /// <summary>
        /// Writes the text to the output file, when provided, or to the standard output.
        /// </summary>
        public async Task WriteTextAsync(ParseResult parseResult, string text, bool isPrivate, CancellationToken cancellationToken)
        {
            if (ReadPath(parseResult) is { } path)
            {
                await OutputFile.WriteTextAsync(path, ReadForce(parseResult), text, isPrivate, cancellationToken);
            }
            else
            {
                Console.WriteLine(text);
            }
        }
    }
}
