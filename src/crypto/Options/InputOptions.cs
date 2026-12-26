using AleCGN.Security.Cryptography.CLI.Infrastructure;
using System.CommandLine;
using System.Text;

namespace AleCGN.Security.Cryptography.CLI.Options
{
    /// <summary>
    /// Input of a command: a string or the path of an existing file.
    /// </summary>
    internal sealed record CommandInput(bool IsFile, string Value);

    /// <summary>
    /// "--input-type" and "--input" options, shared by every command that processes strings and files.
    /// </summary>
    internal sealed class InputOptions
    {
        private readonly ChoiceOption<bool> _inputType = new(
            "--input-type", "-t", "Whether the input is a string or the path of a file.", [("string", false), ("file", true)], "string");

        private readonly Option<string?> _input = new("--input", "-i")
        {
            Description = "Input string or file path. When omitted, a string is read from the standard input (UTF-8, without its final line break).",
            HelpName = "string|path"
        };

        public InputOptions(Command command)
        {
            command.Options.Add(_inputType);
            command.Options.Add(_input);
        }

        public CommandInput Read(ParseResult parseResult)
        {
            var isFile = _inputType.Read(parseResult);
            var value = parseResult.GetValue(_input);

            if (isFile)
            {
                if (string.IsNullOrWhiteSpace(value))
                {
                    throw new CliException("No input file provided: use --input <path>.");
                }

                return File.Exists(value) ? new CommandInput(true, value) : throw new CliException($"File not found: {value}");
            }

            value ??= ReadStandardInput();

            // The library does not process blank strings.
            return string.IsNullOrWhiteSpace(value) ? throw new CliException("The input string is empty.") : new CommandInput(false, value);
        }

        private static string ReadStandardInput()
        {
            if (!Console.IsInputRedirected)
            {
                throw new CliException("No input provided: use --input or pipe a string to the command.");
            }

            // Byte order marks of other encodings must not be honored: binary content could start with them.
            using var reader = new StreamReader(
                Console.OpenStandardInput(), TextFormat.StrictUtf8, detectEncodingFromByteOrderMarks: false);

            try
            {
                // Some shells prepend the UTF-8 byte order mark to piped strings.
                return TextFormat.TrimFinalLineBreak(reader.ReadToEnd().TrimStart('\uFEFF'));
            }
            catch (DecoderFallbackException)
            {
                throw new CliException("The standard input is not valid UTF-8 text; for binary content use --input-type file.");
            }
        }
    }
}
