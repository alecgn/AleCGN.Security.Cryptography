using AleCGN.Security.Cryptography.CLI.Infrastructure;
using AleCGN.Security.Cryptography.Encoders;
using System.CommandLine;

namespace AleCGN.Security.Cryptography.CLI.Options
{
    /// <summary>
    /// "--key", "--key-file" and "--key-encoding" options.
    /// </summary>
    internal sealed class KeyOptions
    {
        private const string _utf8Encoding = "utf8";

        private readonly Option<string?> _key = new("--key", "-k")
        {
            Description = "Encoded key. Prefer --key-file: command-line arguments are visible in the shell history and process list.",
            HelpName = "key"
        };

        private readonly Option<string?> _keyFile = new("--key-file")
        {
            Description = "Text file containing the encoded key.",
            HelpName = "path"
        };

        private readonly ChoiceOption<IEncoder?> _keyEncoding;

        /// <param name="command">The command that receives the options.</param>
        /// <param name="allowUtf8Key">Accept keys that are plain text instead of encoded bytes.</param>
        public KeyOptions(Command command, bool allowUtf8Key = false)
        {
            var encodings = Choices.Encoders.Select(encoder => (encoder.Name, (IEncoder?)encoder.Value));

            if (allowUtf8Key)
            {
                encodings = encodings.Append((_utf8Encoding, null));
            }

            _keyEncoding = new ChoiceOption<IEncoder?>(
                "--key-encoding",
                null,
                allowUtf8Key ? $"Encoding of the key (\"{_utf8Encoding}\" uses the text itself as the key)." : "Encoding of the key.",
                [.. encodings],
                "base64");

            command.Options.Add(_key);
            command.Options.Add(_keyFile);
            command.Options.Add(_keyEncoding);
            command.Validators.Add(result =>
            {
                if (result.GetResult(_key) is null == result.GetResult(_keyFile) is null)
                {
                    result.AddError("Provide the key with either --key or --key-file.");
                }
            });
        }

        public byte[] Read(ParseResult parseResult)
        {
            var key = parseResult.GetValue(_key)
                ?? TextFormat.TrimFinalLineBreak(File.ReadAllText(parseResult.GetValue(_keyFile)!));

            if (string.IsNullOrWhiteSpace(key))
            {
                throw new CliException("The key is empty.");
            }

            var encoder = _keyEncoding.Read(parseResult);

            if (encoder is null)
            {
                return TextFormat.StrictUtf8.GetBytes(key);
            }

            try
            {
                return encoder.Decode(key);
            }
            catch (ArgumentException)
            {
                throw new CliException($"The key is not a valid {parseResult.GetValue(_keyEncoding)} string (see --key-encoding).");
            }
        }
    }
}
