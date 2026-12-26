using AleCGN.Security.Cryptography.CLI.Infrastructure;
using AleCGN.Security.Cryptography.CLI.Options;
using System.CommandLine;
using System.Text;

namespace AleCGN.Security.Cryptography.CLI.Commands
{
    internal static class EncodingCommands
    {
        public static Command CreateEncode()
        {
            var command = new Command("encode", "Encode a string or file (Base64, Base64Url, Base32, hexadecimal). Files of any size are processed in blocks.");
            var encoding = Choices.CreateEncodingOption("Output encoding.", null);
            command.Options.Add(encoding);
            var input = new InputOptions(command);
            var output = new OutputOptions(command, "File to receive the encoded text (default: standard output).");
            var bufferSize = NumberOptions.CreateBufferSize();

            command.Options.Add(bufferSize);

            command.SetAction(async (parseResult, cancellationToken) =>
            {
                var encoder = encoding.Read(parseResult);
                var source = input.Read(parseResult);

                if (source.IsFile)
                {
                    await ProcessFileAsync(
                        encoder.EncodeFileAsync, source.Value, output, parseResult.GetValue(bufferSize), parseResult, cancellationToken);
                }
                else
                {
                    await output.WriteTextAsync(parseResult, encoder.Encode(source.Value), isPrivate: false, cancellationToken);
                }

                return ExitCode.Success;
            });

            return command;
        }

        public static Command CreateDecode()
        {
            var command = new Command("decode", "Decode a string or text file (Base64, Base64Url, Base32, hexadecimal). Files of any size are processed in blocks, ignoring line breaks and spaces.");
            var encoding = Choices.CreateEncodingOption("Input encoding.", null);
            command.Options.Add(encoding);
            var input = new InputOptions(command);
            var output = new OutputOptions(command, "File to receive the decoded bytes; required when they are not UTF-8 text.");
            var bufferSize = NumberOptions.CreateBufferSize();

            command.Options.Add(bufferSize);

            command.SetAction(async (parseResult, cancellationToken) =>
            {
                var encoder = encoding.Read(parseResult);
                var source = input.Read(parseResult);

                if (source.IsFile)
                {
                    await ProcessFileAsync(
                        encoder.DecodeFileAsync, source.Value, output, parseResult.GetValue(bufferSize), parseResult, cancellationToken);

                    return ExitCode.Success;
                }

                var decoded = encoder.Decode(source.Value);

                if (output.ReadPath(parseResult) is { } path)
                {
                    await OutputFile.WriteBytesAsync(path, output.ReadForce(parseResult), decoded, cancellationToken);
                }
                else
                {
                    Console.WriteLine(ToText(decoded));
                }

                return ExitCode.Success;
            });

            return command;
        }

        private delegate Task ConvertFile(
            string inputPath, string outputPath, int bufferSizeInKB, IProgress<int> progress, CancellationToken cancellationToken);

        private static async Task ProcessFileAsync(
            ConvertFile convertFile,
            string inputPath,
            OutputOptions output,
            int bufferSize,
            ParseResult parseResult,
            CancellationToken cancellationToken)
        {
            FileContent.EnsureNotEmpty(inputPath);

            if (output.ReadPath(parseResult) is { } path)
            {
                await OutputFile.WriteAsync(path, output.ReadForce(parseResult), ConvertAsync);
            }
            else
            {
                await OutputFile.WriteToConsoleAsync(ConvertAsync, cancellationToken);
            }

            async Task ConvertAsync(string temporaryPath)
            {
                using var progress = new ConsoleProgressBar();

                await convertFile(inputPath, temporaryPath, bufferSize, progress, cancellationToken);
            }
        }

        private static string ToText(byte[] decoded)
        {
            try
            {
                return TextFormat.StrictUtf8.GetString(decoded);
            }
            catch (DecoderFallbackException)
            {
                throw OutputFile.CreateNotTextException();
            }
        }
    }
}
