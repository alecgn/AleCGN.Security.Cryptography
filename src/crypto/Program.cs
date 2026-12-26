using AleCGN.Security.Cryptography.CLI.Commands;
using AleCGN.Security.Cryptography.CLI.Infrastructure;
using System.CommandLine;
using System.Text;

namespace AleCGN.Security.Cryptography.CLI
{
    internal static class Program
    {
        private static async Task<int> Main(string[] args)
        {
            var originalOutputEncoding = Console.OutputEncoding;

            // Decrypted and decoded texts can contain any Unicode character.
            Console.OutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

            try
            {
                // Response files are disabled: "@name" must be a valid password or input string.
                var parserConfiguration = new ParserConfiguration { ResponseFileTokenReplacer = null };
                var invocationConfiguration = new InvocationConfiguration { EnableDefaultExceptionHandler = false };

                return await CreateRootCommand().Parse(args, parserConfiguration).InvokeAsync(invocationConfiguration);
            }
            catch (OperationCanceledException)
            {
                Console.Error.WriteLine("Operation cancelled.");

                return ExitCode.Cancelled;
            }
            catch (Exception exception)
            {
                Console.Error.WriteLine($"Error: {GetMessage(exception)}");

                return ExitCode.Error;
            }
            finally
            {
                // On Windows the encoding belongs to the console window and would outlive this process.
                Console.OutputEncoding = originalOutputEncoding;
            }
        }

        private static RootCommand CreateRootCommand()
            => new("Command-line interface for the AleCGN.Security.Cryptography library.")
            {
                EncryptionCommands.CreateEncrypt(),
                EncryptionCommands.CreateDecrypt(),
                DigestCommands.CreateHash(),
                DigestCommands.CreateHmac(),
                PasswordCommands.Create(),
                KeyDerivationCommands.Create(),
                SignatureCommands.CreateSign(),
                SignatureCommands.CreateVerify(),
                KeyExchangeCommands.CreateAgree(),
                KeyExchangeCommands.CreateKemCommand(),
                KeyGenerationCommands.CreateKeygen(),
                KeyGenerationCommands.CreateRandom(),
                EncodingCommands.CreateEncode(),
                EncodingCommands.CreateDecode()
            };

        /// <summary>
        /// Removes the parameter name that .NET appends to argument errors, which is meaningless outside the code.
        /// </summary>
        private static string GetMessage(Exception exception)
            => exception is ArgumentException { ParamName: { } paramName }
                ? exception.Message.Replace($" (Parameter '{paramName}')", string.Empty)
                : exception.Message;
    }
}
