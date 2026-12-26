namespace AleCGN.Security.Cryptography.CLI.Infrastructure
{
    internal static class Verification
    {
        /// <summary>
        /// Prints the result of a verification and returns the matching exit code.
        /// </summary>
        public static int Report(bool isValid, string validMessage = "MATCH", string invalidMessage = "DOES NOT MATCH")
        {
            Console.WriteLine(isValid ? validMessage : invalidMessage);

            return isValid ? ExitCode.Success : ExitCode.NoMatch;
        }
    }
}
