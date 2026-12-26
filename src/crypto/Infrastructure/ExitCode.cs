namespace AleCGN.Security.Cryptography.CLI.Infrastructure
{
    internal static class ExitCode
    {
        public const int Success = 0;

        /// <summary>
        /// Invalid usage or failed operation.
        /// </summary>
        public const int Error = 1;

        /// <summary>
        /// The operation ran, but the answer is negative: hash/HMAC/key/password/signature does not match,
        /// or the password hash needs to be regenerated.
        /// </summary>
        public const int NoMatch = 2;

        public const int Cancelled = 130;
    }
}
