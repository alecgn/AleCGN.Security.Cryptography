namespace AleCGN.Security.Cryptography.CLI.Infrastructure
{
    /// <summary>
    /// Expected failure whose message is shown to the user as is.
    /// </summary>
    internal sealed class CliException(string message) : Exception(message);
}
