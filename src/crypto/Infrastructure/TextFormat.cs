using System.Text;

namespace AleCGN.Security.Cryptography.CLI.Infrastructure
{
    internal static class TextFormat
    {
        /// <summary>
        /// UTF-8 without BOM that rejects invalid sequences instead of silently replacing them.
        /// </summary>
        public static readonly Encoding StrictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

        /// <summary>
        /// Removes the single line break that shells and text editors append to the content.
        /// </summary>
        public static string TrimFinalLineBreak(string text)
        {
            if (text.EndsWith("\r\n", StringComparison.Ordinal))
            {
                return text[..^2];
            }

            return text.EndsWith('\n') ? text[..^1] : text;
        }
    }
}
