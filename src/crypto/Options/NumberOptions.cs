using System.CommandLine;
using System.Numerics;

namespace AleCGN.Security.Cryptography.CLI.Options
{
    internal static class NumberOptions
    {
        public static Option<int> CreateBufferSize()
            => Create("--buffer-size", "Read buffer size for files, in KB.", 64, 1, 1024 * 1024);

        public static Option<T> Create<T>(string name, string description, T defaultValue, T minimum, T maximum)
            where T : struct, INumber<T>
        {
            var option = new Option<T>(name)
            {
                Description = description,
                HelpName = "number",
                DefaultValueFactory = _ => defaultValue
            };

            option.Validators.Add(result =>
            {
                // Values that are not numbers are already reported by the parser.
                if (result.Tokens.Count == 1 &&
                    T.TryParse(result.Tokens[0].Value, null, out var value) &&
                    (value < minimum || value > maximum))
                {
                    result.AddError($"Option '{name}' must be between {minimum} and {maximum}.");
                }
            });

            return option;
        }
    }
}
