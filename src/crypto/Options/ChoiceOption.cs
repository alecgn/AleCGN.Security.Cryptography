using System.CommandLine;

namespace AleCGN.Security.Cryptography.CLI.Options
{
    /// <summary>
    /// Option that accepts only a fixed set of names (case-insensitive), each one mapped to a value.
    /// </summary>
    internal sealed class ChoiceOption<T> : Option<string>
    {
        private readonly Dictionary<string, T> _choices;

        /// <param name="name">The option name.</param>
        /// <param name="alias">The short alias, or null.</param>
        /// <param name="description">The help text.</param>
        /// <param name="choices">The accepted names and their values.</param>
        /// <param name="defaultChoice">The name used when the option is omitted; when null, the option is required.</param>
        public ChoiceOption(string name, string? alias, string description, (string Name, T Value)[] choices, string? defaultChoice)
            : base(name, alias is null ? [] : [alias])
        {
            _choices = choices.ToDictionary(choice => choice.Name, choice => choice.Value, StringComparer.OrdinalIgnoreCase);

            Description = description;
            Required = defaultChoice is null;

            if (defaultChoice is not null)
            {
                DefaultValueFactory = _ => defaultChoice;
            }

            AcceptOnlyFromAmong(StringComparer.OrdinalIgnoreCase, [.. choices.Select(choice => choice.Name)]);
        }

        public T Read(ParseResult parseResult)
            => _choices[parseResult.GetRequiredValue(this)];
    }
}
