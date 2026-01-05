using System.Net;
using System.Text.RegularExpressions;

namespace SafeVaultApp.Backend.Helpers
{
    public static class InputValidationHelper
    {
        // Allow only letters, numbers, dots, underscores, and @ for emails
        private static readonly Regex SafeTextPattern =
            new Regex(@"^[a-zA-Z0-9@._-]+$", RegexOptions.Compiled);

        // Detect common SQL injection patterns
        private static readonly Regex SqlInjectionPattern =
            new Regex(@"('|--|;|/\*|\*/|\b(SELECT|INSERT|DELETE|UPDATE|DROP|EXEC|UNION)\b)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        // Detect XSS attempts
        private static readonly Regex XssPattern =
            new Regex(@"(<script|</script>|javascript:|onerror=|onload=)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        public static string ValidateAndSanitize(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                throw new ArgumentException("Input cannot be empty.");

            // Trim whitespace
            input = input.Trim();

            // Block SQL Injection attempts
            if (SqlInjectionPattern.IsMatch(input))
                throw new ArgumentException("Potential SQL injection detected.");

            // Block XSS attempts
            if (XssPattern.IsMatch(input))
                throw new ArgumentException("Potential XSS attack detected.");

            // Enforce allowed character set
            if (!SafeTextPattern.IsMatch(input))
                throw new ArgumentException("Input contains invalid characters.");

            // Encode output to prevent XSS
            return WebUtility.HtmlEncode(input);
        }
    }

}
