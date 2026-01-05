using System.Security.Cryptography;
namespace SafeVaultApp.Backend.Helpers
{
    public static class PasswordHelper
    {
        private const int WorkFactor = 12;

        // Hash a password for storage
        public static string HashPassword(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
                throw new ArgumentException("Password cannot be empty.");

            // Default work factor is 12
            return BCrypt.Net.BCrypt.HashPassword(password, WorkFactor);
        }

        // Verify password against stored hash
        public static bool VerifyPassword(string password, string storedHash)
        {
            if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(storedHash))
                return false;

            return BCrypt.Net.BCrypt.Verify(password, storedHash);
        }
    }

}
