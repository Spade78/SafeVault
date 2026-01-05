using System.ComponentModel.DataAnnotations;

namespace SafeVaultApp.Backend.Data.Models
{

    public class User
    {
        public int UserID { get; set; }

        [Required]
        [MaxLength(100)]
        public string Username { get; set; }

        [Required]
        [EmailAddress]
        [MaxLength(100)]
        public string Email { get; set; }

        [Required]
        public string PasswordHash { get; set; }

        [Required]
        [MaxLength(20)]
        public string Role { get; set; } = "User"; // Default role
    }
}
