using Microsoft.EntityFrameworkCore;
using SafeVaultApp.Backend.Data.Models;
using SafeVaultApp.Backend.Helpers;
using SafeVaultApp.Database;

namespace SafeVaultApp.Backend.Data
{

    public class UserRepository : IUserRepository
    {
        private readonly SafeVaultDbContext _context;

        public UserRepository(SafeVaultDbContext context)
        {
            _context = context;
        }

        public void CreateUser(string username, string email, string password)
        {
            var hashed = PasswordHelper.HashPassword(password);

            var user = new User
            {
                Username = username,
                Email = email
            };

            _context.Users.Add(user);
            _context.SaveChanges();
        }
        public User GetUserByUsername(string username)
        {
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentException("Username cannot be empty");

            // EF parameterizes this query automatically
            return _context.Users
                .AsNoTracking() // No need to track for read-only operations
                .SingleOrDefault(u => u.Username == username);
        }

        public List<User> SearchUsers(string searchTerm)
        {
            return _context.Users
                .Where(u => u.Username.Contains(searchTerm))
                .ToList();
        }

        public bool Login(string username, string password)
        {
            // EF automatically parameterizes this query
            var user = _context.Users
                .AsNoTracking()
                .SingleOrDefault(u => u.Username == username);

            // Avoid revealing whether username exists
            if (user == null)
                return false;

            return PasswordHelper.VerifyPassword(
                password,
                user.PasswordHash);
        }

        public bool Authenticate(string username, string password)
        {
            // EF automatically parameterizes this query
            var user = _context.Users
                .AsNoTracking()
                .SingleOrDefault(u => u.Username == username);

            if (user == null)
                return false; // Do not reveal if username exists

            // Compare password securely using bcrypt
            return PasswordHelper.VerifyPassword(password, user.PasswordHash);
        }

        public void AssignRole(string username, string role)
        {
            var user = _context.Users.SingleOrDefault(u => u.Username == username);
            if (user == null)
                throw new ArgumentException("User not found");

            user.Role = role;
            _context.SaveChanges();
        }

    }

}
