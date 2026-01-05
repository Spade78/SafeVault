using SafeVaultApp.Backend.Data.Models;
using Microsoft.EntityFrameworkCore;

namespace SafeVaultApp.Database
{
    public class SafeVaultDbContext : DbContext
    {
        public DbSet<User> Users { get; set; }

        public SafeVaultDbContext(DbContextOptions<SafeVaultDbContext> options)
            : base(options)
        {
        }
    }
}
