using SafeVaultApp.Backend.Data.Models;

namespace SafeVaultApp.Backend.Data
{
    public interface IUserRepository
    {
        void CreateUser(string username, string email, string password);
        bool Login(string username, string password);
        bool Authenticate(string username, string password);
        User GetUserByUsername(string username);
        void AssignRole(string username, string role);
    }

}
