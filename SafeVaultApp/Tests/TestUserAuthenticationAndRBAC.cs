using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Moq;
using NUnit.Framework;
using SafeVaultApp.Backend.Controllers;
using SafeVaultApp.Backend.Data;
using SafeVaultApp.Backend.Data.Models;
using SafeVaultApp.Backend.Helpers;
using SafeVaultApp.Database;
using System.Security.Claims;

namespace SafeVaultApp.Tests
{
    public class TestUserAuthenticationAndRBAC
    {
        private Mock<IUserRepository> _mockRepository;
        private UserController _controller;
        private AdminController _adminController;

        [SetUp]
        public void Setup()
        {
            _mockRepository = new Mock<IUserRepository>();
            _controller = new UserController(_mockRepository.Object);
            _adminController = new AdminController(_mockRepository.Object);
        }

        // -----------------------------
        // Login Tests
        // -----------------------------

        [Test]
        public void Login_ShouldSucceed_WithValidCredentials()
        {
            string username = "alice";
            string password = "Password123!";

            _mockRepository
                .Setup(r => r.Authenticate(username, password))
                .Returns(true);

            _mockRepository
                .Setup(r => r.GetUserByUsername(username))
                .Returns(new User { Username = username, Role = "Admin" });

            IActionResult result = _controller.Login(username, password);

            Assert.That(result, Is.InstanceOf<OkObjectResult>());
        }

        [Test]
        public void Login_ShouldFail_WithInvalidPassword()
        {
            string username = "alice";
            string password = "WrongPassword";

            _mockRepository
                .Setup(r => r.Authenticate(username, password))
                .Returns(false);

            IActionResult result = _controller.Login(username, password);

            Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>());
        }

        [Test]
        public void Login_ShouldFail_WithNonExistentUser()
        {
            string username = "nonexistent";
            string password = "Password123!";

            _mockRepository
                .Setup(r => r.Authenticate(username, password))
                .Returns(false);

            IActionResult result = _controller.Login(username, password);

            Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>());
        }

        // -----------------------------
        // RBAC Tests
        // -----------------------------

        private ControllerContext CreateControllerContextWithRole(string role)
        {
            var user = new ClaimsPrincipal(new ClaimsIdentity(new[]
            {
            new Claim(ClaimTypes.Name, "alice"),
            new Claim(ClaimTypes.Role, role)
        }, "mock"));

            return new ControllerContext
            {
                HttpContext = new DefaultHttpContext { User = user }
            };
        }


        [Test]
        public void AdminRoute_ShouldAllow_AdminUser()
        {
            _adminController.ControllerContext = CreateControllerContextWithRole("Admin");

            var result = _adminController.Dashboard();

            Assert.That(result, Is.InstanceOf<OkObjectResult>());
        }

        [Test]
        public void AdminRoute_ShouldDeny_RegularUser()
        {
            _adminController.ControllerContext = CreateControllerContextWithRole("User");

            var result = _adminController.Dashboard();

            Assert.That(result, Is.InstanceOf<ForbidResult>());
        }

        [Test]
        public void AssignRole_ShouldUpdateUserRole()
        {
            // 1. Configure in-memory database
            var options = new DbContextOptionsBuilder<SafeVaultDbContext>()
                .UseInMemoryDatabase(databaseName: "TestDb_AssignRole")
                .Options;

            // 2. Seed a complete user
            using (var context = new SafeVaultDbContext(options))
            {
                var password = "Password123!";
                var passwordHash = PasswordHelper.HashPassword(password);

                context.Users.Add(new User
                {
                    Username = "bob",
                    Email = "bob@example.com",
                    PasswordHash = passwordHash,
                    Role = "User"
                });

                context.SaveChanges();
            }

            // 3. Test repository method
            using (var context = new SafeVaultDbContext(options))
            {
                var repo = new UserRepository(context);

                repo.AssignRole("bob", "Admin");

                var updatedUser = context.Users.Single(u => u.Username == "bob");
                Assert.That(updatedUser.Role, Is.EqualTo("Admin"));
            }
        }

    }
}
