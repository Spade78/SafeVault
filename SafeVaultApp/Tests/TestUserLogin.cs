namespace SafeVaultApp.Tests
{
    using Microsoft.AspNetCore.Mvc;
    using Moq;
    using NUnit.Framework;
    using SafeVaultApp.Backend.Controllers;
    using SafeVaultApp.Backend.Data;
    using SafeVaultApp.Backend.Data.Models;
    using SafeVaultApp.Backend.Helpers;

    [TestFixture]
    public class TestUserLogin
    {
        private Mock<IUserRepository> _mockRepository;
        private UserController _controller;

        [SetUp]
        public void Setup()
        {
            _mockRepository = new Mock<IUserRepository>();

            _controller = new UserController(_mockRepository.Object);
        }

        // -----------------------------
        // Successful login
        // -----------------------------
        [Test]
        public void Login_ShouldSucceed_WithValidCredentials()
        {
            string username = "testuser";
            string password = "Password123!";

            string hashedPassword = PasswordHelper.HashPassword(password);

            _mockRepository
                .Setup(r => r.GetUserByUsername(username))
                .Returns(new User
                {
                    Username = username,
                    Email = "testuser@example.com",
                    PasswordHash = hashedPassword,
                    Role = "User"
                });

            // This is crucial for the current controller implementation
            _mockRepository
                .Setup(r => r.Authenticate(username, password))
                .Returns(true);

            IActionResult result = _controller.Login(username, password);

            Assert.That(result, Is.InstanceOf<OkObjectResult>());
        }




        // -----------------------------
        // Failed login: wrong password
        // -----------------------------
        [Test]
        public void Login_ShouldFail_WithWrongPassword()
        {
            string username = "testuser";
            string password = "wrongpassword";

            _mockRepository
                .Setup(r => r.Login(It.IsAny<string>(), It.IsAny<string>()))
                .Returns(false);

            IActionResult result = _controller.Login(username, password);

            Assert.That(result, Is.InstanceOf<UnauthorizedResult>().Or.InstanceOf<UnauthorizedObjectResult>());
        }

        // -----------------------------
        // Failed login: non-existent user
        // -----------------------------
        [Test]
        public void Login_ShouldFail_WithNonExistentUser()
        {
            string username = "nonexistent";
            string password = "Password123!";

            _mockRepository
                .Setup(r => r.Login(It.IsAny<string>(), It.IsAny<string>()))
                .Returns(false);

            IActionResult result = _controller.Login(username, password);

            Assert.That(result, Is.InstanceOf<UnauthorizedResult>().Or.InstanceOf<UnauthorizedObjectResult>());
        }

        // -----------------------------
        // SQL Injection attempt
        // -----------------------------
        [Test]
        public void Login_ShouldReject_SQLInjection_Attempt()
        {
            string maliciousInput = "' OR '1'='1";
            IActionResult result = _controller.Login(maliciousInput, "anyPassword");

            Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>());
        }

        // -----------------------------
        // XSS attempt
        // -----------------------------
        [Test]
        public void Login_ShouldReject_XSS_Attempt()
        {
            string maliciousInput = "<script>alert('XSS')</script>";
            IActionResult result = _controller.Login(maliciousInput, "anyPassword");

            Assert.That(result, Is.InstanceOf<UnauthorizedObjectResult>());
        }
    }

}
