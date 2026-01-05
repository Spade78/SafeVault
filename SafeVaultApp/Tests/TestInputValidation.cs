using Microsoft.AspNetCore.Mvc;
using Moq;
using NUnit.Framework;
using SafeVaultApp.Backend.Controllers;
using SafeVaultApp.Backend.Data;

namespace SafeVaultApp.Tests
{
    [TestFixture]
    public class TestInputValidation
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
        // SQL Injection Tests
        // -----------------------------

        [Test]
        public void Submit_ShouldReject_SQLInjection_Attempt()
        {
            // Arrange
            string maliciousUsername = "' OR 1=1 --";
            string email = "test@example.com";
            string password = "password";

            // Act
            IActionResult result = _controller.Submit(maliciousUsername, email, password);

            // Assert
            Assert.That(result, Is.InstanceOf<BadRequestObjectResult>());
            _mockRepository.Verify(
                r => r.CreateUser(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>()),
                Times.Never
            );
        }

        [Test]
        public void Submit_ShouldReject_SQLKeywords_Attempt()
        {
            // Arrange
            string maliciousUsername = "DROP TABLE Users";
            string email = "test@example.com";
            string password = "password";

            // Act
            IActionResult result = _controller.Submit(maliciousUsername, email, password);

            // Assert
            Assert.That(result, Is.InstanceOf<BadRequestObjectResult>());
        }

        // -----------------------------
        // XSS Tests
        // -----------------------------

        [Test]
        public void Submit_ShouldReject_XSS_Script_Tag()
        {
            // Arrange
            string maliciousUsername = "<script>alert('XSS')</script>";
            string email = "test@example.com";
            string password = "password";

            // Act
            IActionResult result = _controller.Submit(maliciousUsername, email, password);

            // Assert
            Assert.That(result, Is.InstanceOf<BadRequestObjectResult>());
            _mockRepository.Verify(
                r => r.CreateUser(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>()),
                Times.Never
            );
        }

        [Test]
        public void Submit_ShouldReject_XSS_Event_Handler()
        {
            // Arrange
            string maliciousUsername = "onerror=alert(1)";
            string email = "test@example.com";
            string password = "password";

            // Act
            IActionResult result = _controller.Submit(maliciousUsername, email, password);

            // Assert
            Assert.That(result, Is.InstanceOf<BadRequestObjectResult>());
        }
    }


}
