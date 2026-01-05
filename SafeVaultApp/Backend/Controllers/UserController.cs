using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVaultApp.Backend.Data;
using SafeVaultApp.Backend.Helpers;
using System.Security.Claims;

namespace SafeVaultApp.Backend.Controllers
{
    [ApiController]
    [Route("[controller]")]
    public class UserController : Controller
    {
        private readonly IUserRepository _userRepository;

        public UserController(IUserRepository userRepository)
        {
            _userRepository = userRepository;
        }

        [HttpPost("submit")]
        public IActionResult Submit(string username, string email, string password)
        {
            try
            {
                string safeUsername = InputValidationHelper.ValidateAndSanitize(username);
                string safeEmail = InputValidationHelper.ValidateAndSanitize(email);
                string safePassword = InputValidationHelper.ValidateAndSanitize(password);

                _userRepository.CreateUser(safeUsername, safeEmail, password);

                return Ok();
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        }

        [HttpPost("login")]
        public IActionResult Login(string username, string password)
        {
            bool authenticated = _userRepository.Authenticate(username, password);

            if (!authenticated)
                return Unauthorized("Invalid credentials");

            var user = _userRepository.GetUserByUsername(username);

            // Normally you would create a cookie or JWT here
            // For simplicity, returning role info
            return Ok(new { username = user.Username, role = user.Role });
        }

        [Authorize(Roles = "Admin")]
        public IActionResult GetSensitiveData()
        {
            if (!User.Identity.IsAuthenticated || !User.IsInRole("Admin"))
                return Forbid();

            return Ok("Sensitive admin data");
        }

    }
}
