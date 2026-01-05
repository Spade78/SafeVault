using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVaultApp.Backend.Data;

namespace SafeVaultApp.Backend.Controllers
{
    [ApiController]
    [Route("admin")]
    public class AdminController : Controller
    {
        private readonly IUserRepository _userRepository;

        public AdminController(IUserRepository userRepository)
        {
            _userRepository = userRepository;
        }

        [Authorize(Roles = "Admin")]
        [HttpGet("dashboard")]
        public IActionResult Dashboard()
        {
            if (!User.Identity.IsAuthenticated || !User.IsInRole("Admin"))
                return Forbid();

            return Ok("Welcome to the Admin Dashboard!");
        }
    }

}
