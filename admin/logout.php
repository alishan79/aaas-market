
<?php
session_start();

// Validate the administrator session.
$admin_id = filter_var(
    $_SESSION['admin_id'] ?? null,
    FILTER_VALIDATE_INT
);

if ($admin_id === false || $admin_id <= 0) {
    header("Location: login.php");
    exit();
}

// Only allow POST requests.
if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    http_response_code(405);
    header("Allow: POST");
    exit("Method not allowed.");
}

// Verify the CSRF token.
$submitted_token = $_POST['csrf_token'] ?? '';

if (
    !is_string($submitted_token) ||
    !preg_match('/^[a-f0-9]{64}$/', $submitted_token) ||
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token']) ||
    !hash_equals($_SESSION['csrf_token'], $submitted_token)
) {
    http_response_code(403);
    exit("Invalid security token. Please try again.");
}

// Remove all session variables.
$_SESSION = [];

// Clear the session cookie.
if (ini_get("session.use_cookies")) {

    $cookie_params = session_get_cookie_params();

    setcookie(
        session_name(),
        '',
        [
            'expires' => time() - 42000,
            'path' => $cookie_params['path'],
            'domain' => $cookie_params['domain'],
            'secure' => $cookie_params['secure'],
            'httponly' => $cookie_params['httponly'],
            'samesite' => $cookie_params['samesite'] ?? 'Lax'
        ]
    );
}

// Destroy the session.
session_destroy();

// Return to administrator login.
header("Location: login.php");
exit();
?>
