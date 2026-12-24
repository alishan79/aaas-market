
<?php

session_start();

require_once "config.php";
require_once "login_rate_limit.php";

// Enable strict MySQLi error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

$message = "";
$messageType = "";

// Validate or generate the CSRF token.
if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token'])
) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Process login requests.
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF token.
    $submittedToken = $_POST['csrf_token'] ?? '';

    if (
        !is_string($submittedToken) ||
        !hash_equals($_SESSION['csrf_token'], $submittedToken)
    ) {

        $message = "Invalid request. Please refresh the page and try again.";
        $messageType = "error";

    } else {

        // Safely read submitted values.
        $email = $_POST['email'] ?? '';
        $password = $_POST['password'] ?? '';

        $email = is_string($email)
            ? strtolower(trim($email))
            : '';

        $password = is_string($password)
            ? $password
            : '';

        // Validate the visitor's IP address.
        $remoteAddress = $_SERVER['REMOTE_ADDR'] ?? '';

        $ipAddress = (
            is_string($remoteAddress) &&
            filter_var($remoteAddress, FILTER_VALIDATE_IP) !== false
        )
            ? $remoteAddress
            : 'unknown';

        // Identify this login attempt using visitor IP and email.
        $rateLimitHash = hash(
            'sha256',
            $ipAddress . '|' . $email
        );

        $stmt = null;
        $result = null;

        try {

            // Check whether this combination is temporarily locked.
            if (
                isLoginRateLimited(
                    $conn,
                    'customer',
                    $rateLimitHash
                )
            ) {

                $message = "Too many unsuccessful login attempts. Please try again in 15 minutes.";
                $messageType = "error";

            } else {

                $user = null;

                // Find the customer by email.
                if (
                    strlen($email) <= 254 &&
                    filter_var($email, FILTER_VALIDATE_EMAIL) &&
                    $password !== ''
                ) {

                    $stmt = mysqli_prepare(
                        $conn,
                        "SELECT id, name, email, password, is_verified
                         FROM users
                         WHERE email = ?"
                    );

                    mysqli_stmt_bind_param(
                        $stmt,
                        "s",
                        $email
                    );

                    mysqli_stmt_execute($stmt);

                    $result = mysqli_stmt_get_result($stmt);

                    if ($result === false) {
                        throw new RuntimeException(
                            "Unable to retrieve customer login result."
                        );
                    }

                    $user = mysqli_fetch_assoc($result);

                    mysqli_free_result($result);
                    $result = null;

                    mysqli_stmt_close($stmt);
                    $stmt = null;
                }

                if (
                    $user &&
                    password_verify($password, $user['password'])
                ) {

                    // Require email verification before login.
                    if ((int)$user['is_verified'] !== 1) {

                        $message = "Please verify your email address before logging in. Check your inbox for the verification link.";
                        $messageType = "error";

                    } else {

                        // Clear failed attempts after successful authentication.
                        clearLoginRateLimit(
                            $conn,
                            'customer',
                            $rateLimitHash
                        );

                        // Regenerate the session ID.
                        session_regenerate_id(true);

                        // Generate a fresh CSRF token.
                        $_SESSION['csrf_token'] = bin2hex(
                            random_bytes(32)
                        );

                        // Store customer session information.
                        $_SESSION['user_id'] = (int)$user['id'];
                        $_SESSION['user_name'] = $user['name'];

                        // Validate the redirect destination.
                        $redirect = $_SESSION['redirect_after_login'] ?? 'index.php';

                        unset($_SESSION['redirect_after_login']);

                        $redirectParts = is_string($redirect)
                            ? parse_url($redirect)
                            : false;

                        $redirectPath = is_array($redirectParts)
                            ? ($redirectParts['path'] ?? '')
                            : '';

                        $safeRedirect = (
                            is_array($redirectParts) &&
                            !isset($redirectParts['scheme']) &&
                            !isset($redirectParts['host']) &&
                            $redirectPath !== '' &&
                            $redirectPath[0] !== '/' &&
                            strpos($redirectPath, '\\') === false &&
                            strpos($redirectPath, '%') === false &&
                            !preg_match('~(^|/)\.\.?(/|$)~', $redirectPath) &&
                            !preg_match('/[\r\n]/', $redirect)
                        );

                        if (!$safeRedirect) {
                            $redirect = 'index.php';
                        } else {

                            // Keep the original query string when present.
                            $redirect = $redirectPath;

                            if (isset($redirectParts['query'])) {
                                $redirect .= '?' . $redirectParts['query'];
                            }
                        }

                        header("Location: " . $redirect);
                        exit();
                    }

                } else {

                    // Record unsuccessful login attempt.
                    $recorded = recordRateLimitAttempt(
                        $conn,
                        'customer',
                        $rateLimitHash
                    );

                    if (!$recorded) {

                        $message = "Login is temporarily unavailable. Please try again later.";

                    } else {

                        $message = "Invalid email or password.";

                    }

                    $messageType = "error";
                }
            }

        } catch (Throwable $e) {

            // Log detailed errors privately.
            error_log(
                "AAAS MARKET: Customer login failed: " .
                $e->getMessage()
            );

            $message = "Unable to process login. Please try again.";
            $messageType = "error";

        } finally {

            // Release any remaining database resources.
            if ($result instanceof mysqli_result) {
                mysqli_free_result($result);
            }

            if ($stmt instanceof mysqli_stmt) {
                mysqli_stmt_close($stmt);
            }
        }
    }
}

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Login - AAAS MARKET</title>

    <link rel="stylesheet" href="css/style.css">

    <link rel="stylesheet"
          href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css">
</head>

<body class="auth-page">

<div class="auth-container">

    <div class="auth-logo">
        <i class="fa-solid fa-bag-shopping"></i>
        <h1>AAAS <span>MARKET</span></h1>
    </div>

    <div class="auth-heading">
        <h2>Welcome Back!</h2>
        <p>Login to continue shopping with us.</p>
    </div>

    <?php if ($message !== "") { ?>

        <div class="auth-error <?php
            echo htmlspecialchars(
                $messageType,
                ENT_QUOTES | ENT_SUBSTITUTE,
                'UTF-8'
            );
        ?>">
            <i class="fa-solid fa-circle-exclamation"></i>

            <?php
            echo htmlspecialchars(
                $message,
                ENT_QUOTES | ENT_SUBSTITUTE,
                'UTF-8'
            );
            ?>
        </div>

    <?php } ?>

    <form method="POST" action="login.php">

        <input
            type="hidden"
            name="csrf_token"
            value="<?php
                echo htmlspecialchars(
                    $_SESSION['csrf_token'],
                    ENT_QUOTES | ENT_SUBSTITUTE,
                    'UTF-8'
                );
            ?>"
        >

        <label>Email Address</label>

        <div class="auth-input-group">
            <i class="fa-solid fa-envelope"></i>
            <input
                type="email"
                name="email"
                placeholder="Enter your email"
                required
                autocomplete="username"
            >
        </div>

        <label>Password</label>

        <div class="auth-input-group">
            <i class="fa-solid fa-lock"></i>
            <input
                type="password"
                name="password"
                placeholder="Enter your password"
                required
                autocomplete="current-password"
            >
        </div>

        <div class="forgot-password-link">
            <a href="forgot_password.php">
                Forgot Password?
            </a>
        </div>

        <button type="submit" class="auth-submit-btn">
            Login <i class="fa-solid fa-arrow-right"></i>
        </button>

    </form>

    <div class="auth-footer">
        <p>
            Don't have an account?
            <a href="register.php">Register here</a>
        </p>

        <a href="index.php" class="back-home">
            <i class="fa-solid fa-arrow-left"></i>
            Back to Home
        </a>
    </div>

</div>

</body>
</html>
