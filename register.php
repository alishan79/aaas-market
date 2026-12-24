
<?php

session_start();

// Use consistent exception-based MySQL error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

require_once "config.php";
require_once "send_verification_email.php";
require_once "login_rate_limit.php";

$message = "";
$messageType = "";

// Generate or validate CSRF token.
if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/\A[a-f0-9]{64}\z/', $_SESSION['csrf_token'])
) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF token.
    $submittedToken = $_POST['csrf_token'] ?? '';

    if (
        !is_string($submittedToken) ||
        !is_string($_SESSION['csrf_token']) ||
        !hash_equals($_SESSION['csrf_token'], $submittedToken)
    ) {

        $message = "Invalid request. Please refresh the page and try again.";
        $messageType = "error";

    } else {

        try {

            // Identify registration requests by visitor IP.
            $ipAddress = $_SERVER['REMOTE_ADDR'] ?? '';

            if (
                !is_string($ipAddress) ||
                filter_var($ipAddress, FILTER_VALIDATE_IP) === false
            ) {
                throw new RuntimeException("Invalid visitor IP address.");
            }

            $rateLimitHash = hash(
                'sha256',
                $ipAddress . '|customer_registration'
            );

            // Check registration rate limit.
            if (
                isLoginRateLimited(
                    $conn,
                    'customer',
                    $rateLimitHash
                )
            ) {

                $message = "Too many registration requests. Please try again in 15 minutes.";
                $messageType = "error";

            } else {

                // Count every valid-CSRF registration submission.
                $recorded = recordRateLimitAttempt(
                    $conn,
                    'customer',
                    $rateLimitHash
                );

                if (!$recorded) {

                    $message = "Registration is temporarily unavailable. Please try again later.";
                    $messageType = "error";

                } else {

                    // Safely read submitted values.
                    $name = $_POST['name'] ?? '';
                    $email = $_POST['email'] ?? '';
                    $password = $_POST['password'] ?? '';

                    if (
                        !is_string($name) ||
                        !is_string($email) ||
                        !is_string($password)
                    ) {

                        $message = "Please enter valid registration information.";
                        $messageType = "error";

                    } else {

                        $name = trim($name);
                        $email = trim($email);

                        if (
                            $name === "" ||
                            $email === "" ||
                            $password === ""
                        ) {

                            $message = "All fields are required.";
                            $messageType = "error";

                        } elseif (strlen($name) > 100) {

                            $message = "Name must not exceed 100 characters.";
                            $messageType = "error";

                        } elseif (
                            strlen($email) > 100 ||
                            !filter_var($email, FILTER_VALIDATE_EMAIL)
                        ) {

                            $message = "Please enter a valid email address.";
                            $messageType = "error";

                        } elseif (strlen($password) < 8) {

                            $message = "Password must be at least 8 characters.";
                            $messageType = "error";

                        } elseif (strlen($password) > 72) {

                            $message = "Password must not exceed 72 bytes.";
                            $messageType = "error";

                        } else {

                            // Check whether email already exists.
                            $stmt = mysqli_prepare(
                                $conn,
                                "SELECT id FROM users WHERE email = ?"
                            );

                            mysqli_stmt_bind_param(
                                $stmt,
                                "s",
                                $email
                            );

                            mysqli_stmt_execute($stmt);

                            $result = mysqli_stmt_get_result($stmt);

                            $existingUser = mysqli_fetch_assoc($result);

                            mysqli_free_result($result);
                            mysqli_stmt_close($stmt);

                            if ($existingUser !== null) {

                                $message = "Email already registered.";
                                $messageType = "error";

                            } else {

                                // Hash password.
                                $hashedPassword = password_hash(
                                    $password,
                                    PASSWORD_DEFAULT
                                );

                                if ($hashedPassword === false) {

                                    $message = "Registration failed. Please try again.";
                                    $messageType = "error";

                                } else {

                                    // Generate secure verification token.
                                    $verificationToken = bin2hex(random_bytes(32));

                                    // Store only the token hash.
                                    $tokenHash = hash(
                                        'sha256',
                                        $verificationToken
                                    );

                                    // Insert new unverified user.
                                    // MySQL calculates the 24-hour expiration
                                    // using its own clock.
                                    $stmt = mysqli_prepare(
                                        $conn,
                                        "INSERT INTO users
                                            (
                                                name,
                                                email,
                                                password,
                                                is_verified,
                                                verification_token_hash,
                                                verification_expires_at
                                            )
                                         VALUES (
                                            ?, ?, ?, 0, ?,
                                            DATE_ADD(NOW(), INTERVAL 24 HOUR)
                                         )"
                                    );

                                    mysqli_stmt_bind_param(
                                        $stmt,
                                        "ssss",
                                        $name,
                                        $email,
                                        $hashedPassword,
                                        $tokenHash
                                    );

                                    mysqli_stmt_execute($stmt);

                                    $newUserId = mysqli_insert_id($conn);

                                    mysqli_stmt_close($stmt);

                                    // Build local verification link.
                                    $verificationLink =
                                        "http://localhost/online_shopping/verify_email.php?token=" .
                                        urlencode($verificationToken);

                                    // Send verification email.
                                    $emailSent = false;

                                    try {

                                        $emailSent = sendVerificationEmail(
                                            $email,
                                            $name,
                                            $verificationLink
                                        );

                                    } catch (Throwable $emailError) {

                                        error_log(
                                            "AAAS MARKET: Verification email error: " .
                                            $emailError->getMessage()
                                        );

                                    }

                                    if ($emailSent) {

                                        $message =
                                            "Registration successful! Please check your email and click the verification link before logging in.";

                                        $messageType = "success";

                                    } else {

                                        // Delete account if email delivery fails.
                                        try {

                                            $deleteStmt = mysqli_prepare(
                                                $conn,
                                                "DELETE FROM users
                                                 WHERE id = ? AND is_verified = 0"
                                            );

                                            mysqli_stmt_bind_param(
                                                $deleteStmt,
                                                "i",
                                                $newUserId
                                            );

                                            mysqli_stmt_execute($deleteStmt);

                                            mysqli_stmt_close($deleteStmt);

                                        } catch (Throwable $cleanupError) {

                                            error_log(
                                                "AAAS MARKET: Unverified account cleanup failed: " .
                                                $cleanupError->getMessage()
                                            );

                                        }

                                        $message =
                                            "We could not send the verification email. Please try registering again later.";

                                        $messageType = "error";
                                    }
                                }
                            }
                        }
                    }
                }
            }

        } catch (mysqli_sql_exception $e) {

            // Handle duplicate email submissions, including simultaneous requests.
            if ((int)$e->getCode() === 1062) {

                $message = "Email already registered.";

            } else {

                error_log(
                    "AAAS MARKET registration database error: " .
                    $e->getMessage()
                );

                $message = "Registration is temporarily unavailable. Please try again later.";
            }

            $messageType = "error";

        } catch (Throwable $e) {

            error_log(
                "AAAS MARKET registration error: " .
                $e->getMessage()
            );

            $message = "Registration is temporarily unavailable. Please try again later.";
            $messageType = "error";
        }
    }

    // Generate a fresh CSRF token after every POST request.
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
?>

<!DOCTYPE html>
<html lang="en">
<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Register - AAAS MARKET</title>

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
        <h2>Create Account</h2>
        <p>Join AAAS MARKET and start shopping today.</p>
    </div>

    <?php if ($message !== "") { ?>

        <div class="auth-error <?php echo htmlspecialchars($messageType, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); ?>">

            <i class="fa-solid <?php echo ($messageType === 'success')
                ? 'fa-circle-check'
                : 'fa-circle-exclamation'; ?>"></i>

            <?php echo htmlspecialchars($message, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); ?>

        </div>

    <?php } ?>

    <form method="POST" action="">

        <input
            type="hidden"
            name="csrf_token"
            value="<?php echo htmlspecialchars($_SESSION['csrf_token'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); ?>"
        >

        <label>Full Name</label>

        <div class="auth-input-group">
            <i class="fa-solid fa-user"></i>

            <input
                type="text"
                name="name"
                placeholder="Enter your full name"
                maxlength="100"
                required
            >
        </div>

        <label>Email Address</label>

        <div class="auth-input-group">
            <i class="fa-solid fa-envelope"></i>

            <input
                type="email"
                name="email"
                placeholder="Enter your email"
                maxlength="100"
                required
            >
        </div>

        <label>Password</label>

        <div class="auth-input-group">
            <i class="fa-solid fa-lock"></i>

            <input
                type="password"
                name="password"
                placeholder="Create a password"
                minlength="8"
                maxlength="72"
                required
            >
        </div>

        <button type="submit" class="auth-submit-btn">
            Create Account
            <i class="fa-solid fa-arrow-right"></i>
        </button>

    </form>

    <div class="auth-footer">

        <p>
            Already have an account?
            <a href="login.php">Login here</a>
        </p>

        <a href="index.php" class="back-home">
            <i class="fa-solid fa-arrow-left"></i>
            Back to Home
        </a>

    </div>

</div>

</body>
</html>
