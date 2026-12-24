
<?php

session_start();

require_once "../config.php";
require_once "../login_rate_limit.php";

// Enable strict MySQLi error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

$error = "";

// Validate an existing administrator session.
$existing_admin_id = filter_var(
    $_SESSION['admin_id'] ?? null,
    FILTER_VALIDATE_INT
);

if ($existing_admin_id !== false && $existing_admin_id > 0) {
    header("Location: dashboard.php");
    exit();
}

// Remove an invalid or incomplete administrator session.
unset(
    $_SESSION['admin_id'],
    $_SESSION['admin_username']
);

// Generate or validate the CSRF token.
if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token'])
) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF token.
    $submittedToken = $_POST['csrf_token'] ?? '';

    if (
        !is_string($submittedToken) ||
        !hash_equals($_SESSION['csrf_token'], $submittedToken)
    ) {

        $error = "Invalid request. Please refresh the page and try again.";

    } else {

        // Safely read submitted values.
        $username = $_POST['username'] ?? '';
        $password = $_POST['password'] ?? '';

        if (!is_string($username) || !is_string($password)) {

            $error = "Invalid username or password.";

        } else {

            $username = trim($username);

            if ($username === "" || $password === "") {

                $error = "Please enter your username and password.";

            } else {

                // Validate the visitor's IP address.
                $remoteAddress = $_SERVER['REMOTE_ADDR'] ?? '';

                $ipAddress = (
                    is_string($remoteAddress) &&
                    filter_var($remoteAddress, FILTER_VALIDATE_IP) !== false
                )
                    ? $remoteAddress
                    : 'unknown';

                // Identify this login attempt using IP and username.
                $rateLimitHash = hash(
                    'sha256',
                    $ipAddress . '|' . $username
                );

                $stmt = null;
                $result = null;

                try {

                    // Check whether this combination is locked.
                    if (
                        isLoginRateLimited(
                            $conn,
                            'admin',
                            $rateLimitHash
                        )
                    ) {

                        $error = "Too many unsuccessful login attempts. Please try again in 15 minutes.";

                    } else {

                        // Find administrator by username.
                        $stmt = mysqli_prepare(
                            $conn,
                            "SELECT id, username, password
                             FROM admins
                             WHERE username = ?"
                        );

                        mysqli_stmt_bind_param(
                            $stmt,
                            "s",
                            $username
                        );

                        mysqli_stmt_execute($stmt);

                        $result = mysqli_stmt_get_result($stmt);

                        if ($result === false) {
                            throw new RuntimeException(
                                "Unable to retrieve administrator login result."
                            );
                        }

                        $admin = mysqli_fetch_assoc($result);

                        mysqli_free_result($result);
                        $result = null;

                        mysqli_stmt_close($stmt);
                        $stmt = null;

                        if (
                            $admin &&
                            password_verify(
                                $password,
                                $admin['password']
                            )
                        ) {

                            // Clear failed attempts after successful authentication.
                            clearLoginRateLimit(
                                $conn,
                                'admin',
                                $rateLimitHash
                            );

                            // Regenerate session ID.
                            session_regenerate_id(true);

                            // Generate a fresh CSRF token.
                            $_SESSION['csrf_token'] = bin2hex(
                                random_bytes(32)
                            );

                            // Store administrator session information.
                            $_SESSION['admin_id'] = (int)$admin['id'];

                            $_SESSION['admin_username'] = $admin['username'];

                            // Redirect to admin dashboard.
                            header("Location: dashboard.php");
                            exit();

                        } else {

                            // Record unsuccessful login attempt.
                            $recorded = recordRateLimitAttempt(
                                $conn,
                                'admin',
                                $rateLimitHash
                            );

                            if (!$recorded) {

                                $error = "Login is temporarily unavailable. Please try again later.";

                            } else {

                                $error = "Invalid username or password.";

                            }
                        }
                    }

                } catch (Throwable $e) {

                    // Log detailed errors privately.
                    error_log(
                        "AAAS MARKET: Admin login failed: " .
                        $e->getMessage()
                    );

                    $error = "Unable to process login. Please try again.";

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
    }
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Admin Login - AAAS MARKET</title>

    <link rel="stylesheet" href="../css/style.css">

    <link
        rel="stylesheet"
        href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css"
    >

</head>

<body class="admin-login-body">

<div class="admin-login-container">

    <div class="admin-login-logo">

        <i class="fa-solid fa-store"></i>

        <span>AAAS MARKET</span>

    </div>

    <div class="admin-login-heading">

        <div class="admin-login-icon">

            <i class="fa-solid fa-user-shield"></i>

        </div>

        <h2>Admin Login</h2>

        <p>Sign in to manage your store.</p>

    </div>

    <?php if ($error !== "") { ?>

        <div class="admin-login-error">

            <i class="fa-solid fa-circle-exclamation"></i>

            <?php
            echo htmlspecialchars(
                $error,
                ENT_QUOTES | ENT_SUBSTITUTE,
                'UTF-8'
            );
            ?>

        </div>

    <?php } ?>

    <form method="POST" action="">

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

        <label>

            <i class="fa-solid fa-user"></i> Username

        </label>

        <input
            type="text"
            name="username"
            placeholder="Enter admin username"
            required
            autocomplete="username"
        >

        <label>

            <i class="fa-solid fa-lock"></i> Password

        </label>

        <input
            type="password"
            name="password"
            placeholder="Enter your password"
            required
            autocomplete="current-password"
        >

        <button type="submit">

            <i class="fa-solid fa-right-to-bracket"></i>

            Sign In to Admin Panel

        </button>

        <div class="admin-forgot-password">

            <a href="forgot_password.php">
                Forgot Password?
            </a>

        </div>

    </form>

    <a href="../index.php" class="admin-back-link">

        <i class="fa-solid fa-arrow-left"></i>

        Back to Shop

    </a>

    <div class="admin-login-footer">

        &copy; <?php echo date("Y"); ?> AAAS MARKET. All rights reserved.

    </div>

</div>

</body>

</html>
