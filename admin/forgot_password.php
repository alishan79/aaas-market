
<?php

session_start();

require_once "../config.php";
require_once "../send_verification_email.php";
require_once "../login_rate_limit.php";

// Enable strict MySQLi error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

function escapeOutput($value)
{
    return htmlspecialchars(
        (string)$value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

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

// Process password-reset requests.
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF token.
    $submittedToken = $_POST['csrf_token'] ?? '';

    if (
        !is_string($submittedToken) ||
        !preg_match('/^[a-f0-9]{64}$/', $submittedToken) ||
        !hash_equals($_SESSION['csrf_token'], $submittedToken)
    ) {

        $message = "Invalid request. Please refresh the page and try again.";
        $messageType = "error";

    } else {

        // Track administrator password-reset requests by visitor IP.
        $ipAddress = $_SERVER['REMOTE_ADDR'] ?? '';

        // Validate the IP address before using it.
        if (
            !is_string($ipAddress) ||
            filter_var($ipAddress, FILTER_VALIDATE_IP) === false
        ) {
            $ipAddress = 'unknown';
        }

        $rateLimitHash = hash(
            'sha256',
            $ipAddress . '|admin_forgot_password'
        );

        try {

            // Check whether this visitor is temporarily locked.
            if (
                isLoginRateLimited(
                    $conn,
                    'admin',
                    $rateLimitHash
                )
            ) {

                $message = "Too many password reset requests. Please try again in 15 minutes.";
                $messageType = "error";

            } else {

                // Record this password-reset request.
                if (
                    !recordRateLimitAttempt(
                        $conn,
                        'admin',
                        $rateLimitHash
                    )
                ) {

                    $message = "The service is temporarily unavailable. Please try again later.";
                    $messageType = "error";

                } else {

                    // Safely read the submitted email address.
                    $email = $_POST['email'] ?? '';

                    if (is_string($email)) {
                        $email = trim($email);
                    } else {
                        $email = '';
                    }

                    // Only process email addresses up to 254 characters.
                    if (
                        strlen($email) <= 254 &&
                        filter_var($email, FILTER_VALIDATE_EMAIL)
                    ) {

                        $stmt = null;
                        $result = null;
                        $admin = null;

                        try {

                            // Find administrator by email.
                            $stmt = mysqli_prepare(
                                $conn,
                                "SELECT id, username, email
                                 FROM admins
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
                                    "Unable to retrieve administrator account."
                                );
                            }

                            $admin = mysqli_fetch_assoc($result);

                            mysqli_free_result($result);
                            $result = null;

                            mysqli_stmt_close($stmt);
                            $stmt = null;

                            if ($admin) {

                                // Generate a secure reset token.
                                $token = bin2hex(random_bytes(32));

                                // Store only the SHA-256 token hash.
                                $tokenHash = hash('sha256', $token);

                                // Store the reset token hash and expiration.
                                $stmt = mysqli_prepare(
                                    $conn,
                                    "UPDATE admins
                                    SET reset_token_hash = ?,
                                        reset_expires_at = DATE_ADD(NOW(), INTERVAL 1 HOUR)
                                    WHERE id = ?"
                                );

                                mysqli_stmt_bind_param(
                                    $stmt,
                                    "si",
                                    $tokenHash,
                                    $admin['id']
                                );

                                mysqli_stmt_execute($stmt);

                                $updated = mysqli_stmt_affected_rows($stmt);

                                mysqli_stmt_close($stmt);
                                $stmt = null;

                                if ($updated === 1) {

                                    // Build the local administrator reset link.
                                    $resetLink =
                                        "http://localhost/online_shopping/admin/reset_password.php?token="
                                        . urlencode($token);

                                    // Send the password-reset email.
                                    $emailSent = false;

                                    try {

                                        $emailSent = sendPasswordResetEmail(
                                            $admin['email'],
                                            $admin['username'],
                                            $resetLink
                                        );

                                    } catch (Throwable $mailError) {

                                        error_log(
                                            "AAAS MARKET: Admin password-reset email failed: " .
                                            $mailError->getMessage()
                                        );

                                    }

                                    // Clear the token if email delivery fails.
                                    if (!$emailSent) {

                                        try {

                                            $stmt = mysqli_prepare(
                                                $conn,
                                                "UPDATE admins
                                                 SET reset_token_hash = NULL,
                                                     reset_expires_at = NULL
                                                 WHERE id = ?
                                                 AND reset_token_hash = ?"
                                            );

                                            mysqli_stmt_bind_param(
                                                $stmt,
                                                "is",
                                                $admin['id'],
                                                $tokenHash
                                            );

                                            mysqli_stmt_execute($stmt);

                                            mysqli_stmt_close($stmt);
                                            $stmt = null;

                                        } catch (Throwable $cleanupError) {

                                            error_log(
                                                "AAAS MARKET: Admin reset-token cleanup failed: " .
                                                $cleanupError->getMessage()
                                            );

                                        }
                                    }
                                }
                            }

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

                    // Do not reveal whether an administrator email exists.
                    $message = "If an eligible admin account exists with that email address, a password reset link will be sent. Please check your inbox.";

                    $messageType = "success";
                }
            }

        } catch (Throwable $e) {

            // Log detailed errors privately.
            error_log(
                "AAAS MARKET: Admin forgot-password request failed: " .
                $e->getMessage()
            );

            $message = "The service is temporarily unavailable. Please try again later.";
            $messageType = "error";

        }
    }

    // Generate a fresh CSRF token after processing the POST request.
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Admin Forgot Password - AAAS MARKET</title>

    <link rel="stylesheet" href="../css/style.css">

    <style>

        .admin-forgot-container {
            max-width: 460px;
            margin: 70px auto;
            padding: 35px;
            background: #ffffff;
            border-radius: 14px;
            border: 1px solid #e2e8f0;
            box-shadow: 0 8px 25px rgba(15, 23, 42, 0.08);
        }

        .admin-forgot-container h2 {
            color: #172554;
            text-align: center;
            margin-bottom: 12px;
        }

        .admin-forgot-container p {
            color: #64748b;
            text-align: center;
            line-height: 1.6;
            margin-bottom: 25px;
        }

        .admin-forgot-container label {
            display: block;
            margin-bottom: 8px;
            font-weight: 600;
            color: #334155;
        }

        .admin-forgot-container input {
            width: 100%;
            padding: 13px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            margin-bottom: 20px;
            box-sizing: border-box;
            font-size: 15px;
        }

        .admin-forgot-container button {
            width: 100%;
            padding: 13px;
            background: #f97316;
            color: white;
            border: none;
            border-radius: 8px;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
        }

        .admin-forgot-container button:hover {
            background: #ea580c;
        }

        .admin-forgot-message {
            padding: 13px;
            border-radius: 8px;
            margin-bottom: 20px;
            background: #dcfce7;
            color: #166534;
            line-height: 1.5;
        }

        .admin-forgot-message.error {
            background: #fee2e2;
            color: #991b1b;
        }

        .admin-forgot-back {
            display: block;
            text-align: center;
            margin-top: 22px;
            color: #172554;
            text-decoration: none;
            font-weight: 600;
        }

    </style>

</head>

<body>

    <div class="admin-forgot-container">

        <h2>Admin Forgot Password</h2>

        <p>
            Enter your registered admin email address.
            We'll send you a password-reset link.
        </p>

        <?php if ($message !== ""): ?>

            <div class="admin-forgot-message <?php
                echo escapeOutput($messageType);
            ?>">

                <?php
                echo escapeOutput($message);
                ?>

            </div>

        <?php endif; ?>

        <form method="POST" action="forgot_password.php">

            <input
                type="hidden"
                name="csrf_token"
                value="<?php
                    echo escapeOutput($_SESSION['csrf_token']);
                ?>"
            >

            <label for="email">Admin Email Address</label>

            <input
                type="email"
                id="email"
                name="email"
                placeholder="Enter your admin email"
                required
                autocomplete="email"
            >

            <button type="submit">
                Send Reset Link
            </button>

        </form>

        <a href="login.php" class="admin-forgot-back">
            Back to Admin Login
        </a>

    </div>

</body>

</html>
