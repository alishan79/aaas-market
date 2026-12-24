
<?php
session_start();

require_once "config.php";
require_once "send_verification_email.php";
require_once "login_rate_limit.php";

$message = "";
$messageType = "";

// Generate CSRF token.
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $submittedToken = $_POST['csrf_token'] ?? '';

    if (
        !is_string($submittedToken) ||
        !hash_equals($_SESSION['csrf_token'], $submittedToken)
    ) {
        $message = "Invalid request. Please refresh the page and try again.";
        $messageType = "error";

    } else {

        // Track password-reset requests by visitor IP.
        $ipAddress = $_SERVER['REMOTE_ADDR'] ?? 'unknown';

        $rateLimitHash = hash(
            'sha256',
            $ipAddress . '|customer_forgot_password'
        );

        // Check whether this visitor is temporarily locked.
        if (isLoginRateLimited($conn, 'customer', $rateLimitHash)) {

            $message = "Too many password reset requests. Please try again in 15 minutes.";
            $messageType = "error";

        } else {

            // Record this password-reset request.
            if (!recordRateLimitAttempt(
                $conn,
                'customer',
                $rateLimitHash
            )) {

                $message = "The service is temporarily unavailable. Please try again later.";
                $messageType = "error";

            } else {

                $email = $_POST['email'] ?? '';

                if (is_string($email)) {
                    $email = trim($email);
                } else {
                    $email = '';
                }

                if (filter_var($email, FILTER_VALIDATE_EMAIL)) {

                    $stmt = mysqli_prepare(
                        $conn,
                        "SELECT id, name, email
                         FROM users
                         WHERE email = ? AND is_verified = 1"
                    );

                    if ($stmt) {

                    mysqli_stmt_bind_param($stmt, "s", $email);

                    if (mysqli_stmt_execute($stmt)) {

                        $result = mysqli_stmt_get_result($stmt);

                        if ($result !== false) {

                            $user = mysqli_fetch_assoc($result);

                        } else {

                            error_log("AAAS MARKET: Customer password reset lookup result retrieval failed.");

                            $user = null;

                        }

                    } else {

                        error_log("AAAS MARKET: Customer password reset lookup failed.");

                        $user = null;

                    }

                    mysqli_stmt_close($stmt);

                    if ($user) {

                            // Generate a secure reset token.
                            $token = bin2hex(random_bytes(32));

                            // Store only the token hash.
                            $tokenHash = hash('sha256', $token);

                            // Token expires after one hour.
                            $expiresAt = date(
                                'Y-m-d H:i:s',
                                time() + 3600
                            );

                            $stmt = mysqli_prepare(
                                $conn,
                                "UPDATE users
                                SET reset_token_hash = ?,
                                    reset_expires_at = DATE_ADD(NOW(), INTERVAL 1 HOUR)
                                WHERE id = ?"
                            );

                    if ($stmt) {

                       mysqli_stmt_bind_param(
                            $stmt,
                            "si",
                            $tokenHash,
                            $user['id']
                        );

                        $databaseUpdated = mysqli_stmt_execute($stmt);

                        if (!$databaseUpdated) {

                            error_log("AAAS MARKET: Customer password reset token update failed.");

                        }

                        mysqli_stmt_close($stmt);

                        if ($databaseUpdated) {
                                    // Build the password reset link.
                                    $resetLink =
                                        "http://localhost/online_shopping/reset_password.php?token="
                                        . urlencode($token);

                                    // Send the reset email.
                                    $emailSent = sendPasswordResetEmail(
                                        $user['email'],
                                        $user['name'],
                                        $resetLink
                                    );

                                    // Clear token if email delivery fails.
                                    if (!$emailSent) {

                                        $stmt = mysqli_prepare(
                                            $conn,
                                            "UPDATE users
                                             SET reset_token_hash = NULL,
                                                 reset_expires_at = NULL
                                             WHERE id = ?"
                                        );

                                        if ($stmt) {
                                            mysqli_stmt_bind_param(
                                                $stmt,
                                                "i",
                                                $user['id']
                                            );

                                        $cleanupSuccessful = mysqli_stmt_execute($stmt);

                                        if (!$cleanupSuccessful) {
                                            error_log("AAAS MARKET: Customer password reset token cleanup failed.");
                                        }

                                        mysqli_stmt_close($stmt);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Always display the same response for eligible requests.
                $message = "If an eligible account exists with that email address, a password reset link will be sent. Please check your inbox.";
                $messageType = "success";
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

    <title>Forgot Password | AAAS MARKET</title>

    <link rel="stylesheet" href="css/style.css">

    <style>
        .forgot-password-container {
            max-width: 460px;
            margin: 70px auto;
            padding: 35px;
            background: #ffffff;
            border-radius: 14px;
            border: 1px solid #e2e8f0;
            box-shadow: 0 8px 25px rgba(15, 23, 42, 0.08);
        }

        .forgot-password-container h2 {
            color: #172554;
            text-align: center;
            margin-bottom: 12px;
        }

        .forgot-password-container p {
            color: #64748b;
            text-align: center;
            line-height: 1.6;
            margin-bottom: 25px;
        }

        .forgot-password-container label {
            display: block;
            margin-bottom: 8px;
            font-weight: 600;
            color: #334155;
        }

        .forgot-password-container input {
            width: 100%;
            padding: 13px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            margin-bottom: 20px;
            box-sizing: border-box;
            font-size: 15px;
        }

        .forgot-password-container button {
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

        .forgot-password-container button:hover {
            background: #ea580c;
        }

        .forgot-message {
            padding: 13px;
            border-radius: 8px;
            margin-bottom: 20px;
            background: #dcfce7;
            color: #166534;
            line-height: 1.5;
        }

        .forgot-message.error {
            background: #fee2e2;
            color: #991b1b;
        }

        .forgot-back-link {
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

    <div class="forgot-password-container">

        <h2>Forgot Password?</h2>

        <p>
            Enter your registered email address.
            We'll send you a link to reset your password.
        </p>

        <?php if ($message !== ""): ?>
            <div class="forgot-message <?php echo htmlspecialchars($messageType); ?>">
                <?php echo htmlspecialchars($message); ?>
            </div>
        <?php endif; ?>

        <form method="POST" action="forgot_password.php">

            <input
                type="hidden"
                name="csrf_token"
                value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>"
            >

            <label for="email">Email Address</label>

            <input
                type="email"
                id="email"
                name="email"
                placeholder="Enter your email address"
                required
            >

            <button type="submit">
                Send Reset Link
            </button>

        </form>

        <a href="login.php" class="forgot-back-link">
            Back to Login
        </a>

    </div>

</body>
</html>
