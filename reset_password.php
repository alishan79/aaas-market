
<?php

// Enable strict MySQLi error reporting.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

// Start the session.
session_start();

// Load database configuration.
require_once "config.php";

// Prevent sensitive reset information from being cached.
header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");
header("Pragma: no-cache");
header("Referrer-Policy: no-referrer");
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");

// Safely escape output.
$escapeOutput = static function ($value) {
    return htmlspecialchars(
        (string)$value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
};

$message = "";
$messageType = "";

// Create a valid CSRF token if one does not exist.
if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token'])
) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Get the reset token.
$token = $_GET['token'] ?? $_POST['token'] ?? "";

$validToken = false;
$user = null;
$tokenHash = "";

// Validate the reset token format.
if (
    is_string($token) &&
    preg_match('/^[a-f0-9]{64}$/', $token)
) {
    $tokenHash = hash('sha256', $token);

    $stmt = null;

    try {

        // Find a verified customer with a valid reset token.
        $stmt = mysqli_prepare(
            $conn,
            "SELECT id, name
             FROM users
             WHERE reset_token_hash = ?
             AND reset_expires_at > NOW()
             AND is_verified = 1
             LIMIT 1"
        );

        mysqli_stmt_bind_param($stmt, "s", $tokenHash);

        mysqli_stmt_execute($stmt);

        $result = mysqli_stmt_get_result($stmt);

        if ($result !== false) {
            $user = mysqli_fetch_assoc($result);
        }

        if ($user) {
            $validToken = true;
        }

    } catch (Throwable $e) {

        error_log("AAAS MARKET: Customer reset-token lookup failed.");

        $message = "Unable to verify your reset link. Please try again.";
        $messageType = "error";

    } finally {

        // Always close the statement.
        if ($stmt instanceof mysqli_stmt) {
            mysqli_stmt_close($stmt);
        }
    }
}

// Process password reset submissions.
if ($_SERVER["REQUEST_METHOD"] === "POST" && $validToken) {

    $submittedCsrfToken = $_POST['csrf_token'] ?? '';

    // Validate the CSRF token and its format.
    if (
        !is_string($submittedCsrfToken) ||
        !isset($_SESSION['csrf_token']) ||
        !is_string($_SESSION['csrf_token']) ||
        !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token']) ||
        !preg_match('/^[a-f0-9]{64}$/', $submittedCsrfToken) ||
        !hash_equals($_SESSION['csrf_token'], $submittedCsrfToken)
    ) {

        $message = "Invalid request. Please refresh the page and try again.";
        $messageType = "error";

    } else {

        $password = $_POST['password'] ?? "";
        $confirmPassword = $_POST['confirm_password'] ?? "";

        // Validate password input.
        if (
            !is_string($password) ||
            !is_string($confirmPassword)
        ) {

            $message = "Invalid password information.";
            $messageType = "error";

        } elseif (strlen($password) < 8) {

            $message = "Password must be at least 8 characters long.";
            $messageType = "error";

        } elseif (strlen($password) > 72) {

            $message = "Password cannot exceed 72 bytes.";
            $messageType = "error";

        } elseif ($password !== $confirmPassword) {

            $message = "Passwords do not match.";
            $messageType = "error";

        } else {

            // Hash the new password.
            $hashedPassword = password_hash(
                $password,
                PASSWORD_DEFAULT
            );

            if ($hashedPassword === false) {

                $message = "Unable to reset your password. Please try again.";
                $messageType = "error";

            } else {

                $stmt = null;

                try {

                    // Update the password and invalidate the reset token.
                    // Conditions prevent expired or reused tokens.
                    $stmt = mysqli_prepare(
                        $conn,
                        "UPDATE users
                         SET password = ?,
                             reset_token_hash = NULL,
                             reset_expires_at = NULL
                         WHERE id = ?
                         AND reset_token_hash = ?
                         AND reset_expires_at > NOW()
                         AND is_verified = 1"
                    );

                    $userId = (int)$user['id'];

                    mysqli_stmt_bind_param(
                        $stmt,
                        "sis",
                        $hashedPassword,
                        $userId,
                        $tokenHash
                    );

                    mysqli_stmt_execute($stmt);

                    $updated = mysqli_stmt_affected_rows($stmt);

                    if ($updated === 1) {

                        // Regenerate the session ID.
                        session_regenerate_id(true);

                        // Rotate the CSRF token.
                        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                        $message = "Your password has been reset successfully. You can now log in with your new password.";
                        $messageType = "success";

                        // Prevent reuse of the reset form.
                        $validToken = false;

                    } else {

                        $message = "This reset link is invalid or has expired. Please request a new one.";
                        $messageType = "error";

                        $validToken = false;
                    }

                } catch (Throwable $e) {

                    error_log("AAAS MARKET: Customer password reset failed.");

                    $message = "Unable to reset your password. Please try again.";
                    $messageType = "error";

                } finally {

                    // Always close the statement.
                    if ($stmt instanceof mysqli_stmt) {
                        mysqli_stmt_close($stmt);
                    }
                }
            }
        }
    }
}

// Handle invalid or expired reset links.
if (!$validToken && $message === "") {

    $message = "This reset link is invalid or has expired. Please request a new one.";
    $messageType = "error";
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Reset Password | AAAS MARKET</title>

    <link rel="stylesheet" href="css/style.css">

    <style>
        .reset-container {
            max-width: 460px;
            margin: 70px auto;
            padding: 35px;
            background: #ffffff;
            border-radius: 14px;
            border: 1px solid #e2e8f0;
            box-shadow: 0 8px 25px rgba(15, 23, 42, 0.08);
        }

        .reset-container h2 {
            color: #172554;
            text-align: center;
            margin-bottom: 12px;
        }

        .reset-container p {
            color: #64748b;
            text-align: center;
            line-height: 1.6;
            margin-bottom: 25px;
        }

        .reset-container label {
            display: block;
            margin-bottom: 8px;
            font-weight: 600;
            color: #334155;
        }

        .reset-container input {
            width: 100%;
            padding: 13px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            margin-bottom: 20px;
            box-sizing: border-box;
            font-size: 15px;
        }

        .reset-container button {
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

        .reset-container button:hover {
            background: #ea580c;
        }

        .reset-message {
            padding: 13px;
            border-radius: 8px;
            margin-bottom: 20px;
            line-height: 1.5;
        }

        .reset-message.success {
            background: #dcfce7;
            color: #166534;
        }

        .reset-message.error {
            background: #fee2e2;
            color: #991b1b;
        }

        .reset-back-link {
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

    <div class="reset-container">

        <h2>Reset Your Password</h2>

        <p>Choose a new password for your AAAS MARKET account.</p>

        <?php if ($message !== ""): ?>

            <div class="reset-message <?php echo $escapeOutput($messageType); ?>">
                <?php echo $escapeOutput($message); ?>
            </div>

        <?php endif; ?>

        <?php if ($validToken): ?>

            <form method="POST" action="reset_password.php">

                <input
                    type="hidden"
                    name="token"
                    value="<?php echo $escapeOutput($token); ?>"
                >

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?php echo $escapeOutput($_SESSION['csrf_token']); ?>"
                >

                <label for="password">New Password</label>

                <input
                    type="password"
                    id="password"
                    name="password"
                    minlength="8"
                    maxlength="72"
                    autocomplete="new-password"
                    placeholder="Enter new password"
                    required
                >

                <label for="confirm_password">Confirm New Password</label>

                <input
                    type="password"
                    id="confirm_password"
                    name="confirm_password"
                    minlength="8"
                    maxlength="72"
                    autocomplete="new-password"
                    placeholder="Confirm new password"
                    required
                >

                <button type="submit">
                    Reset Password
                </button>

            </form>

        <?php elseif ($messageType === "success"): ?>

            <a href="login.php" class="reset-back-link">
                Go to Login
            </a>

        <?php else: ?>

            <a href="forgot_password.php" class="reset-back-link">
                Request a New Reset Link
            </a>

        <?php endif; ?>

    </div>

</body>

</html>
