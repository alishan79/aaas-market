
<?php

session_start();

require_once "config.php";

// Enable strict MySQLi error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

// Browser security headers.
header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");
header("Pragma: no-cache");
header("Referrer-Policy: no-referrer");
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");

// Escape output safely.
$escapeOutput = static function ($value) {
    return htmlspecialchars(
        (string) $value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
};

// Only logged-in customers can access this page.
if (
    !isset($_SESSION['user_id']) ||
    !filter_var($_SESSION['user_id'], FILTER_VALIDATE_INT) ||
    (int) $_SESSION['user_id'] <= 0
) {
    header("Location: login.php");
    exit();
}

$userId = (int) $_SESSION['user_id'];

// Generate or repair CSRF token.
if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token'])
) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$message = "";
$message_type = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF token.
    $submittedToken = $_POST['csrf_token'] ?? '';

    if (
        !is_string($submittedToken) ||
        !preg_match('/^[a-f0-9]{64}$/', $submittedToken) ||
        !isset($_SESSION['csrf_token']) ||
        !is_string($_SESSION['csrf_token']) ||
        !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token']) ||
        !hash_equals($_SESSION['csrf_token'], $submittedToken)
    ) {

        $message = "Invalid request. Please refresh the page and try again.";
        $message_type = "error";

    } else {

        $currentPassword = $_POST['current_password'] ?? '';
        $newPassword = $_POST['new_password'] ?? '';
        $confirmPassword = $_POST['confirm_password'] ?? '';

        if (
            !is_string($currentPassword) ||
            !is_string($newPassword) ||
            !is_string($confirmPassword)
        ) {

            $message = "Invalid password information.";
            $message_type = "error";

        } elseif (
            $currentPassword === '' ||
            $newPassword === '' ||
            $confirmPassword === ''
        ) {

            $message = "Please fill in all password fields.";
            $message_type = "error";

        } elseif (strlen($currentPassword) > 72) {

            $message = "Your current password is invalid.";
            $message_type = "error";

        } elseif (strlen($newPassword) < 8) {

            $message = "Your new password must contain at least 8 characters.";
            $message_type = "error";

        } elseif (strlen($newPassword) > 72) {

            $message = "Your new password cannot exceed 72 bytes.";
            $message_type = "error";

        } elseif ($newPassword !== $confirmPassword) {

            $message = "The new passwords do not match.";
            $message_type = "error";

        } else {

            try {

                // Retrieve the customer's current password hash.
                $stmt = null;

                try {

                    $stmt = mysqli_prepare(
                        $conn,
                        "SELECT password FROM users WHERE id = ? LIMIT 1"
                    );

                    mysqli_stmt_bind_param($stmt, "i", $userId);

                    mysqli_stmt_execute($stmt);

                    mysqli_stmt_bind_result($stmt, $currentPasswordHash);

                    $userFound = mysqli_stmt_fetch($stmt);

                } finally {

                    if ($stmt instanceof mysqli_stmt) {
                        mysqli_stmt_close($stmt);
                    }

                }

                if (
                    !$userFound ||
                    !is_string($currentPasswordHash) ||
                    !password_verify($currentPassword, $currentPasswordHash)
                ) {

                    $message = "Your current password is incorrect.";
                    $message_type = "error";

                } elseif (password_verify($newPassword, $currentPasswordHash)) {

                    $message = "Your new password must be different from your current password.";
                    $message_type = "error";

                } else {

                    // Hash the new password securely.
                    $hashedPassword = password_hash(
                        $newPassword,
                        PASSWORD_DEFAULT
                    );

                    if ($hashedPassword === false) {

                        throw new RuntimeException("Password hashing failed.");

                    }

                    // Update the customer's password.
                    $update = null;

                    try {

                        $update = mysqli_prepare(
                            $conn,
                            "UPDATE users SET password = ? WHERE id = ?"
                        );

                        mysqli_stmt_bind_param(
                            $update,
                            "si",
                            $hashedPassword,
                            $userId
                        );

                        mysqli_stmt_execute($update);

                        $updated = mysqli_stmt_affected_rows($update);

                    } finally {

                        if ($update instanceof mysqli_stmt) {
                            mysqli_stmt_close($update);
                        }

                    }

                    if ($updated === 1) {

                        // Regenerate the session ID.
                        if (!session_regenerate_id(true)) {
                            throw new RuntimeException("Session regeneration failed.");
                        }

                        // Generate a fresh CSRF token.
                        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                        $message = "Your password has been changed successfully!";
                        $message_type = "success";

                    } else {

                        $message = "Unable to change your password. Please try again.";
                        $message_type = "error";
                    }
                }

            } catch (Throwable $e) {

                error_log("AAAS MARKET: Customer change-password operation failed.");

                $message = "Unable to change your password. Please try again.";
                $message_type = "error";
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

    <title>Change Password - AAAS MARKET</title>

    <link rel="stylesheet" href="css/style.css">

    <style>

        .change-password-container {
            max-width: 480px;
            margin: 60px auto;
            padding: 35px;
            background: #ffffff;
            border-radius: 12px;
            box-shadow: 0 5px 20px rgba(0, 0, 0, 0.08);
        }

        .change-password-container h2 {
            text-align: center;
            color: #172554;
            margin-bottom: 10px;
        }

        .change-password-container p {
            text-align: center;
            color: #64748b;
            margin-bottom: 25px;
        }

        .change-password-container label {
            display: block;
            margin: 15px 0 7px;
            color: #334155;
            font-weight: 600;
        }

        .change-password-container input {
            width: 100%;
            padding: 12px;
            border: 1px solid #cbd5e1;
            border-radius: 7px;
            box-sizing: border-box;
        }

        .change-password-container button {
            width: 100%;
            margin-top: 25px;
            padding: 13px;
            background: #f97316;
            color: white;
            border: none;
            border-radius: 7px;
            font-weight: bold;
            cursor: pointer;
        }

        .change-password-container button:hover {
            background: #ea580c;
        }

        .password-message {
            padding: 12px;
            margin-bottom: 18px;
            border-radius: 7px;
            text-align: center;
        }

        .password-message.success {
            background: #dcfce7;
            color: #166534;
        }

        .password-message.error {
            background: #fee2e2;
            color: #991b1b;
        }

    </style>

</head>

<body>

<div class="change-password-container">

    <h2><i class="fa-solid fa-key"></i> Change Password</h2>

    <p>Update your AAAS MARKET account password.</p>

    <?php if ($message !== ""): ?>

        <div class="password-message <?php echo $escapeOutput($message_type); ?>">

            <?php echo $escapeOutput($message); ?>

        </div>

    <?php endif; ?>

    <form method="POST" action="change_password.php">

        <input
            type="hidden"
            name="csrf_token"
            value="<?php echo $escapeOutput($_SESSION['csrf_token']); ?>"
        >

        <label for="current_password">Current Password</label>

        <input
            type="password"
            id="current_password"
            name="current_password"
            autocomplete="current-password"
            required
        >

        <label for="new_password">New Password</label>

        <input
            type="password"
            id="new_password"
            name="new_password"
            minlength="8"
            maxlength="72"
            autocomplete="new-password"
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
            required
        >

        <button type="submit">
            <i class="fa-solid fa-lock"></i> Update Password
        </button>

    </form>

</div>

</body>

</html>
