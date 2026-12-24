
<?php

// Prevent caching of verification pages containing sensitive tokens.
header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");
header("Pragma: no-cache");
header("Referrer-Policy: no-referrer");

// Enable exception-based MySQL error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

require_once "config.php";

$message = "";
$verified = false;

// Safely read verification token.
$token = $_GET['token'] ?? '';

if (
    is_string($token) &&
    preg_match('/^[a-f0-9]{64}$/', $token)
) {

    try {

        // Hash the token received from the verification link.
        $tokenHash = hash('sha256', $token);

        // Verify and update the account in one database operation.
        $stmt = mysqli_prepare(
            $conn,
            "UPDATE users
             SET is_verified = 1,
                 verification_token_hash = NULL,
                 verification_expires_at = NULL
             WHERE verification_token_hash = ?
             AND verification_expires_at > NOW()
             AND is_verified = 0"
        );

        mysqli_stmt_bind_param(
            $stmt,
            "s",
            $tokenHash
        );

        mysqli_stmt_execute($stmt);

        if (mysqli_stmt_affected_rows($stmt) === 1) {

            $verified = true;

            $message =
                "Your email has been verified successfully! You can now log in.";

        } else {

            $message =
                "This verification link is invalid, expired, or has already been used.";

        }

        mysqli_stmt_close($stmt);

    } catch (Throwable $e) {

        // Record technical details privately.
        error_log(
            "AAAS MARKET email verification error: " .
            $e->getMessage()
        );

        // Display a generic error to the visitor.
        $message =
            "Verification could not be completed. Please try again.";

    }

} else {

    $message = "Invalid verification link.";

}

?>

<!DOCTYPE html>
<html lang="en">
<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Email Verification - AAAS MARKET</title>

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

        <h2><?php echo $verified ? "Email Verified!" : "Email Verification"; ?></h2>

        <p>
            <?php echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); ?>
        </p>

    </div>

    <?php if ($verified) { ?>

        <a href="login.php" class="auth-submit-btn"
           style="display:block;text-align:center;text-decoration:none;">
            Login to Your Account
            <i class="fa-solid fa-arrow-right"></i>
        </a>

    <?php } else { ?>

        <a href="index.php" class="back-home">
            <i class="fa-solid fa-arrow-left"></i>
            Back to Home
        </a>

    <?php } ?>

</div>

</body>
</html>
