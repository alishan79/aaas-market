
<?php

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

// Load PHPMailer.
require_once __DIR__ . '/vendor/phpmailer/phpmailer/src/Exception.php';
require_once __DIR__ . '/vendor/phpmailer/phpmailer/src/PHPMailer.php';
require_once __DIR__ . '/vendor/phpmailer/phpmailer/src/SMTP.php';

// Load existing Gmail SMTP configuration.
require_once __DIR__ . '/mail_config.php';


// Validate email addresses, recipient names, and local website links.
function isValidMailRequest($recipientEmail, $recipientName, $link)
{
    if (
        !is_string($recipientEmail) ||
        !is_string($recipientName) ||
        !is_string($link)
    ) {
        return false;
    }

    $recipientName = trim($recipientName);

    if (
        !filter_var($recipientEmail, FILTER_VALIDATE_EMAIL) ||
        $recipientName === "" ||
        strlen($recipientName) > 100 ||
        preg_match('/[\r\n]/', $recipientName)
    ) {
        return false;
    }

    // Parse the supplied URL.
    $urlParts = parse_url($link);

    if ($urlParts === false) {
        return false;
    }

    // Only allow links to the local AAAS MARKET website.
    if (
        !isset($urlParts['scheme']) ||
        !isset($urlParts['host']) ||
        !isset($urlParts['path'])
    ) {
        return false;
    }

    $scheme = strtolower($urlParts['scheme']);
    $host = strtolower($urlParts['host']);
    $path = $urlParts['path'];

    if (
        !in_array($scheme, ['http', 'https'], true) ||
        $host !== 'localhost' ||
        strpos($path, '/online_shopping/') !== 0
    ) {
        return false;
    }

    // Reject URLs containing embedded credentials or fragments.
    if (
        isset($urlParts['user']) ||
        isset($urlParts['pass']) ||
        isset($urlParts['fragment'])
    ) {
        return false;
    }

    // Verification and reset links must contain a query string.
    if (
        empty($urlParts['query']) ||
        preg_match('/[\r\n]/', $link)
    ) {
        return false;
    }

    return true;
}


// Configure PHPMailer using the existing Gmail SMTP settings.
function configureMarketMailer($mail, $recipientEmail, $recipientName)
{
    $mail->isSMTP();

    $mail->Host       = MAIL_HOST;
    $mail->SMTPAuth   = true;
    $mail->Username   = MAIL_USERNAME;
    $mail->Password   = MAIL_PASSWORD;
    $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
    $mail->Port       = MAIL_PORT;

    $mail->Timeout = 20;

    $mail->CharSet = 'UTF-8';

    $mail->setFrom(MAIL_FROM_EMAIL, MAIL_FROM_NAME);

    $mail->addAddress($recipientEmail, $recipientName);
}


// Send customer email verification.
function sendVerificationEmail($recipientEmail, $recipientName, $verificationLink)
{
    if (
        !isValidMailRequest(
            $recipientEmail,
            $recipientName,
            $verificationLink
        )
    ) {
        error_log("AAAS MARKET: Invalid verification email request.");
        return false;
    }

    $mail = null;

    try {

        $mail = new PHPMailer(true);

        configureMarketMailer(
            $mail,
            $recipientEmail,
            $recipientName
        );

        $mail->isHTML(true);

        $mail->Subject = 'Verify Your AAAS MARKET Account';

        $safeName = htmlspecialchars(
            $recipientName,
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );

        $safeLink = htmlspecialchars(
            $verificationLink,
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );

        $mail->Body = "
            <div style='font-family:Arial,sans-serif;
                        max-width:600px;
                        margin:auto;
                        padding:30px;
                        background:#f8fafc;
                        border-radius:12px;'>

                <h2 style='color:#172554;'>
                    Welcome to AAAS MARKET!
                </h2>

                <p>Hello {$safeName},</p>

                <p>
                    Thank you for creating an account.
                    Please verify your email address by clicking
                    the button below.
                </p>

                <p style='text-align:center;margin:30px 0;'>
                    <a href='{$safeLink}'
                       style='background:#f97316;
                              color:white;
                              padding:14px 25px;
                              text-decoration:none;
                              border-radius:6px;
                              font-weight:bold;'>
                        Verify My Email
                    </a>
                </p>

                <p>
                    This verification link expires in 24 hours.
                </p>

                <p>
                    If you did not create this account,
                    you can ignore this email.
                </p>

                <p>Thank you,<br>AAAS MARKET Team</p>

            </div>
        ";

        $mail->AltBody =
            "Hello {$recipientName},\n\n" .
            "Please verify your AAAS MARKET account using this link:\n" .
            $verificationLink . "\n\n" .
            "This link expires in 24 hours.";

        $mail->send();

        return true;

    } catch (Throwable $e) {

        // Keep technical details in the server error log.
        $errorDetails = ($mail instanceof PHPMailer)
            ? $mail->ErrorInfo
            : $e->getMessage();

        error_log(
            "AAAS MARKET verification email error: " .
            $errorDetails
        );

        return false;
    }
}


// Send customer or administrator password-reset email.
function sendPasswordResetEmail($recipientEmail, $recipientName, $resetLink)
{
    if (
        !isValidMailRequest(
            $recipientEmail,
            $recipientName,
            $resetLink
        )
    ) {
        error_log("AAAS MARKET: Invalid password reset email request.");
        return false;
    }

    $mail = null;

    try {

        $mail = new PHPMailer(true);

        configureMarketMailer(
            $mail,
            $recipientEmail,
            $recipientName
        );

        $mail->isHTML(true);

        $mail->Subject = 'Reset Your AAAS MARKET Password';

        $safeName = htmlspecialchars(
            $recipientName,
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );

        $safeLink = htmlspecialchars(
            $resetLink,
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );

        $mail->Body = "
            <div style='font-family:Arial,sans-serif;
                        max-width:600px;
                        margin:auto;
                        padding:30px;
                        background:#f8fafc;
                        border-radius:12px;'>

                <h2 style='color:#172554;'>
                    Password Reset Request
                </h2>

                <p>Hello {$safeName},</p>

                <p>
                    We received a request to reset your
                    AAAS MARKET account password.
                </p>

                <p style='text-align:center;margin:30px 0;'>
                    <a href='{$safeLink}'
                       style='background:#f97316;
                              color:white;
                              padding:14px 25px;
                              text-decoration:none;
                              border-radius:6px;
                              font-weight:bold;'>
                        Reset My Password
                    </a>
                </p>

                <p>
                    This password-reset link expires in 1 hour.
                </p>

                <p>
                    If you did not request a password reset,
                    you can safely ignore this email.
                </p>

                <p>Thank you,<br>AAAS MARKET Team</p>

            </div>
        ";

        $mail->AltBody =
            "Hello {$recipientName},\n\n" .
            "Reset your AAAS MARKET password using this link:\n" .
            $resetLink . "\n\n" .
            "This link expires in 1 hour.\n\n" .
            "If you did not request this, ignore this email.";

        $mail->send();

        return true;

    } catch (Throwable $e) {

        // Keep technical details in the server error log.
        $errorDetails = ($mail instanceof PHPMailer)
            ? $mail->ErrorInfo
            : $e->getMessage();

        error_log(
            "AAAS MARKET password reset email error: " .
            $errorDetails
        );

        return false;
    }
}

?>
