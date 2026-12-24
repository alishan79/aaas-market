
<?php

// Gmail SMTP configuration.
// Replace these placeholder values in your local mail_config.php.

define('MAIL_HOST', 'smtp.gmail.com');
define('MAIL_PORT', 587);

define('MAIL_USERNAME', 'your-email@gmail.com');

// Use your own Gmail App Password locally.
// Do not upload your actual password to GitHub.
define('MAIL_PASSWORD', 'your-gmail-app-password');

define('MAIL_FROM_EMAIL', MAIL_USERNAME);
define('MAIL_FROM_NAME', 'AAAS MARKET');

?>
