
<?php

// Database configuration.
// Update these values for your own local environment.

$host = "localhost";
$username = "your_database_username";
$password = "your_database_password";
$database = "online_shopping";

// Create database connection.
try {

    $conn = mysqli_connect(
        $host,
        $username,
        $password,
        $database
    );

    // Set database character encoding.
    mysqli_set_charset($conn, "utf8mb4");

} catch (mysqli_sql_exception $e) {

    // Record technical details privately.
    error_log("AAAS MARKET database error: " . $e->getMessage());

    // Show a generic message to website visitors.
    http_response_code(500);

    exit("A database connection error occurred. Please try again later.");

}
