
<?php
session_start();

// Validate the admin session.
$admin_id = filter_var(
    $_SESSION['admin_id'] ?? null,
    FILTER_VALIDATE_INT
);

if ($admin_id === false || $admin_id <= 0) {
    header("Location: login.php");
    exit();
}

// Only allow POST requests.
if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    header("Location: orders.php");
    exit();
}

// Validate the CSRF session token.
if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token'])
) {
    http_response_code(403);
    exit("Invalid security token. Please return and try again.");
}

// Verify the submitted CSRF token.
$submitted_token = $_POST['csrf_token'] ?? '';

if (
    !is_string($submitted_token) ||
    !hash_equals($_SESSION['csrf_token'], $submitted_token)
) {
    http_response_code(403);
    exit("Invalid security token. Please return and try again.");
}

// Validate order ID.
$order_id = $_POST['order_id'] ?? '';

if (
    !is_string($order_id) ||
    filter_var($order_id, FILTER_VALIDATE_INT) === false ||
    (int)$order_id <= 0
) {
    http_response_code(400);
    exit("Invalid order ID.");
}

$order_id = (int)$order_id;

// Validate new status.
$status = $_POST['status'] ?? '';

if (!is_string($status)) {
    http_response_code(400);
    exit("Invalid order status.");
}

// Allowed order statuses.
$allowed_statuses = [
    "Pending",
    "Processing",
    "Shipped",
    "Delivered",
    "Cancelled"
];

if (!in_array($status, $allowed_statuses, true)) {
    http_response_code(400);
    exit("Invalid order status.");
}

// Load database configuration.
require_once "../config.php";

// Enable strict MySQLi error reporting.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

$transaction_started = false;

try {

    // Start a database transaction.
    mysqli_begin_transaction($conn);
    $transaction_started = true;

    // Check that the order exists and lock its row.
    $stmt = mysqli_prepare(
        $conn,
        "SELECT id FROM orders WHERE id = ? FOR UPDATE"
    );

    mysqli_stmt_bind_param($stmt, "i", $order_id);
    mysqli_stmt_execute($stmt);

    $result = mysqli_stmt_get_result($stmt);
    $order = mysqli_fetch_assoc($result);

    mysqli_free_result($result);
    mysqli_stmt_close($stmt);

    // Stop if the order does not exist.
    if (!$order) {
        mysqli_rollback($conn);
        $transaction_started = false;

        http_response_code(404);
        exit("Order not found.");
    }

    // Update the order status.
    $stmt = mysqli_prepare(
        $conn,
        "UPDATE orders SET status = ? WHERE id = ?"
    );

    mysqli_stmt_bind_param(
        $stmt,
        "si",
        $status,
        $order_id
    );

    mysqli_stmt_execute($stmt);
    mysqli_stmt_close($stmt);

    // Commit the transaction.
    mysqli_commit($conn);
    $transaction_started = false;

    // Redirect after successful update.
    header("Location: orders.php?status_updated=1");
    exit();

} catch (Throwable $e) {

    // Roll back only if a transaction is still active.
    if ($transaction_started) {
        try {
            mysqli_rollback($conn);
        } catch (Throwable $rollback_error) {
            error_log(
                "AAAS MARKET: Order status rollback failed: " .
                $rollback_error->getMessage()
            );
        }
    }

    // Log detailed errors privately.
    error_log(
        "AAAS MARKET: Order status update failed: " .
        $e->getMessage()
    );

    // Display a generic error to the administrator.
    http_response_code(500);

    exit("Unable to update order status. Please try again later.");
}
?>
