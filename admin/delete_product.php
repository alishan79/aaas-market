
<?php

session_start();

// Only allow authenticated administrators.
$admin_id = filter_var(
    $_SESSION['admin_id'] ?? null,
    FILTER_VALIDATE_INT
);

if ($admin_id === false || $admin_id === null || $admin_id <= 0) {
    header("Location: login.php");
    exit();
}

require_once "../config.php";

// Only allow POST requests.
if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    header("Location: products.php");
    exit();
}

// Validate CSRF token.
$submitted_token = $_POST['csrf_token'] ?? '';
$session_token = $_SESSION['csrf_token'] ?? '';

if (
    !is_string($submitted_token) ||
    !is_string($session_token) ||
    !preg_match('/\A[a-f0-9]{64}\z/', $session_token) ||
    !preg_match('/\A[a-f0-9]{64}\z/', $submitted_token) ||
    !hash_equals($session_token, $submitted_token)
) {
    http_response_code(403);
    exit("Invalid security token. Please return and try again.");
}

// Validate product ID.
$product_id = $_POST['id'] ?? '';

if (
    !is_string($product_id) ||
    filter_var($product_id, FILTER_VALIDATE_INT) === false ||
    (int)$product_id <= 0
) {
    http_response_code(400);
    exit("Invalid product ID.");
}

$product_id = (int)$product_id;

// Enable strict MySQLi error reporting.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

try {

    // Start database transaction.
    mysqli_begin_transaction($conn);

    // Lock the product row while checking and deleting it.
    $stmt = mysqli_prepare(
        $conn,
        "SELECT id FROM products WHERE id = ? FOR UPDATE"
    );

    mysqli_stmt_bind_param($stmt, "i", $product_id);
    mysqli_stmt_execute($stmt);

    $result = mysqli_stmt_get_result($stmt);
    $product = mysqli_fetch_assoc($result);

    mysqli_free_result($result);
    mysqli_stmt_close($stmt);

    // Product does not exist.
    if (!$product) {

        mysqli_rollback($conn);

        http_response_code(404);
        exit("Product not found.");
    }

    // Delete product using a prepared statement.
    $stmt = mysqli_prepare(
        $conn,
        "DELETE FROM products WHERE id = ?"
    );

    mysqli_stmt_bind_param($stmt, "i", $product_id);
    mysqli_stmt_execute($stmt);

    $deleted_rows = mysqli_stmt_affected_rows($stmt);

    mysqli_stmt_close($stmt);

    // Confirm exactly one product was deleted.
    if ($deleted_rows !== 1) {
        throw new RuntimeException(
            "Product deletion did not affect exactly one row."
        );
    }

    // Commit successful deletion.
    mysqli_commit($conn);

    // Redirect after successful deletion.
    header("Location: products.php?deleted=1");
    exit();

} catch (mysqli_sql_exception $e) {

    // Roll back any incomplete database operation.
    try {
        mysqli_rollback($conn);
    } catch (Throwable $rollback_error) {
        error_log(
            "AAAS MARKET: Product deletion rollback failed: " .
            $rollback_error->getMessage()
        );
    }

    // Log database error privately.
    error_log(
        "AAAS MARKET: Product deletion database error: " .
        $e->getMessage()
    );

    // Preserve products linked to existing orders.
    if (
        stripos(
            $e->getMessage(),
            "foreign key constraint fails"
        ) !== false
    ) {
        header("Location: products.php?delete_error=linked");
        exit();
    }

    // Handle other database errors.
    header("Location: products.php?delete_error=failed");
    exit();

} catch (Throwable $e) {

    // Roll back any incomplete database operation.
    try {
        mysqli_rollback($conn);
    } catch (Throwable $rollback_error) {
        error_log(
            "AAAS MARKET: Product deletion rollback failed: " .
            $rollback_error->getMessage()
        );
    }

    // Log unexpected errors privately.
    error_log(
        "AAAS MARKET: Product deletion failed: " .
        $e->getMessage()
    );

    header("Location: products.php?delete_error=failed");
    exit();
}
