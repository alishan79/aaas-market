
<?php

session_start();

// Only allow POST requests.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header("Location: cart.php");
    exit();
}

// Validate the submitted CSRF token.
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
    exit("Invalid request. Please return to your cart and try again.");
}

// Validate product ID.
$product_id = filter_var(
    $_POST['product_id'] ?? null,
    FILTER_VALIDATE_INT,
    ["options" => ["min_range" => 1]]
);

// Validate quantity. Zero means remove the item.
$quantity = filter_var(
    $_POST['quantity'] ?? null,
    FILTER_VALIDATE_INT,
    ["options" => ["min_range" => 0]]
);

// Validate the session cart.
if (
    $product_id === false ||
    $product_id === null ||
    $quantity === false ||
    $quantity === null ||
    !isset($_SESSION['cart']) ||
    !is_array($_SESSION['cart']) ||
    !array_key_exists($product_id, $_SESSION['cart'])
) {
    http_response_code(400);
    exit("Invalid product or quantity. Please return to your cart.");
}

// Validate the existing cart quantity.
$existing_quantity = filter_var(
    $_SESSION['cart'][$product_id],
    FILTER_VALIDATE_INT,
    ["options" => ["min_range" => 1]]
);

if ($existing_quantity === false || $existing_quantity === null) {
    http_response_code(400);
    exit("Invalid cart information. Please return to your cart.");
}

// Quantity zero removes the product.
if ($quantity === 0) {

    unset($_SESSION['cart'][$product_id]);

    header("Location: cart.php");
    exit();

}

// Check the requested quantity against current stock.
$stmt = null;

try {

    require_once "config.php";

    // Use strict MySQLi error handling.
    mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

    // Prepare stock lookup.
    $stmt = mysqli_prepare(
        $conn,
        "SELECT stock FROM products WHERE id = ?"
    );

    mysqli_stmt_bind_param($stmt, "i", $product_id);

    // Execute stock lookup.
    mysqli_stmt_execute($stmt);

    // Retrieve product information.
    $result = mysqli_stmt_get_result($stmt);

    $product = mysqli_fetch_assoc($result);

    mysqli_stmt_close($stmt);
    $stmt = null;

    // Remove products that no longer exist.
    if (!$product) {

        unset($_SESSION['cart'][$product_id]);

        header("Location: cart.php");
        exit();

    }

    // Validate the database stock value.
    $stock = filter_var(
        $product['stock'],
        FILTER_VALIDATE_INT,
        ["options" => ["min_range" => 0]]
    );

    if ($stock === false || $stock === null) {

        error_log(
            "AAAS MARKET: Invalid stock value during cart update. " .
            "Product ID: " . $product_id
        );

        http_response_code(500);
        exit("Unable to update your cart. Please try again later.");

    }

    // Reject quantities greater than available stock.
    if ($quantity > $stock) {

        http_response_code(409);
        exit("Requested quantity exceeds available stock.");

    }

    // Update the cart quantity.
    $_SESSION['cart'][$product_id] = $quantity;

    // Return to the shopping cart.
    header("Location: cart.php");
    exit();

} catch (Throwable $e) {

    // Close the statement if it is still open.
    if ($stmt instanceof mysqli_stmt) {

        try {
            mysqli_stmt_close($stmt);
        } catch (Throwable $closeError) {
            error_log(
                "AAAS MARKET: Failed to close cart update statement."
            );
        }

    }

    // Log technical details privately.
    error_log(
        "AAAS MARKET: Cart update failed: " . $e->getMessage()
    );

    http_response_code(500);
    exit("Unable to update your cart. Please try again later.");

}

?>
