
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

// Get and validate product ID.
$product_id = filter_var(
    $_POST['product_id'] ?? null,
    FILTER_VALIDATE_INT,
    ["options" => ["min_range" => 1]]
);

// Reject invalid product IDs.
if ($product_id === false || $product_id === null) {
    http_response_code(400);
    exit("Invalid product. Please return to your cart and try again.");
}

// Check that the cart exists and is an array.
if (
    !isset($_SESSION['cart']) ||
    !is_array($_SESSION['cart'])
) {
    header("Location: cart.php");
    exit();
}

// Remove the product only if it exists in the cart.
if (array_key_exists($product_id, $_SESSION['cart'])) {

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

    unset($_SESSION['cart'][$product_id]);

}

// Return to shopping cart.
header("Location: cart.php");
exit();

?>
