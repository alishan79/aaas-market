
<?php

session_start();

require_once "config.php";

// Use strict MySQLi error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

// Check whether this is an AJAX request.
$is_ajax = isset($_GET['ajax']) && $_GET['ajax'] === '1';

// Safely calculate the cart count.
function getCartCount() {

    $cart_count = 0;

    if (!isset($_SESSION['cart']) || !is_array($_SESSION['cart'])) {
        return 0;
    }

    foreach ($_SESSION['cart'] as $quantity) {

        $valid_quantity = filter_var(
            $quantity,
            FILTER_VALIDATE_INT,
            ["options" => ["min_range" => 1]]
        );

        if ($valid_quantity !== false && $valid_quantity !== null) {

            if ($cart_count > PHP_INT_MAX - $valid_quantity) {
                return PHP_INT_MAX;
            }

            $cart_count += $valid_quantity;

        }

    }

    return $cart_count;
}

// Function to return AJAX response.
function cartResponse($success, $message, $status = 200) {

    http_response_code($status);

    header("Content-Type: application/json; charset=UTF-8");
    header("Cache-Control: no-store, no-cache, must-revalidate");

    echo json_encode([
        "success" => $success,
        "message" => $message,
        "cart_count" => getCartCount()
    ]);

    exit();

}

// Only allow POST requests.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {

    if ($is_ajax) {
        cartResponse(false, "Invalid request method.", 405);
    }

    header("Location: index.php");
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

    if ($is_ajax) {
        cartResponse(
            false,
            "Invalid request. Please refresh the page and try again.",
            403
        );
    }

    http_response_code(403);
    exit("Invalid request. Please refresh the page and try again.");

}

// Validate product ID.
$product_id = filter_var(
    $_POST['id'] ?? null,
    FILTER_VALIDATE_INT,
    ["options" => ["min_range" => 1]]
);

if ($product_id === false || $product_id === null) {

    if ($is_ajax) {
        cartResponse(false, "Invalid product.", 400);
    }

    http_response_code(400);
    exit("Invalid product.");

}

// Validate the existing session cart.
if (!isset($_SESSION['cart'])) {

    $_SESSION['cart'] = [];

} elseif (!is_array($_SESSION['cart'])) {

    if ($is_ajax) {
        cartResponse(false, "Invalid cart information.", 400);
    }

    http_response_code(400);
    exit("Invalid cart information.");

}

// Get and validate the existing quantity.
$current_quantity = 0;

if (array_key_exists($product_id, $_SESSION['cart'])) {

    $current_quantity = filter_var(
        $_SESSION['cart'][$product_id],
        FILTER_VALIDATE_INT,
        ["options" => ["min_range" => 1]]
    );

    if ($current_quantity === false || $current_quantity === null) {

        if ($is_ajax) {
            cartResponse(false, "Invalid cart information.", 400);
        }

        http_response_code(400);
        exit("Invalid cart information.");

    }

}

// Prepare the product stock lookup.
$stmt = null;

try {

    $stmt = mysqli_prepare(
        $conn,
        "SELECT id, stock FROM products WHERE id = ?"
    );

    mysqli_stmt_bind_param($stmt, "i", $product_id);

    // Execute the product lookup.
    mysqli_stmt_execute($stmt);

    // Retrieve product information.
    $result = mysqli_stmt_get_result($stmt);

    $product = mysqli_fetch_assoc($result);

    mysqli_stmt_close($stmt);
    $stmt = null;

    // Check whether the product exists.
    if (!$product) {

        if ($is_ajax) {
            cartResponse(false, "Product is unavailable.", 400);
        }

        http_response_code(404);
        exit("Product is unavailable.");

    }

    // Validate the database stock value.
    $stock = filter_var(
        $product['stock'],
        FILTER_VALIDATE_INT,
        ["options" => ["min_range" => 0]]
    );

    if ($stock === false || $stock === null) {

        error_log(
            "AAAS MARKET: Invalid stock value during add-to-cart. " .
            "Product ID: " . $product_id
        );

        if ($is_ajax) {
            cartResponse(
                false,
                "Unable to add product. Please try again.",
                500
            );
        }

        http_response_code(500);
        exit("Unable to process your request.");

    }

    // Check product availability.
    if ($stock <= 0) {

        if ($is_ajax) {
            cartResponse(false, "Product is unavailable.", 400);
        }

        http_response_code(409);
        exit("Product is unavailable.");

    }

    // Check the available stock limit.
    if ($current_quantity >= $stock) {

        if ($is_ajax) {
            cartResponse(
                false,
                "Maximum available stock reached.",
                409
            );
        }

        http_response_code(409);
        exit("Maximum available stock reached.");

    }

    // Increase quantity by one.
    $_SESSION['cart'][$product_id] = $current_quantity + 1;

    // Return AJAX response.
    if ($is_ajax) {
        cartResponse(true, "Product added to cart!");
    }

    // Normal redirect.
    header("Location: index.php");
    exit();

} catch (Throwable $e) {

    // Close the statement if it is still open.
    if ($stmt instanceof mysqli_stmt) {

        try {
            mysqli_stmt_close($stmt);
        } catch (Throwable $closeError) {
            error_log(
                "AAAS MARKET: Failed to close add-to-cart statement."
            );
        }

    }

    // Log technical details privately.
    error_log(
        "AAAS MARKET: Add-to-cart database error: " . $e->getMessage()
    );

    if ($is_ajax) {
        cartResponse(
            false,
            "Unable to add product. Please try again.",
            500
        );
    }

    http_response_code(500);
    exit("Unable to process your request.");

}

?>
