
<?php
session_start();

require_once "config.php";

// Only logged-in customers can place orders.
if (!isset($_SESSION['user_id'])) {
    header("Location: login.php");
    exit();
}

// Validate the logged-in customer ID.
$user_id = filter_var($_SESSION['user_id'], FILTER_VALIDATE_INT);

if ($user_id === false || $user_id <= 0) {
    http_response_code(403);
    exit("Invalid customer session. Please log in again.");
}

// Only accept form submissions.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header("Location: checkout.php");
    exit();
}

// Verify the submitted CSRF token and the stored session token.
$submitted_token = $_POST['csrf_token'] ?? '';
$session_token = $_SESSION['csrf_token'] ?? '';

if (
    !is_string($submitted_token) ||
    !is_string($session_token) ||
    !preg_match('/\A[a-f0-9]{64}\z/', $session_token) ||
    !hash_equals($session_token, $submitted_token)
) {
    http_response_code(403);
    exit("Invalid request. Please return to checkout and try again.");
}

// Read shipping information safely.
$full_name = $_POST['full_name'] ?? '';
$address = $_POST['shipping_address'] ?? '';
$city = $_POST['city'] ?? '';
$state = $_POST['state'] ?? '';
$zip_code = $_POST['zip_code'] ?? '';

// Validate that all fields contain strings.
if (
    !is_string($full_name) ||
    !is_string($address) ||
    !is_string($city) ||
    !is_string($state) ||
    !is_string($zip_code)
) {
    http_response_code(400);
    exit("Invalid shipping information.");
}

// Remove unnecessary whitespace.
$full_name = trim($full_name);
$address = trim($address);
$city = trim($city);
$state = trim($state);
$zip_code = trim($zip_code);

// Validate required fields.
if (
    $full_name === '' ||
    $address === '' ||
    $city === '' ||
    $state === '' ||
    $zip_code === ''
) {
    http_response_code(400);
    exit("Please complete all shipping fields.");
}

// Set reasonable maximum lengths for shipping information.
if (
    strlen($full_name) > 100 ||
    strlen($address) > 255 ||
    strlen($city) > 100 ||
    strlen($state) > 100 ||
    strlen($zip_code) > 20
) {
    http_response_code(400);
    exit("One or more shipping fields are too long.");
}

// Reject invalid UTF-8 and unwanted control characters.
// Newlines and tabs are allowed in the shipping address.
// Validate UTF-8 and reject unwanted control characters.
$shipping_fields = [
    $full_name,
    $address,
    $city,
    $state,
    $zip_code
];

foreach ($shipping_fields as $index => $field) {

    // Reject invalid UTF-8.
    if (preg_match('//u', $field) !== 1) {
        http_response_code(400);
        exit("Invalid shipping information.");
    }

    // Allow tabs and newlines only in the shipping address.
    if ($index === 1) {
        $invalid_characters = preg_match(
            '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/',
            $field
        );
    } else {
        $invalid_characters = preg_match(
            '/[\x00-\x1F\x7F]/',
            $field
        );
    }

    if ($invalid_characters === false || $invalid_characters === 1) {
        http_response_code(400);
        exit("Invalid shipping information.");
    }
}

// Check whether the cart contains valid products.
if (
    !isset($_SESSION['cart']) ||
    !is_array($_SESSION['cart']) ||
    empty($_SESSION['cart'])
) {
    http_response_code(400);
    exit("Your shopping cart is empty. Please add products first.");
}

// Limit the number of cart entries processed in one order.
if (count($_SESSION['cart']) > 100) {
    http_response_code(400);
    exit("Your cart contains too many items. Please review your cart.");
}

// Combine shipping information.
$shipping_address = $full_name . "\n" .
                    $address . "\n" .
                    $city . ", " . $state . " " . $zip_code;

// Enable strict MySQLi error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

try {

    // Start a database transaction.
    mysqli_begin_transaction($conn);

    $items = [];
    $total_amount = 0.00;

    // Check products, prices, discounts, and stock.
    foreach ($_SESSION['cart'] as $product_id => $quantity) {

        // Validate product ID and quantity.
        if (
            filter_var($product_id, FILTER_VALIDATE_INT) === false ||
            filter_var($quantity, FILTER_VALIDATE_INT) === false ||
            (int)$product_id <= 0 ||
            (int)$quantity <= 0
        ) {
            throw new Exception("Invalid cart information.");
        }

        $product_id = (int)$product_id;
        $quantity = (int)$quantity;

        // Lock the product row while checking availability.
        $stmt = mysqli_prepare(
            $conn,
            "SELECT id, name, price, stock, discount_percent
             FROM products
             WHERE id = ?
             FOR UPDATE"
        );

        mysqli_stmt_bind_param($stmt, "i", $product_id);
        mysqli_stmt_execute($stmt);

        $result = mysqli_stmt_get_result($stmt);
        $product = mysqli_fetch_assoc($result);

        mysqli_stmt_close($stmt);

        if (!$product) {
            throw new Exception("A product in the cart is unavailable.");
        }

        // Validate the stored product values.
        if (
            !is_numeric($product['price']) ||
            !is_numeric($product['discount_percent']) ||
            !is_numeric($product['stock'])
        ) {
            throw new Exception("Invalid product information.");
        }

        $original_price = (float)$product['price'];
        $discount = (float)$product['discount_percent'];
        $available_stock = (int)$product['stock'];

        if (
            !is_finite($original_price) ||
            !is_finite($discount) ||
            $original_price < 0 ||
            $discount < 0 ||
            $discount > 100 ||
            $available_stock < 0
        ) {
            throw new Exception("Invalid product pricing or stock.");
        }

        // Verify that enough stock is available.
        if ($quantity > $available_stock) {
            throw new Exception(
                "Not enough stock available for " . $product['name']
            );
        }

        // Apply the product discount and round the unit price.
        $price = round(
            $original_price - ($original_price * $discount / 100),
            2
        );

        if (!is_finite($price) || $price < 0) {
            throw new Exception("Invalid calculated product price.");
        }

        // Save the validated order item.
        $items[] = [
            'id' => $product_id,
            'quantity' => $quantity,
            'price' => $price
        ];

        // Calculate the order total.
        $total_amount += $price * $quantity;

        if (!is_finite($total_amount)) {
            throw new Exception("Invalid order total.");
        }
    }

    // Round the final order total to two decimal places.
    $total_amount = round($total_amount, 2);

    // Ensure the total fits DECIMAL(10,2).
    if (
        !is_finite($total_amount) ||
        $total_amount < 0 ||
        $total_amount > 99999999.99
    ) {
        throw new Exception("Order total exceeds the allowed limit.");
    }

    // Save the main order.
    $stmt = mysqli_prepare(
        $conn,
        "INSERT INTO orders
         (user_id, total_amount, shipping_address, status)
         VALUES (?, ?, ?, 'Pending')"
    );

    mysqli_stmt_bind_param(
        $stmt,
        "ids",
        $user_id,
        $total_amount,
        $shipping_address
    );

    mysqli_stmt_execute($stmt);

    $order_id = mysqli_insert_id($conn);

    mysqli_stmt_close($stmt);

    // Save order products and update stock.
    foreach ($items as $item) {

        // Save the individual order item.
        $stmt = mysqli_prepare(
            $conn,
            "INSERT INTO order_items
             (order_id, product_id, quantity, price)
             VALUES (?, ?, ?, ?)"
        );

        mysqli_stmt_bind_param(
            $stmt,
            "iiid",
            $order_id,
            $item['id'],
            $item['quantity'],
            $item['price']
        );

        mysqli_stmt_execute($stmt);
        mysqli_stmt_close($stmt);

        // Reduce available stock.
        // The condition prevents stock from becoming negative.
        $stmt = mysqli_prepare(
            $conn,
            "UPDATE products
             SET stock = stock - ?
             WHERE id = ? AND stock >= ?"
        );

        mysqli_stmt_bind_param(
            $stmt,
            "iii",
            $item['quantity'],
            $item['id'],
            $item['quantity']
        );

        mysqli_stmt_execute($stmt);

        if (mysqli_stmt_affected_rows($stmt) !== 1) {
            mysqli_stmt_close($stmt);
            throw new Exception("Unable to update product stock.");
        }

        mysqli_stmt_close($stmt);
    }

    // Commit all database changes.
    mysqli_commit($conn);

    // Clear the cart only after a successful order.
    unset($_SESSION['cart']);

} catch (Throwable $e) {

    // Record the actual error in the server error log.
    error_log(
        "AAAS MARKET: Order placement failed: " . $e->getMessage()
    );

    // Attempt to roll back the transaction safely.
    try {
        mysqli_rollback($conn);
    } catch (Throwable $rollbackError) {
        error_log(
            "AAAS MARKET: Order rollback failed: " .
            $rollbackError->getMessage()
        );
    }

    // Show the customer a generic error message.
    http_response_code(500);

    exit(
        "Your order could not be placed. " .
        "Please try again or contact customer support."
    );
}

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Order Successful - AAAS MARKET</title>

    <link rel="stylesheet" href="css/style.css">

    <style>
        .order-success-page {
            min-height: 100vh;
            background: #f1f5f9;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 40px 20px;
            font-family: Arial, sans-serif;
        }

        .order-success-card {
            width: 100%;
            max-width: 650px;
            background: #ffffff;
            padding: 45px 35px;
            border-radius: 16px;
            text-align: center;
            box-shadow: 0 8px 30px rgba(23, 37, 84, 0.10);
        }

        .success-icon {
            width: 85px;
            height: 85px;
            margin: 0 auto 22px;
            background: #dcfce7;
            color: #16a34a;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 45px;
            font-weight: bold;
        }

        .order-success-card h1 {
            color: #172554;
            font-size: 29px;
            margin-bottom: 12px;
        }

        .success-message {
            color: #64748b;
            font-size: 16px;
            line-height: 1.6;
            margin-bottom: 30px;
        }

        .order-summary {
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            padding: 22px;
            margin-bottom: 25px;
        }

        .order-summary p {
            color: #475569;
            font-size: 15px;
            margin: 10px 0;
        }

        .order-summary strong {
            color: #172554;
        }

        .order-number {
            font-size: 19px !important;
            font-weight: bold;
        }

        .order-total {
            color: #f97316 !important;
            font-size: 23px !important;
            font-weight: bold;
        }

        .order-status {
            display: inline-block;
            background: #fef3c7;
            color: #92400e;
            padding: 7px 16px;
            border-radius: 20px;
            font-size: 13px;
            font-weight: bold;
            margin-top: 8px;
        }

        .continue-shopping-btn {
            display: inline-block;
            background: #f97316;
            color: #ffffff;
            text-decoration: none;
            padding: 14px 28px;
            border-radius: 8px;
            font-size: 15px;
            font-weight: bold;
            transition: background 0.2s ease;
        }

        .continue-shopping-btn:hover {
            background: #ea580c;
        }

        .success-footer {
            color: #94a3b8;
            font-size: 13px;
            margin-top: 25px;
        }

        @media (max-width: 480px) {
            .order-success-card {
                padding: 35px 20px;
            }

            .order-success-card h1 {
                font-size: 24px;
            }
        }
    </style>
</head>

<body>

<div class="order-success-page">

    <div class="order-success-card">

        <div class="success-icon">✓</div>

        <h1>Order Placed Successfully!</h1>

        <p class="success-message">
            Thank you for shopping with AAAS MARKET.
            Your order has been received and saved successfully.
        </p>

        <div class="order-summary">

            <p class="order-number">
                Order Number: #<?php echo (int)$order_id; ?>
            </p>

            <p class="order-total">
                Total Amount:
                $<?php echo number_format($total_amount, 2); ?>
            </p>

            <span class="order-status">Pending</span>

        </div>

        <a href="index.php" class="continue-shopping-btn">
            Continue Shopping
        </a>

        <p class="success-footer">
            Thank you for choosing AAAS MARKET!
        </p>

    </div>

</div>

</body>
</html>
