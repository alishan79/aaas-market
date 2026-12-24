
<?php

session_start();

// Only logged-in customers with a valid ID can access checkout.
if (
    !isset($_SESSION['user_id']) ||
    filter_var(
        $_SESSION['user_id'],
        FILTER_VALIDATE_INT
    ) === false ||
    (int)$_SESSION['user_id'] <= 0
) {
    $_SESSION['redirect_after_login'] = "checkout.php";
    header("Location: login.php");
    exit();
}

require_once "config.php";

// Generate or validate the CSRF token.
if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/\A[a-f0-9]{64}\z/', $_SESSION['csrf_token'])
) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Safe output escaping helper.
function checkoutEscape($value)
{
    return htmlspecialchars(
        (string)$value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

// Validate customer name stored in the session.
if (
    !isset($_SESSION['user_name']) ||
    !is_string($_SESSION['user_name'])
) {
    error_log("AAAS MARKET: Invalid customer name in checkout session.");
    http_response_code(400);
    exit("Unable to load checkout. Please log in again.");
}

// Validate the session cart.
if (
    !isset($_SESSION['cart']) ||
    !is_array($_SESSION['cart']) ||
    empty($_SESSION['cart'])
) {
    header("Location: cart.php");
    exit();
}

// Prepare checkout order summary.
$checkout_items = [];
$subtotal_before_discount = 0.00;
$discount_savings = 0.00;
$checkout_total = 0.00;

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

try {

    foreach ($_SESSION['cart'] as $product_id => $quantity) {

        // Validate product ID.
        if (
            !is_int($product_id) &&
            !(is_string($product_id) && preg_match('/\A[1-9][0-9]*\z/', $product_id))
        ) {
            throw new RuntimeException("Invalid product ID in checkout cart.");
        }

        $product_id = (int)$product_id;

        if ($product_id <= 0) {
            throw new RuntimeException("Invalid product ID in checkout cart.");
        }

        // Validate quantity.
        if (
            !is_int($quantity) &&
            !(is_string($quantity) && preg_match('/\A[1-9][0-9]*\z/', $quantity))
        ) {
            throw new RuntimeException("Invalid product quantity in checkout cart.");
        }

        $quantity = (int)$quantity;

        if ($quantity <= 0) {
            throw new RuntimeException("Invalid product quantity in checkout cart.");
        }

        // Retrieve current product information.
        $stmt = mysqli_prepare(
            $conn,
            "SELECT id, name, price, discount_percent, stock
             FROM products
             WHERE id = ?"
        );

        mysqli_stmt_bind_param($stmt, "i", $product_id);
        mysqli_stmt_execute($stmt);

        $result = mysqli_stmt_get_result($stmt);

        if ($result === false) {
            mysqli_stmt_close($stmt);
            throw new RuntimeException("Unable to retrieve checkout product.");
        }

        $product = mysqli_fetch_assoc($result);

        mysqli_stmt_close($stmt);

        // Remove products that no longer exist.
        if (!$product) {
            unset($_SESSION['cart'][$product_id]);
            continue;
        }

        // Validate product stock.
        $stock = filter_var(
            $product['stock'],
            FILTER_VALIDATE_INT
        );

        if ($stock === false || $stock < 0) {
            throw new RuntimeException("Invalid product stock.");
        }

        if ($quantity > $stock) {

            http_response_code(409);

            exit(
                "Insufficient stock for " .
                checkoutEscape($product['name']) .
                ". Please return to your cart and update the quantity."
            );
        }

        // Validate product price.
        if (
            !is_numeric($product['price']) ||
            (float)$product['price'] < 0
        ) {
            throw new RuntimeException("Invalid product price.");
        }

        // Validate discount percentage.
        if (
            !is_numeric($product['discount_percent']) ||
            (float)$product['discount_percent'] < 0 ||
            (float)$product['discount_percent'] > 100
        ) {
            throw new RuntimeException("Invalid product discount.");
        }

        $original_price = round((float)$product['price'], 2);
        $discount = (float)$product['discount_percent'];

        // Calculate discounted unit price.
        $discounted_price = round(
            $original_price -
            ($original_price * $discount / 100),
            2
        );

        // Calculate line totals.
        $original_subtotal = round(
            $original_price * $quantity,
            2
        );

        $discounted_subtotal = round(
            $discounted_price * $quantity,
            2
        );

        $checkout_items[] = [
            'name' => $product['name'],
            'quantity' => $quantity,
            'original_price' => $original_price,
            'discount' => $discount,
            'discounted_price' => $discounted_price,
            'subtotal' => $discounted_subtotal
        ];

        $subtotal_before_discount += $original_subtotal;
        $checkout_total += $discounted_subtotal;
    }

    // Remove any products that no longer exist.
    if (empty($_SESSION['cart'])) {
        header("Location: cart.php");
        exit();
    }

    // Prevent checkout if no valid products remain.
    if (empty($checkout_items)) {
        header("Location: cart.php");
        exit();
    }

    // Round final totals to two decimal places.
    $subtotal_before_discount = round(
        $subtotal_before_discount,
        2
    );

    $checkout_total = round(
        $checkout_total,
        2
    );

    $discount_savings = round(
        $subtotal_before_discount - $checkout_total,
        2
    );

} catch (Throwable $e) {

    error_log(
        "AAAS MARKET: Checkout loading error: " .
        $e->getMessage()
    );

    http_response_code(500);

    exit(
        "Unable to load checkout. Please try again later."
    );
}

?>


<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Checkout - AAAS MARKET</title>

    <link rel="stylesheet" href="css/style.css">

    <link rel="stylesheet"
      href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css">
</head>

<body>

<header class="main-header">

    <div class="header-container">

        <a href="index.php" class="logo">
            <i class="fa-solid fa-store"></i> AAAS MARKET
        </a>

        <nav class="main-nav">

            <a href="index.php">
                <i class="fa-solid fa-house"></i> Home
            </a>

            <a href="cart.php" class="cart-nav-link">
                <i class="fa-solid fa-cart-shopping"></i> Cart

                <span class="cart-count">
                    <?php
                    echo isset($_SESSION['cart']) && is_array($_SESSION['cart'])
                        ? (int)array_sum($_SESSION['cart'])
                        : 0;
                    ?>
                </span>
            </a>

            <span class="welcome-user">
                <i class="fa-solid fa-user"></i>
                Welcome, <?php echo checkoutEscape($_SESSION['user_name']); ?>
            </span>

            <a href="my_orders.php">
                <i class="fa-solid fa-box"></i> My Orders
            </a>

            <form action="logout.php" method="POST" style="display: inline;">

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?php echo checkoutEscape($_SESSION['csrf_token']); ?>"
                >

                <button type="submit" class="nav-button">
                    <i class="fa-solid fa-right-from-bracket"></i> Logout
                </button>

            </form>

        </nav>

    </div>

</header>


<div class="checkout-container">

    <h2>Checkout</h2>

    <p class="checkout-subtitle">
        Please enter your shipping information.
    </p>


    <div class="checkout-order-summary">

        <h2>Order Summary</h2>

        <table>

            <tr>
                <th>Product</th>
                <th>Quantity</th>
                <th>Price</th>
                <th>Subtotal</th>
            </tr>

            <?php foreach ($checkout_items as $item) { ?>

                <tr>

                    <td>
                        <?php echo checkoutEscape($item['name']); ?>
                    </td>

                    <td>
                        <?php echo (int)$item['quantity']; ?>
                    </td>

                    <td>

                        <?php if ($item['discount'] > 0) { ?>

                            <del>
                                $<?php echo number_format($item['original_price'], 2); ?>
                            </del>

                            <br>

                            <strong class="discounted-price">
                                $<?php echo number_format($item['discounted_price'], 2); ?>
                            </strong>

                        <?php } else { ?>

                            $<?php echo number_format($item['original_price'], 2); ?>

                        <?php } ?>

                    </td>

                    <td>
                        $<?php echo number_format($item['subtotal'], 2); ?>
                    </td>

                </tr>

            <?php } ?>

        </table>


        <div class="checkout-totals">

            <p>
                Original Total:

                <strong>
                    $<?php echo number_format($subtotal_before_discount, 2); ?>
                </strong>
            </p>

            <p class="checkout-savings">
                Discount Savings:

                <strong>
                    -$<?php echo number_format($discount_savings, 2); ?>
                </strong>
            </p>

            <h3>
                Final Total:
                $<?php echo number_format($checkout_total, 2); ?>
            </h3>

        </div>

    </div>


    <form action="place_order.php" method="POST">

        <input
            type="hidden"
            name="csrf_token"
            value="<?php echo checkoutEscape($_SESSION['csrf_token']); ?>"
        >

        <label>Full Name</label>

        <input
            type="text"
            name="full_name"
            value="<?php echo checkoutEscape($_SESSION['user_name']); ?>"
            maxlength="100"
            required
        >

        <label>Shipping Address</label>

        <textarea
            name="shipping_address"
            placeholder="Enter your complete shipping address"
            maxlength="1000"
            required
        ></textarea>

        <label>City</label>

        <input
            type="text"
            name="city"
            maxlength="100"
            required
        >

        <label>State</label>

        <input
            type="text"
            name="state"
            maxlength="100"
            required
        >

        <label>ZIP Code</label>

        <input
            type="text"
            name="zip_code"
            maxlength="20"
            required
        >

        <button type="submit">
            Place Order
        </button>

    </form>


    <a href="cart.php" class="back-cart">
        Back to Cart
    </a>

</div>

</body>
</html>
