
<?php
session_start();

require_once "config.php";

// Safe output escaping helper.
function cartEscape($value)
{
    return htmlspecialchars(
        (string)$value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

// Validate or generate the CSRF token.
if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/\A[a-f0-9]{64}\z/', $_SESSION['csrf_token'])
) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}


// Validate the customer ID if a customer session exists.
if (isset($_SESSION['user_id'])) {
    $cart_user_id = filter_var(
        $_SESSION['user_id'],
        FILTER_VALIDATE_INT
    );

    if ($cart_user_id === false || $cart_user_id <= 0) {
        unset($_SESSION['user_id'], $_SESSION['user_name']);
    }
}

// Validate the customer session name if logged in.
if (
    isset($_SESSION['user_id']) &&
    (
        !isset($_SESSION['user_name']) ||
        !is_string($_SESSION['user_name'])
    )
) {
    error_log("AAAS MARKET: Invalid customer name in cart session.");

    http_response_code(400);
    exit("Unable to load your shopping cart. Please log in again.");
}

// Initialize cart safely.
if (!isset($_SESSION['cart']) || !is_array($_SESSION['cart'])) {
    $_SESSION['cart'] = [];
}

// Prepare cart data.
$cart = [];
$cart_items = [];
$cart_item_count = 0;
$total = 0.00;

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

try {

    // Validate every cart entry before using it.
    foreach ($_SESSION['cart'] as $product_id => $quantity) {

        // Validate product ID.
        if (
            !is_int($product_id) &&
            !(
                is_string($product_id) &&
                preg_match('/\A[1-9][0-9]*\z/', $product_id)
            )
        ) {
            error_log("AAAS MARKET: Invalid product ID removed from cart.");
            continue;
        }

        $validated_product_id = filter_var(
            $product_id,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1]]
        );

        if ($validated_product_id === false) {
            error_log("AAAS MARKET: Invalid product ID removed from cart.");
            continue;
        }

        // Validate quantity.
        if (
            !is_int($quantity) &&
            !(
                is_string($quantity) &&
                preg_match('/\A[1-9][0-9]*\z/', $quantity)
            )
        ) {
            error_log("AAAS MARKET: Invalid quantity removed from cart.");
            continue;
        }

        $validated_quantity = filter_var(
            $quantity,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1]]
        );

        if ($validated_quantity === false) {
            error_log("AAAS MARKET: Invalid quantity removed from cart.");
            continue;
        }

        $cart[$validated_product_id] = $validated_quantity;
    }

    // Update the session with validated entries.
    $_SESSION['cart'] = $cart;

    // Load current product information.
    foreach ($cart as $product_id => $quantity) {

        $stmt = mysqli_prepare(
            $conn,
            "SELECT id, name, price, discount_percent, stock
             FROM products
             WHERE id = ?"
        );

        mysqli_stmt_bind_param(
            $stmt,
            "i",
            $product_id
        );

        mysqli_stmt_execute($stmt);

        $result = mysqli_stmt_get_result($stmt);

        if ($result === false) {
            mysqli_stmt_close($stmt);
            throw new RuntimeException("Unable to retrieve cart product.");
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

        $price = round((float)$product['price'], 2);
        $discount = (float)$product['discount_percent'];

        // Calculate discounted unit price.
        $discounted_price = round(
            $price - ($price * $discount / 100),
            2
        );

        // Calculate subtotal.
        $subtotal = round(
            $discounted_price * $quantity,
            2
        );

        // Store prepared display information.
        $cart_items[] = [
            'id' => $product_id,
            'name' => $product['name'],
            'price' => $price,
            'discount' => $discount,
            'discounted_price' => $discounted_price,
            'quantity' => $quantity,
            'stock' => $stock,
            'subtotal' => $subtotal
        ];

        $total += $subtotal;
        $cart_item_count += $quantity;
    }

    // Round the final cart total.
    $total = round($total, 2);

} catch (Throwable $e) {

    error_log(
        "AAAS MARKET: Cart loading error: " .
        $e->getMessage()
    );

    http_response_code(500);

    exit(
        "Unable to load your shopping cart. Please try again later."
    );
}

// Refresh cart after removing products that no longer exist.
$cart = $_SESSION['cart'];

?>


<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Shopping Cart | AAAS MARKET</title>

    <link rel="stylesheet" href="css/style.css">

    <link rel="stylesheet"
          href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css">

</head>

<body>

<!-- Navigation Header -->
<header class="main-header">

    <div class="header-container">

        <a href="index.php" class="logo">
            <i class="fa-solid fa-store"></i> AAAS MARKET
        </a>

        <nav class="main-nav">

            <a href="index.php">
                <i class="fa-solid fa-house"></i> Home
            </a>

            <a href="cart.php" class="active cart-nav-link">

                <i class="fa-solid fa-cart-shopping"></i> Cart

                <span class="cart-count">
                    <?php echo (int)$cart_item_count; ?>
                </span>

            </a>

            <?php if (isset($_SESSION['user_id'])) { ?>

                <span class="welcome-user">

                    <i class="fa-solid fa-user"></i>

                    Welcome, <?php echo cartEscape($_SESSION['user_name']); ?>

                </span>

                <a href="my_orders.php">
                    <i class="fa-solid fa-box"></i> My Orders
                </a>

                <form action="logout.php" method="POST" style="display: inline;">

                    <input
                        type="hidden"
                        name="csrf_token"
                        value="<?php echo cartEscape($_SESSION['csrf_token']); ?>"
                    >

                    <button type="submit" class="nav-button">

                        <i class="fa-solid fa-right-from-bracket"></i> Logout

                    </button>

                </form>

            <?php } else { ?>

                <a href="login.php">
                    <i class="fa-solid fa-right-to-bracket"></i> Login
                </a>

                <a href="register.php" class="nav-button">
                    <i class="fa-solid fa-user-plus"></i> Register
                </a>

            <?php } ?>

        </nav>

    </div>

</header>


<!-- Shopping Cart Section -->
<section class="cart-page">

    <div class="cart-page-heading">

        <h1>

            <i class="fa-solid fa-cart-shopping"></i>

            My Shopping Cart

        </h1>

        <p>
            Review your products before completing your purchase.
        </p>

    </div>


    <?php if (empty($cart_items)) { ?>

        <div class="cart-empty">

            <i class="fa-solid fa-basket-shopping"></i>

            <h2>Your Shopping Cart is Empty</h2>

            <p>
                You haven't added any products to your cart yet.
            </p>

            <a href="index.php" class="shop-btn">

                <i class="fa-solid fa-arrow-left"></i>

                Start Shopping

            </a>

        </div>

    <?php } else { ?>

        <div class="cart-content">

            <div class="cart-table-wrapper">

                <table class="cart-table">

                    <thead>

                        <tr>

                            <th>Product</th>
                            <th>Price</th>
                            <th>Quantity</th>
                            <th>Subtotal</th>

                        </tr>

                    </thead>

                    <tbody>

                        <?php foreach ($cart_items as $item) { ?>

                            <tr>

                                <td class="cart-product-name">

                                    <i class="fa-solid fa-box"></i>

                                    <?php echo cartEscape($item['name']); ?>

                                </td>

                                <td>

                                    <?php if ($item['discount'] > 0) { ?>

                                        <span class="original-price">

                                            $<?php echo number_format($item['price'], 2); ?>

                                        </span>

                                        <br>

                                        <strong class="discounted-price">

                                            $<?php echo number_format($item['discounted_price'], 2); ?>

                                        </strong>

                                    <?php } else { ?>

                                        $<?php echo number_format($item['price'], 2); ?>

                                    <?php } ?>

                                </td>

                                <td>

                                    <form
                                        action="update_cart.php"
                                        method="POST"
                                        class="cart-quantity-form"
                                    >

                                        <input
                                            type="hidden"
                                            name="csrf_token"
                                            value="<?php echo cartEscape($_SESSION['csrf_token']); ?>"
                                        >

                                        <input
                                            type="hidden"
                                            name="product_id"
                                            value="<?php echo (int)$item['id']; ?>"
                                        >

                                        <input
                                            type="number"
                                            name="quantity"
                                            value="<?php echo (int)$item['quantity']; ?>"
                                            min="0"
                                            max="<?php echo (int)$item['stock']; ?>"
                                            required
                                        >

                                        <button
                                            type="submit"
                                            class="cart-update-btn"
                                        >

                                            Update

                                        </button>

                                    </form>

                                    <?php if ($item['quantity'] > $item['stock']) { ?>

                                        <small>
                                            Only <?php echo (int)$item['stock']; ?>
                                            currently available. Please update your quantity.
                                        </small>

                                    <?php } ?>

                                    <form
                                        action="remove_from_cart.php"
                                        method="POST"
                                        style="display: inline;"
                                    >

                                        <input
                                            type="hidden"
                                            name="csrf_token"
                                            value="<?php echo cartEscape($_SESSION['csrf_token']); ?>"
                                        >

                                        <input
                                            type="hidden"
                                            name="product_id"
                                            value="<?php echo (int)$item['id']; ?>"
                                        >

                                        <button
                                            type="submit"
                                            class="cart-remove-btn"
                                            onclick="return confirm('Remove this product from your cart?');"
                                        >

                                            <i class="fa-solid fa-trash"></i>

                                            Remove

                                        </button>

                                    </form>

                                </td>

                                <td class="cart-subtotal">

                                    $<?php echo number_format($item['subtotal'], 2); ?>

                                </td>

                            </tr>

                        <?php } ?>

                    </tbody>

                </table>

            </div>


            <!-- Cart Summary -->
            <div class="cart-summary">

                <h2>Order Summary</h2>

                <div class="cart-summary-row">

                    <span>Total Items</span>

                    <strong>
                        <?php echo (int)$cart_item_count; ?>
                    </strong>

                </div>

                <div class="cart-summary-row cart-grand-total">

                    <span>Grand Total</span>

                    <strong>
                        $<?php echo number_format($total, 2); ?>
                    </strong>

                </div>

                <a href="checkout.php" class="cart-checkout-btn">

                    Proceed to Checkout

                    <i class="fa-solid fa-arrow-right"></i>

                </a>

                <a href="index.php" class="cart-continue-btn">

                    <i class="fa-solid fa-arrow-left"></i>

                    Continue Shopping

                </a>

            </div>

        </div>

    <?php } ?>

</section>

</body>
</html>
