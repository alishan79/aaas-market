
<?php
session_start();

// Require a valid customer login.
if (
    !isset($_SESSION['user_id']) ||
    filter_var(
        $_SESSION['user_id'],
        FILTER_VALIDATE_INT
    ) === false ||
    (int)$_SESSION['user_id'] <= 0
) {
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

// Validate the requested order ID.
$order_id = filter_var(
    $_GET['id'] ?? null,
    FILTER_VALIDATE_INT
);

if ($order_id === false || $order_id === null || $order_id <= 0) {
    http_response_code(404);
    exit("Order not found.");
}

$user_id = (int)$_SESSION['user_id'];

// Retrieve order belonging to logged-in customer
$stmt = mysqli_prepare(
    $conn,
    "SELECT id, total_amount, shipping_address, status, created_at
     FROM orders
     WHERE id = ? AND user_id = ?"
);

mysqli_stmt_bind_param($stmt, "ii", $order_id, $user_id);
mysqli_stmt_execute($stmt);

$result = mysqli_stmt_get_result($stmt);
$order = mysqli_fetch_assoc($result);

mysqli_stmt_close($stmt);

if (!$order) {
    http_response_code(404);
    die("Order not found or you do not have permission to view it.");
}

// Retrieve products in this order
$stmt = mysqli_prepare(
    $conn,
    "SELECT products.name, order_items.quantity,
            order_items.price
     FROM order_items
     INNER JOIN products
     ON order_items.product_id = products.id
     WHERE order_items.order_id = ?"
);

mysqli_stmt_bind_param($stmt, "i", $order_id);
mysqli_stmt_execute($stmt);

$items_result = mysqli_stmt_get_result($stmt);

// Prepare status styling
$status = strtolower(trim($order['status']));

$statusClass = 'status-default';

if ($status == 'pending') {
    $statusClass = 'status-pending';
} elseif ($status == 'processing') {
    $statusClass = 'status-processing';
} elseif ($status == 'shipped') {
    $statusClass = 'status-shipped';
} elseif ($status == 'delivered') {
    $statusClass = 'status-delivered';
} elseif ($status == 'cancelled') {
    $statusClass = 'status-cancelled';
}
?>

<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Order Details - AAAS MARKET</title>

    <link rel="stylesheet" href="css/style.css">

    <link rel="stylesheet"
          href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css">
</head>

<body>

<!-- Navigation -->
<header class="main-header">
    <div class="header-container">

        <a href="index.php" class="logo">
            <i class="fa-solid fa-bag-shopping"></i>
            AAAS <span>MARKET</span>
        </a>

        <nav class="main-nav">

            <a href="index.php">
                <i class="fa-solid fa-house"></i> Home
            </a>

            <a href="cart.php">
                <i class="fa-solid fa-cart-shopping"></i> Cart
            </a>

            <a href="my_orders.php" class="active">
                <i class="fa-solid fa-box"></i> My Orders
            </a>

            <span class="welcome-user">
                Welcome, <?php echo htmlspecialchars(
                    (string)$_SESSION['user_name'],
                    ENT_QUOTES | ENT_SUBSTITUTE,
                    'UTF-8'
                ); ?>
            </span>

            <form action="logout.php" method="POST" style="display: inline;">
                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?php echo htmlspecialchars(
                        $_SESSION['csrf_token'],
                        ENT_QUOTES | ENT_SUBSTITUTE,
                        'UTF-8'
                    ); ?>"
                >

                <button
                    type="submit"
                    style="background: none; border: none; color: inherit; font: inherit; cursor: pointer; padding: 0;"
                >
                    <i class="fa-solid fa-right-from-bracket"></i> Logout
                </button>
            </form>

        </nav>

    </div>
</header>

<!-- Order Details -->
<main class="order-details-page">

    <div class="order-details-heading">

        <div>
            <h1>Order Details</h1>
            <p>Review your purchase and delivery information.</p>
        </div>

        <div class="order-details-icon">
            <i class="fa-solid fa-receipt"></i>
        </div>

    </div>

    <!-- Order Information -->
    <div class="order-info-card">

        <div class="order-info-item">
            <span>Order Number</span>
            <strong>#<?php echo (int)$order['id']; ?></strong>
        </div>

        <div class="order-info-item">
            <span>Order Date</span>
            <strong>
                <?php echo htmlspecialchars($order['created_at']); ?>
            </strong>
        </div>

        <div class="order-info-item">
            <span>Order Status</span>
            <strong>
                <span class="order-status <?php echo $statusClass; ?>">
                    <?php echo htmlspecialchars($order['status']); ?>
                </span>
            </strong>
        </div>

    </div>

    <!-- Shipping Address -->
    <div class="order-section-card">

        <h2>
            <i class="fa-solid fa-location-dot"></i>
            Shipping Address
        </h2>

        <div class="shipping-address-box">
            <?php echo nl2br(htmlspecialchars($order['shipping_address'])); ?>
        </div>

    </div>

    <!-- Purchased Products -->
    <div class="order-section-card">

        <h2>
            <i class="fa-solid fa-box-open"></i>
            Purchased Products
        </h2>

        <div class="order-items-wrapper">

            <table class="order-items-table">

                <thead>
                    <tr>
                        <th>Product</th>
                        <th>Quantity</th>
                        <th>Unit Price</th>
                        <th>Subtotal</th>
                    </tr>
                </thead>

                <tbody>

                    <?php while ($item = mysqli_fetch_assoc($items_result)) { ?>

                        <tr>

                            <td class="purchased-product">
                                <?php echo htmlspecialchars($item['name']); ?>
                            </td>

                            <td>
                                <?php echo (int)$item['quantity']; ?>
                            </td>

                            <td>
                                $<?php echo number_format(
                                    (float)$item['price'], 2
                                ); ?>
                            </td>

                            <td class="purchased-subtotal">
                                $<?php echo number_format(
                                    (float)$item['price'] * (int)$item['quantity'],
                                    2
                                ); ?>
                            </td>

                        </tr>

                    <?php } ?>

                </tbody>

            </table>

        </div>

        <!-- Final Total -->
        <div class="order-final-total">

            <span>Total Amount</span>

            <strong>
                $<?php echo number_format(
                    (float)$order['total_amount'], 2
                ); ?>
            </strong>

        </div>

    </div>

    <a href="my_orders.php" class="back-orders-btn">
        <i class="fa-solid fa-arrow-left"></i>
        Back to My Orders
    </a>

</main>

</body>
</html>

<?php
mysqli_stmt_close($stmt);
?>

