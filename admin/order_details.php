
<?php
session_start();

// Protect the admin page.
$admin_id = filter_var(
    $_SESSION['admin_id'] ?? null,
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

if ($admin_id === false || $admin_id === null) {
    header("Location: login.php");
    exit();
}

// Validate or generate the CSRF token.
if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token'])
) {
    try {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    } catch (Throwable $e) {
        error_log(
            "AAAS MARKET order details CSRF error: " .
            $e->getMessage()
        );

        http_response_code(500);
        exit("Unable to load the page. Please try again later.");
    }
}

// HTML output escaping helper.
function escapeOutput($value)
{
    return htmlspecialchars(
        (string)$value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

// Safely retrieve administrator username.
$admin_username = $_SESSION['admin_username'] ?? 'Admin';

if (!is_string($admin_username) || trim($admin_username) === '') {
    $admin_username = 'Admin';
}

require_once "../config.php";

// Enable strict MySQLi error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

// Validate order ID.
$order_id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);

if ($order_id === false || $order_id === null || $order_id <= 0) {
    http_response_code(400);
    exit("Invalid order ID.");
}


// Initialize database results.
$order = null;
$items = [];

$stmt = null;
$result = null;
$items_result = null;
$database_error = false;

// Retrieve order and customer information.
try {

    $stmt = mysqli_prepare($conn, "
        SELECT
            orders.id,
            orders.total_amount,
            orders.shipping_address,
            orders.status,
            orders.created_at,
            users.name AS customer_name,
            users.email AS customer_email
        FROM orders
        INNER JOIN users
            ON orders.user_id = users.id
        WHERE orders.id = ?
    ");

    mysqli_stmt_bind_param($stmt, "i", $order_id);

    mysqli_stmt_execute($stmt);

    $result = mysqli_stmt_get_result($stmt);

    if (!$result instanceof mysqli_result) {
        throw new RuntimeException("Unable to retrieve order information.");
    }

    $order = mysqli_fetch_assoc($result);

    mysqli_free_result($result);
    $result = null;

    mysqli_stmt_close($stmt);
    $stmt = null;

    // Retrieve products only if the order exists.
    if ($order !== null) {

        $stmt = mysqli_prepare($conn, "
            SELECT
                order_items.quantity,
                order_items.price,
                products.name AS product_name
            FROM order_items
            INNER JOIN products
                ON order_items.product_id = products.id
            WHERE order_items.order_id = ?
            ORDER BY order_items.id
        ");

        mysqli_stmt_bind_param($stmt, "i", $order_id);

        mysqli_stmt_execute($stmt);

        $items_result = mysqli_stmt_get_result($stmt);

        if (!$items_result instanceof mysqli_result) {
            throw new RuntimeException("Unable to retrieve ordered products.");
        }

        while ($item = mysqli_fetch_assoc($items_result)) {
            $items[] = $item;
        }

        mysqli_free_result($items_result);
        $items_result = null;

        mysqli_stmt_close($stmt);
        $stmt = null;
    }

} catch (Throwable $e) {

    error_log(
        "AAAS MARKET admin order details database error: " .
        $e->getMessage()
    );

    $database_error = true;
    http_response_code(500);

} finally {

    // Free any remaining database results.
    if ($result instanceof mysqli_result) {
        mysqli_free_result($result);
    }

    if ($items_result instanceof mysqli_result) {
        mysqli_free_result($items_result);
    }

    // Always close any remaining prepared statement.
    if ($stmt instanceof mysqli_stmt) {
        mysqli_stmt_close($stmt);
    }
}

// Display a generic database error.
if ($database_error) {
    exit("Unable to retrieve order information. Please try again later.");
}

// Check whether the requested order exists.
if ($order === null) {
    http_response_code(404);
    exit("Order not found.");
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Order Details - AAAS MARKET Admin</title>

    <link rel="stylesheet" href="../css/style.css">

    <link rel="stylesheet"
          href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css">

</head>

<body class="admin-dashboard-body">

<header class="admin-header">

    <div class="admin-header-container">

        <a href="dashboard.php" class="admin-logo">

            <i class="fa-solid fa-store"></i>
            AAAS MARKET
            <span>ADMIN</span>

        </a>

        <nav class="admin-nav">

            <a href="dashboard.php">

                <i class="fa-solid fa-gauge-high"></i>
                Dashboard

            </a>

            <a href="products.php">

                <i class="fa-solid fa-box"></i>
                Products

            </a>

            <a href="orders.php" class="active">

                <i class="fa-solid fa-clipboard-list"></i>
                Orders

            </a>

            <span class="admin-welcome">

                <i class="fa-solid fa-user-shield"></i>

                Welcome, <?php echo escapeOutput($admin_username); ?>

            </span>

            <form action="logout.php" method="POST" style="display: inline;">

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?php echo escapeOutput($_SESSION['csrf_token']); ?>"
                >

                <button type="submit" class="admin-logout">

                    <i class="fa-solid fa-right-from-bracket"></i>
                    Logout

                </button>

            </form>

        </nav>

    </div>

</header>

<main class="admin-main">

    <div class="admin-dashboard-heading">

        <div>

            <h1>Order Details #<?php echo (int)$order_id; ?></h1>

            <p>Review customer information and purchased products.</p>

        </div>

        <a href="orders.php" class="admin-back-products-btn">

            <i class="fa-solid fa-arrow-left"></i>
            Back to Orders

        </a>

    </div>

    <div class="admin-order-details-grid">

        <!-- Customer Information -->
        <section class="admin-detail-card">

            <div class="admin-detail-card-heading">

                <i class="fa-solid fa-user"></i>
                Customer Information

            </div>

            <div class="admin-detail-card-content">

                <div class="admin-detail-row">

                    <span>Customer Name</span>

                    <strong>
                        <?php echo escapeOutput($order['customer_name']); ?>
                    </strong>

                </div>

                <div class="admin-detail-row">

                    <span>Email Address</span>

                    <strong>
                        <?php echo escapeOutput($order['customer_email']); ?>
                    </strong>

                </div>

                <div class="admin-detail-row">

                    <span>Shipping Address</span>

                    <strong>
                        <?php echo nl2br(escapeOutput($order['shipping_address'])); ?>
                    </strong>

                </div>

            </div>

        </section>

        <!-- Order Information -->
        <section class="admin-detail-card">

            <div class="admin-detail-card-heading">

                <i class="fa-solid fa-receipt"></i>
                Order Information

            </div>

            <div class="admin-detail-card-content">

                <div class="admin-detail-row">

                    <span>Order Number</span>

                    <strong>
                        #<?php echo (int)$order_id; ?>
                    </strong>

                </div>

                <div class="admin-detail-row">

                    <span>Order Date</span>

                    <strong>
                        <?php echo escapeOutput($order['created_at']); ?>
                    </strong>

                </div>

                <div class="admin-detail-row">

                    <span>Order Status</span>

                    <strong class="admin-order-status">
                        <?php echo escapeOutput($order['status']); ?>
                    </strong>

                </div>

            </div>

        </section>

    </div>

    <!-- Products Ordered -->
    <section class="admin-detail-card admin-ordered-products">

        <div class="admin-detail-card-heading">

            <i class="fa-solid fa-shopping-bag"></i>
            Products Ordered

        </div>

        <div class="admin-orders-table-wrapper">

            <table class="admin-detail-products-table">

                <thead>

                    <tr>

                        <th>Product</th>
                        <th>Quantity</th>
                        <th>Unit Price</th>
                        <th>Subtotal</th>

                    </tr>

                </thead>

                <tbody>

                    <?php if (count($items) > 0) { ?>

                        <?php foreach ($items as $item) { ?>

                            <?php
                            $subtotal = (float)$item['quantity'] *
                                        (float)$item['price'];
                            ?>

                            <tr>

                                <td class="admin-customer-name">

                                    <?php echo escapeOutput($item['product_name']); ?>

                                </td>

                                <td>
                                    <?php echo (int)$item['quantity']; ?>
                                </td>

                                <td>

                                    $<?php echo number_format(
                                        (float)$item['price'],
                                        2
                                    ); ?>

                                </td>

                                <td class="admin-order-amount">

                                    $<?php echo number_format($subtotal, 2); ?>

                                </td>

                            </tr>

                        <?php } ?>

                    <?php } else { ?>

                        <tr>

                            <td colspan="4" class="admin-no-orders">

                                <i class="fa-solid fa-inbox"></i>

                                <p>No products found for this order.</p>

                            </td>

                        </tr>

                    <?php } ?>

                </tbody>

            </table>

        </div>

        <div class="admin-order-total">

            <span>Total Order Amount</span>

            <strong>

                $<?php echo number_format(
                    (float)$order['total_amount'],
                    2
                ); ?>

            </strong>

        </div>

    </section>

</main>

</body>

</html>
