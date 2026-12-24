
<?php

session_start();

// Validate administrator session.
$admin_id = filter_var(
    $_SESSION['admin_id'] ?? null,
    FILTER_VALIDATE_INT
);

if ($admin_id === false || $admin_id === null || $admin_id <= 0) {
    header("Location: login.php");
    exit();
}

// Validate or generate CSRF token.
if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/\A[a-f0-9]{64}\z/', $_SESSION['csrf_token'])
) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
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

require_once "../config.php";

// Enable strict MySQLi error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

// Safely retrieve administrator username.
$admin_username = $_SESSION['admin_username'] ?? 'Admin';

if (!is_string($admin_username) || $admin_username === '') {
    $admin_username = 'Admin';
}


// Initialize order information.
$result = false;
$total_orders = 0;
$orders_error = false;
$stmt = null;

// Retrieve customer orders.
try {

    $stmt = mysqli_prepare(
        $conn,
        "SELECT orders.id,
                orders.total_amount,
                orders.shipping_address,
                orders.status,
                orders.created_at,
                users.name AS customer_name,
                users.email AS customer_email
         FROM orders
         INNER JOIN users ON orders.user_id = users.id
         ORDER BY orders.created_at DESC"
    );

    mysqli_stmt_execute($stmt);

    $result = mysqli_stmt_get_result($stmt);

    if (!$result instanceof mysqli_result) {
        throw new RuntimeException("Unable to retrieve customer orders.");
    }

    $total_orders = mysqli_num_rows($result);

} catch (Throwable $e) {

    error_log(
        "AAAS MARKET admin orders query error: " .
        $e->getMessage()
    );

    $orders_error = true;
    http_response_code(500);

    if ($result instanceof mysqli_result) {
        mysqli_free_result($result);
        $result = false;
    }

} finally {

    // Always close the prepared statement.
    if ($stmt instanceof mysqli_stmt) {
        mysqli_stmt_close($stmt);
    }
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Manage Orders - AAAS MARKET Admin</title>

    <link rel="stylesheet" href="../css/style.css">

    <link rel="stylesheet"
          href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css">

</head>

<body class="admin-dashboard-body admin-body">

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

            <h1>Manage Customer Orders</h1>

            <p>View customer orders and manage their order status.</p>

        </div>

    </div>

    <div class="admin-order-summary">

        <div class="admin-order-summary-icon">

            <i class="fa-solid fa-bag-shopping"></i>

        </div>

        <div>

            <span>Total Orders</span>

            <h2><?php echo (int)$total_orders; ?></h2>

        </div>

    </div>

    <div class="admin-orders-card">

        <div class="admin-orders-card-heading">

            <h3>

                <i class="fa-solid fa-clipboard-list"></i>
                Customer Orders

            </h3>

            <span><?php echo (int)$total_orders; ?> Orders</span>

        </div>

        <div class="admin-orders-table-wrapper">

            <table class="admin-orders-table">

                <thead>

                    <tr>

                        <th>Order ID</th>
                        <th>Customer</th>
                        <th>Email</th>
                        <th>Total Amount</th>
                        <th>Status</th>
                        <th>Order Date</th>
                        <th>Actions</th>
                        <th>Update Status</th>

                    </tr>

                </thead>

                <tbody>

                    <?php if ($orders_error) { ?>

                        <tr>

                            <td colspan="8" class="admin-no-orders">

                                <i class="fa-solid fa-circle-exclamation"></i>

                                <p>
                                    Unable to load customer orders.
                                    Please try again later.
                                </p>

                            </td>

                        </tr>

                    <?php } elseif ($total_orders > 0) { ?>

                        <?php while ($order = mysqli_fetch_assoc($result)) { ?>

                            <tr>

                                <td class="admin-order-id">

                                    #<?php echo (int)$order['id']; ?>

                                </td>

                                <td class="admin-customer-name">

                                    <?php echo escapeOutput($order['customer_name']); ?>

                                </td>

                                <td>

                                    <?php echo escapeOutput($order['customer_email']); ?>

                                </td>

                                <td class="admin-order-amount">

                                    $<?php echo number_format(
                                        (float)$order['total_amount'],
                                        2
                                    ); ?>

                                </td>

                                <td>

                                    <span class="admin-order-status">

                                        <?php echo escapeOutput($order['status']); ?>

                                    </span>

                                </td>

                                <td>

                                    <?php echo escapeOutput($order['created_at']); ?>

                                </td>

                                <td>

                                    <a
                                        class="admin-view-order-btn"
                                        href="order_details.php?id=<?php echo (int)$order['id']; ?>"
                                    >

                                        <i class="fa-solid fa-eye"></i>
                                        View Details

                                    </a>

                                </td>

                                <td>

                                    <form
                                        method="POST"
                                        action="update_order_status.php"
                                        class="admin-order-status-form"
                                    >

                                        <input
                                            type="hidden"
                                            name="order_id"
                                            value="<?php echo (int)$order['id']; ?>"
                                        >

                                        <input
                                            type="hidden"
                                            name="csrf_token"
                                            value="<?php echo escapeOutput($_SESSION['csrf_token']); ?>"
                                        >

                                        <select name="status" required>

                                            <option
                                                value="Pending"
                                                <?php if ($order['status'] === "Pending") echo "selected"; ?>
                                            >
                                                Pending
                                            </option>

                                            <option
                                                value="Processing"
                                                <?php if ($order['status'] === "Processing") echo "selected"; ?>
                                            >
                                                Processing
                                            </option>

                                            <option
                                                value="Shipped"
                                                <?php if ($order['status'] === "Shipped") echo "selected"; ?>
                                            >
                                                Shipped
                                            </option>

                                            <option
                                                value="Delivered"
                                                <?php if ($order['status'] === "Delivered") echo "selected"; ?>
                                            >
                                                Delivered
                                            </option>

                                            <option
                                                value="Cancelled"
                                                <?php if ($order['status'] === "Cancelled") echo "selected"; ?>
                                            >
                                                Cancelled
                                            </option>

                                        </select>

                                        <button type="submit">

                                            Update

                                        </button>

                                    </form>

                                </td>

                            </tr>

                        <?php } ?>

                    <?php } else { ?>

                        <tr>

                            <td colspan="8" class="admin-no-orders">

                                <i class="fa-solid fa-inbox"></i>

                                <p>No customer orders found.</p>

                            </td>

                        </tr>

                    <?php } ?>

                </tbody>

            </table>

        </div>

    </div>

</main>

</body>

</html>

<?php

// Free database resources.
if ($result instanceof mysqli_result) {
    mysqli_free_result($result);
}

?>
