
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

// Initialize dashboard statistics.
$product_count = 0;
$order_count = 0;
$user_count = 0;

$dashboard_error = false;

// Retrieve all dashboard statistics in one query.
try {

    $stmt = null;
    $result = null;

    try {

        $stmt = mysqli_prepare(
            $conn,
            "SELECT
                (SELECT COUNT(*) FROM products) AS total_products,
                (SELECT COUNT(*) FROM orders) AS total_orders,
                (SELECT COUNT(*) FROM users) AS total_customers"
        );

        mysqli_stmt_execute($stmt);

        $result = mysqli_stmt_get_result($stmt);

        if (!$result) {
            throw new RuntimeException(
                "Dashboard statistics could not be retrieved."
            );
        }

        $stats = mysqli_fetch_assoc($result);

        if (!$stats) {
            throw new RuntimeException(
                "Dashboard statistics could not be retrieved."
            );
        }

    } finally {

        if ($result instanceof mysqli_result) {
            mysqli_free_result($result);
        }

        if ($stmt instanceof mysqli_stmt) {
            mysqli_stmt_close($stmt);
        }

    }

    // Validate returned statistics.
    $product_count = filter_var(
        $stats['total_products'],
        FILTER_VALIDATE_INT
    );

    $order_count = filter_var(
        $stats['total_orders'],
        FILTER_VALIDATE_INT
    );

    $user_count = filter_var(
        $stats['total_customers'],
        FILTER_VALIDATE_INT
    );

    if (
        $product_count === false ||
        $order_count === false ||
        $user_count === false ||
        $product_count < 0 ||
        $order_count < 0 ||
        $user_count < 0
    ) {
        throw new RuntimeException(
            "Invalid dashboard statistics returned by database."
        );
    }

} catch (Throwable $e) {

    // Log a generic diagnostic message without exposing database details.
    error_log(
        "AAAS MARKET: Admin dashboard statistics retrieval failed."
    );

    $dashboard_error = true;

    $product_count = 0;
    $order_count = 0;
    $user_count = 0;

    http_response_code(500);
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Admin Dashboard - AAAS MARKET</title>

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

            <a href="dashboard.php" class="active">

                <i class="fa-solid fa-gauge-high"></i>
                Dashboard

            </a>

            <span class="admin-welcome">

                <i class="fa-solid fa-user-shield"></i>

                Welcome, <?php echo escapeOutput($admin_username); ?>

            </span>

            <a href="change_password.php">

                <i class="fa-solid fa-key"></i>
                Change Password

            </a>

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

<main class="admin-dashboard-container">

    <div class="admin-dashboard-heading">

        <div>

            <h1>Admin Dashboard</h1>

            <p>Welcome to your AAAS MARKET store management panel.</p>

        </div>

        <div class="admin-dashboard-date">

            <i class="fa-regular fa-calendar"></i>

            <?php echo escapeOutput(date("F d, Y")); ?>

        </div>

    </div>

    <?php if ($dashboard_error) { ?>

        <div class="form-message error-message">

            <i class="fa-solid fa-circle-exclamation"></i>

            Unable to load all dashboard statistics.
            Please try again later.

        </div>

    <?php } ?>

    <h2 class="admin-section-title">Store Overview</h2>

    <div class="admin-stats-grid">

        <div class="admin-stat-card">

            <div class="admin-stat-icon products-icon">

                <i class="fa-solid fa-box-open"></i>

            </div>

            <div class="admin-stat-info">

                <p>Total Products</p>

                <h3><?php echo (int)$product_count; ?></h3>

            </div>

        </div>

        <div class="admin-stat-card">

            <div class="admin-stat-icon orders-icon">

                <i class="fa-solid fa-cart-shopping"></i>

            </div>

            <div class="admin-stat-info">

                <p>Total Orders</p>

                <h3><?php echo (int)$order_count; ?></h3>

            </div>

        </div>

        <div class="admin-stat-card">

            <div class="admin-stat-icon customers-icon">

                <i class="fa-solid fa-users"></i>

            </div>

            <div class="admin-stat-info">

                <p>Total Customers</p>

                <h3><?php echo (int)$user_count; ?></h3>

            </div>

        </div>

    </div>

    <h2 class="admin-section-title">Management Options</h2>

    <div class="admin-management-grid">

        <a href="products.php" class="admin-management-card">

            <div class="admin-management-icon">

                <i class="fa-solid fa-boxes-stacked"></i>

            </div>

            <h3>Product Management</h3>

            <p>Manage products, prices, stock, and discounts.</p>

            <span class="admin-management-link">

                Manage Products

                <i class="fa-solid fa-arrow-right"></i>

            </span>

        </a>

        <a href="orders.php" class="admin-management-card">

            <div class="admin-management-icon">

                <i class="fa-solid fa-clipboard-list"></i>

            </div>

            <h3>Order Management</h3>

            <p>View and manage customer orders.</p>

            <span class="admin-management-link">

                Manage Orders

                <i class="fa-solid fa-arrow-right"></i>

            </span>

        </a>

        <a href="reports.php" class="admin-management-card">

            <div class="admin-management-icon">

                <i class="fa-solid fa-chart-line"></i>

            </div>

            <h3>Reports & Analytics</h3>

            <p>View sales reports, filter customer orders, and generate PDF reports.</p>

            <span class="admin-management-link">

                View Reports

                <i class="fa-solid fa-arrow-right"></i>

            </span>

        </a>

    </div>

</main>

</body>

</html>
