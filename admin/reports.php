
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
        error_log("AAAS MARKET reports CSRF generation error: " . $e->getMessage());
        http_response_code(500);
        exit("Unable to load the report page. Please try again later.");
    }
}

// Safely retrieve the admin username.
$admin_username = $_SESSION['admin_username'] ?? 'Admin';

if (!is_string($admin_username) || trim($admin_username) === '') {
    $admin_username = 'Admin';
}

// Escape output safely.
function reportEscape($value) {
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}


require_once "../config.php";

// Enable strict MySQLi error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

// Retrieve GET parameters safely.
$date_from = '';
$date_to = '';
$selected_status = '';
$error = '';

if (isset($_GET['date_from'])) {
    if (!is_string($_GET['date_from'])) {
        $error = "Invalid start date.";
    } else {
        $date_from = trim($_GET['date_from']);
    }
}

if (isset($_GET['date_to'])) {
    if (!is_string($_GET['date_to'])) {
        $error = "Invalid end date.";
    } else {
        $date_to = trim($_GET['date_to']);
    }
}

if (isset($_GET['status'])) {
    if (!is_string($_GET['status'])) {
        $error = "Invalid order status.";
    } else {
        $selected_status = trim($_GET['status']);
    }
}

// Validate date format.
function validReportDate($date) {

    if ($date === '') {
        return true;
    }

    if (strlen($date) !== 10) {
        return false;
    }

    $d = DateTime::createFromFormat('!Y-m-d', $date);
    $date_errors = DateTime::getLastErrors();

    return (
        $d !== false &&
        (
            $date_errors === false ||
            (
                $date_errors['warning_count'] === 0 &&
                $date_errors['error_count'] === 0
            )
        ) &&
        $d->format('Y-m-d') === $date
    );
}

if ($error === '') {

    if (!validReportDate($date_from) || !validReportDate($date_to)) {
        $error = "Please select valid dates.";
    }
}

if (
    $error === '' &&
    $date_from !== '' &&
    $date_to !== '' &&
    $date_from > $date_to
) {
    $error = "Start date cannot be later than end date.";
}

// Initialize report data.
$statuses = [];
$orders = [];
$total_orders = 0;
$total_sales = 0;
$cancelled_orders = 0;

$status_query = null;
$stmt = null;
$result = null;
$item_stmt = null;
$item_result = null;

$database_error = false;

try {

    // Retrieve available order statuses.
    $status_query = mysqli_query(
        $conn,
        "SELECT DISTINCT status FROM orders ORDER BY status"
    );

    while ($row = mysqli_fetch_assoc($status_query)) {

        if (isset($row['status']) && is_string($row['status'])) {
            $statuses[] = $row['status'];
        }
    }

    mysqli_free_result($status_query);
    $status_query = null;

    // Validate selected status.
    if (
        $error === '' &&
        $selected_status !== '' &&
        !in_array($selected_status, $statuses, true)
    ) {
        $error = "Invalid order status selected.";
    }

    // Retrieve filtered orders.
    if ($error === '') {

        $query = "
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
            WHERE
                (? = '' OR orders.created_at >= ?)
                AND
                (? = '' OR orders.created_at < DATE_ADD(?, INTERVAL 1 DAY))
                AND
                (? = '' OR orders.status = ?)
            ORDER BY orders.created_at DESC
        ";

        $stmt = mysqli_prepare($conn, $query);

        mysqli_stmt_bind_param(
            $stmt,
            "ssssss",
            $date_from,
            $date_from,
            $date_to,
            $date_to,
            $selected_status,
            $selected_status
        );

        mysqli_stmt_execute($stmt);

        $result = mysqli_stmt_get_result($stmt);

        if (!$result instanceof mysqli_result) {
            throw new RuntimeException("Unable to retrieve report results.");
        }

        while ($order = mysqli_fetch_assoc($result)) {
            $orders[] = $order;
        }

        mysqli_free_result($result);
        $result = null;

        mysqli_stmt_close($stmt);
        $stmt = null;
    }

    // Calculate report totals.
    $total_orders = count($orders);

    foreach ($orders as $order) {

        if (strtolower((string)$order['status']) === 'cancelled') {
            $cancelled_orders++;
        } else {
            $total_sales += (float)$order['total_amount'];
        }
    }

    // Retrieve products for each order.
    if ($total_orders > 0) {

        $item_stmt = mysqli_prepare(
            $conn,
            "SELECT
                products.name,
                order_items.quantity,
                order_items.price
             FROM order_items
             INNER JOIN products
                ON order_items.product_id = products.id
             WHERE order_items.order_id = ?
             ORDER BY order_items.id"
        );

        $item_order_id = 0;

        mysqli_stmt_bind_param(
            $item_stmt,
            "i",
            $item_order_id
        );

        foreach ($orders as $index => $order) {

            $item_order_id = (int)$order['id'];

            mysqli_stmt_execute($item_stmt);

            $item_result = mysqli_stmt_get_result($item_stmt);

            if (!$item_result instanceof mysqli_result) {
                throw new RuntimeException("Unable to retrieve report products.");
            }

            $orders[$index]['items'] = [];

            while ($item = mysqli_fetch_assoc($item_result)) {
                $orders[$index]['items'][] = $item;
            }

            mysqli_free_result($item_result);
            $item_result = null;
        }

        mysqli_stmt_close($item_stmt);
        $item_stmt = null;
    }

} catch (Throwable $e) {

    error_log(
        "AAAS MARKET reports database error: " .
        $e->getMessage()
    );

    $database_error = true;

    http_response_code(500);

} finally {

    // Free any remaining database results.
    if ($status_query instanceof mysqli_result) {
        mysqli_free_result($status_query);
    }

    if ($result instanceof mysqli_result) {
        mysqli_free_result($result);
    }

    if ($item_result instanceof mysqli_result) {
        mysqli_free_result($item_result);
    }

    // Close any remaining prepared statements.
    if ($stmt instanceof mysqli_stmt) {
        mysqli_stmt_close($stmt);
    }

    if ($item_stmt instanceof mysqli_stmt) {
        mysqli_stmt_close($item_stmt);
    }
}

// Display a generic database error.
if ($database_error) {
    exit("Unable to generate the report. Please try again later.");
}

?>



<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Orders & Sales Report - AAAS MARKET</title>

    <link rel="stylesheet" href="../css/style.css">

    <link rel="stylesheet"
          href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css">

    <style>
        .report-container {
            max-width: 1200px;
            margin: 35px auto;
            padding: 0 20px;
        }

        .report-filters,
        .report-summary,
        .report-order {
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            padding: 22px;
            margin-bottom: 22px;
        }

        .report-filters h3,
        .report-order h3 {
            color: #172554;
            margin-bottom: 18px;
        }

        .filter-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 18px;
        }

        .filter-field label {
            display: block;
            margin-bottom: 8px;
            font-weight: 600;
            color: #334155;
        }

        .filter-field input,
        .filter-field select {
            width: 100%;
            padding: 11px;
            border: 1px solid #cbd5e1;
            border-radius: 7px;
        }

        .report-actions {
            display: flex;
            gap: 12px;
            margin-top: 20px;
            flex-wrap: wrap;
        }

        .report-btn {
            display: inline-block;
            padding: 11px 20px;
            border: none;
            border-radius: 7px;
            background: #172554;
            color: white;
            text-decoration: none;
            cursor: pointer;
            font-weight: 600;
        }

        .report-btn.print {
            background: #f97316;
        }

        .report-summary {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 18px;
        }

        .report-stat {
            padding: 18px;
            background: #f8fafc;
            border-radius: 9px;
        }

        .report-stat p {
            color: #64748b;
            margin-bottom: 8px;
        }

        .report-stat h2 {
            color: #172554;
            font-size: 25px;
        }

        .report-order-header {
            display: flex;
            justify-content: space-between;
            gap: 15px;
            flex-wrap: wrap;
            margin-bottom: 18px;
        }

        .report-order-header h3 {
            margin: 0;
        }

        .report-details {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 12px;
            margin-bottom: 18px;
            color: #475569;
        }

        .report-table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 12px;
        }

        .report-table th,
        .report-table td {
            padding: 11px;
            border: 1px solid #e2e8f0;
            text-align: left;
        }

        .report-table th {
            background: #f1f5f9;
            color: #172554;
        }

        .report-status {
            display: inline-block;
            padding: 5px 10px;
            background: #e2e8f0;
            border-radius: 20px;
            font-size: 13px;
        }

        .report-empty {
            padding: 35px;
            text-align: center;
            color: #64748b;
        }

        .report-error {
            padding: 15px;
            background: #fee2e2;
            color: #991b1b;
            border-radius: 8px;
            margin-bottom: 20px;
        }

        .report-footer {
            text-align: center;
            color: #64748b;
            padding: 20px;
        }

        @media (max-width: 700px) {
            .filter-grid,
            .report-summary,
            .report-details {
                grid-template-columns: 1fr;
            }

            .report-order {
                overflow-x: auto;
            }
        }

        @media print {
            .no-print {
                display: none !important;
            }

            body {
                background: white !important;
            }

            .report-container {
                max-width: 100%;
                margin: 0;
                padding: 0;
            }

            .report-filters,
            .report-summary,
            .report-order {
                box-shadow: none;
                break-inside: avoid;
            }

            .report-order {
                border: 1px solid #cbd5e1;
            }

            .report-table th {
                background: #e2e8f0 !important;
                print-color-adjust: exact;
                -webkit-print-color-adjust: exact;
            }
        }
    </style>
</head>

<body class="admin-body">


<header class="admin-header no-print">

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

            <a href="orders.php">

                <i class="fa-solid fa-clipboard-list"></i>
                Orders

            </a>

            <a href="reports.php" class="active">

                <i class="fa-solid fa-chart-line"></i>
                Reports

            </a>

            <span class="admin-welcome">

                <i class="fa-solid fa-user-shield"></i>

                Welcome, <?php echo reportEscape($admin_username); ?>

            </span>

            <form action="logout.php" method="POST" style="display: inline;">

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?php echo reportEscape($_SESSION['csrf_token']); ?>"
                >

                <button type="submit" class="admin-logout">

                    <i class="fa-solid fa-right-from-bracket"></i>
                    Logout

                </button>

            </form>

        </nav>

    </div>

</header>


<main class="report-container">

    <div class="admin-dashboard-heading">
        <div>
            <h1>Orders & Sales Report</h1>
            <p>Review customer orders and store sales performance.</p>
        </div>
    </div>

    <section class="report-filters no-print">

        <h3>
            <i class="fas fa-filter"></i>
            Filter Report
        </h3>

        <?php if ($error !== '') { ?>

            <div class="report-error">
                <?php echo reportEscape($error); ?>
            </div>

        <?php } ?>

        <form method="GET" action="reports.php">

            <div class="filter-grid">

                <div class="filter-field">
                    <label for="date_from">Start Date</label>

                    <input
                        type="date"
                        id="date_from"
                        name="date_from"
                        value="<?php echo reportEscape($date_from); ?>"
                    >
                </div>

                <div class="filter-field">
                    <label for="date_to">End Date</label>

                    <input
                        type="date"
                        id="date_to"
                        name="date_to"
                        value="<?php echo reportEscape($date_to); ?>"
                    >
                </div>

                <div class="filter-field">
                    <label for="status">Order Status</label>

                    <select id="status" name="status">

                        <option value="">All Statuses</option>

                        <?php foreach ($statuses as $status) { ?>

                            <option
                                value="<?php echo reportEscape($status); ?>"
                                <?php if ($selected_status === $status) echo 'selected'; ?>
                            >
                                <?php echo reportEscape($status); ?>
                            </option>

                        <?php } ?>

                    </select>
                </div>

            </div>

            <div class="report-actions">

                <button type="submit" class="report-btn">
                    <i class="fas fa-search"></i>
                    Apply Filters
                </button>

                <a href="reports.php" class="report-btn">
                    <i class="fas fa-rotate-left"></i>
                    Reset
                </a>

                <button
                    type="button"
                    class="report-btn print"
                    onclick="window.print()"
                >
                    <i class="fas fa-file-pdf"></i>
                    Print / Save as PDF
                </button>

            </div>

        </form>

    </section>

    <?php if ($error === '') { ?>

        <div class="report-summary">

            <div class="report-stat">
                <p>Total Orders</p>
                <h2><?php echo (int)$total_orders; ?></h2>
            </div>

            <div class="report-stat">
                <p>Total Order Value (excluding cancelled)</p>

                <h2>
                    $<?php echo number_format($total_sales, 2); ?>
                </h2>
            </div>

            <div class="report-stat">
                <p>Cancelled Orders</p>
                <h2><?php echo (int)$cancelled_orders; ?></h2>
            </div>

        </div>

        <div class="report-footer">
            <strong>AAAS MARKET</strong> — Orders & Sales Report
            <br>
            Generated: <?php echo date("F d, Y h:i A"); ?>
        </div>

        <?php if ($total_orders > 0) { ?>

            <?php foreach ($orders as $order) { ?>

                <section class="report-order">

                    <div class="report-order-header">

                        <h3>
                            Order #<?php echo (int)$order['id']; ?>
                        </h3>

                        <span class="report-status">
                            <?php echo reportEscape($order['status']); ?>
                        </span>

                    </div>

                    <div class="report-details">

                        <div>
                            <strong>Customer:</strong>
                            <?php echo reportEscape($order['customer_name']); ?>
                            <br>

                            <strong>Email:</strong>
                            <?php echo reportEscape($order['customer_email']); ?>
                            <br>

                            <strong>Order Date:</strong>
                            <?php echo reportEscape($order['created_at']); ?>
                        </div>

                        <div>
                            <strong>Shipping Address:</strong>
                            <br>

                            <?php echo nl2br(reportEscape($order['shipping_address'])); ?>
                        </div>

                    </div>

                    <table class="report-table">

                        <thead>
                            <tr>
                                <th>Product</th>
                                <th>Quantity</th>
                                <th>Unit Price</th>
                                <th>Subtotal</th>
                            </tr>
                        </thead>

                        <tbody>

                            <?php if (count($order['items']) > 0) { ?>

                                <?php foreach ($order['items'] as $item) { ?>

                                    <tr>
                                        <td>
                                            <?php echo reportEscape($item['name']); ?>
                                        </td>

                                        <td>
                                            <?php echo (int)$item['quantity']; ?>
                                        </td>

                                        <td>
                                            $<?php echo number_format((float)$item['price'], 2); ?>
                                        </td>

                                        <td>
                                            $<?php echo number_format(
                                                (float)$item['price'] * (int)$item['quantity'],
                                                2
                                            ); ?>
                                        </td>
                                    </tr>

                                <?php } ?>

                            <?php } else { ?>

                                <tr>
                                    <td colspan="4">No product details available.</td>
                                </tr>

                            <?php } ?>

                        </tbody>

                    </table>

                    <h3 style="text-align:right; margin-top:18px;">
                        Order Total:
                        $<?php echo number_format((float)$order['total_amount'], 2); ?>
                    </h3>

                </section>

            <?php } ?>

        <?php } else { ?>

            <div class="report-empty">
                <i class="fas fa-inbox fa-2x"></i>
                <h3>No orders found</h3>
                <p>Try changing your report filters.</p>
            </div>

        <?php } ?>

    <?php } ?>

</main>

</body>
</html>
