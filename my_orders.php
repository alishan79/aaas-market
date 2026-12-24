
<?php
session_start();

// Require customer login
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

// Retrieve orders for the logged-in customer
$user_id = (int)$_SESSION['user_id'];

$stmt = mysqli_prepare(
    $conn,
    "SELECT id, total_amount, shipping_address, status, created_at
     FROM orders
     WHERE user_id = ?
     ORDER BY created_at DESC"
);

mysqli_stmt_bind_param($stmt, "i", $user_id);
mysqli_stmt_execute($stmt);

$result = mysqli_stmt_get_result($stmt);
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>My Orders - AAAS MARKET</title>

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

<!-- Orders Section -->
<main class="orders-page">

    <div class="orders-heading">
        <div>
            <h1>My Orders</h1>
            <p>Track and manage your shopping orders.</p>
        </div>

        <div class="orders-heading-icon">
            <i class="fa-solid fa-box-open"></i>
        </div>
    </div>

    <div class="orders-card">

        <?php if (mysqli_num_rows($result) > 0) { ?>

            <div class="orders-table-wrapper">

                <table class="orders-table">

                    <thead>
                        <tr>
                            <th>Order ID</th>
                            <th>Total Amount</th>
                            <th>Status</th>
                            <th>Order Date</th>
                            <th>Action</th>
                        </tr>
                    </thead>

                    <tbody>

                        <?php while ($order = mysqli_fetch_assoc($result)) { ?>

                            <?php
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

                            <tr>

                                <td class="order-id">
                                    #<?php echo (int)$order['id']; ?>
                                </td>

                                <td class="order-amount">
                                    $<?php echo number_format(
                                        (float)$order['total_amount'], 2
                                    ); ?>
                                </td>

                                <td>
                                    <span class="order-status <?php echo $statusClass; ?>">
                                        <?php echo htmlspecialchars($order['status']); ?>
                                    </span>
                                </td>

                                <td class="order-date">
                                    <?php echo htmlspecialchars($order['created_at']); ?>
                                </td>

                                <td>
                                    <a class="view-order-btn"
                                       href="order_details.php?id=<?php echo (int)$order['id']; ?>">
                                        <i class="fa-solid fa-eye"></i>
                                        View Details
                                    </a>
                                </td>

                            </tr>

                        <?php } ?>

                    </tbody>

                </table>

            </div>

        <?php } else { ?>

            <div class="empty-orders">
                <i class="fa-solid fa-box-open"></i>
                <h2>No Orders Yet</h2>
                <p>You haven't placed any orders yet. Start shopping today!</p>
            </div>

        <?php } ?>

    </div>

    <a href="index.php" class="continue-shopping-btn">
        <i class="fa-solid fa-arrow-left"></i>
        Continue Shopping
    </a>

</main>

</body>
</html>

<?php
mysqli_stmt_close($stmt);
?>
