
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

// Generate a valid CSRF token.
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

// Display product deletion messages.
$delete_message = "";
$delete_message_type = "";

if (isset($_GET['delete_error']) && is_string($_GET['delete_error'])) {

    if ($_GET['delete_error'] === "linked") {

        $delete_message = "This product cannot be deleted because it is linked to existing customer orders. Order history has been protected.";

        $delete_message_type = "error";

    } elseif ($_GET['delete_error'] === "failed") {

        $delete_message = "Unable to delete this product due to a database error. Please try again.";

        $delete_message_type = "error";
    }
}

// Retrieve products from the database.
$result = false;
$product_count = 0;
$products_error = false;
$stmt = null;

try {

    $stmt = mysqli_prepare(
        $conn,
        "SELECT id, name, price, stock
         FROM products
         ORDER BY id DESC"
    );

    mysqli_stmt_execute($stmt);

    $result = mysqli_stmt_get_result($stmt);

    if (!$result instanceof mysqli_result) {
        throw new RuntimeException(
            "Unable to retrieve product records."
        );
    }

    $product_count = mysqli_num_rows($result);

} catch (Throwable $e) {

    error_log(
        "AAAS MARKET: Admin products query failed."
    );

    $products_error = true;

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

// Safely retrieve the admin username.
$admin_username = $_SESSION['admin_username'] ?? 'Admin';

if (!is_string($admin_username) || $admin_username === '') {
    $admin_username = 'Admin';
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Manage Products - AAAS MARKET Admin</title>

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
                <i class="fa-solid fa-gauge-high"></i> Dashboard
            </a>

            <a href="products.php" class="active">
                <i class="fa-solid fa-box"></i> Products
            </a>

            <a href="orders.php">
                <i class="fa-solid fa-clipboard-list"></i> Orders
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

<main class="admin-dashboard-container">

    <div class="admin-dashboard-heading">

        <div>

            <h1>Manage Products</h1>

            <p>View, add, edit, and manage your store products.</p>

        </div>

        <a href="add_product.php" class="admin-add-product-btn">

            <i class="fa-solid fa-plus"></i>
            Add New Product

        </a>

    </div>

    <?php if ($delete_message !== "") { ?>

        <div class="form-message error-message">

            <i class="fa-solid fa-circle-exclamation"></i>

            <?php echo escapeOutput($delete_message); ?>

        </div>

    <?php } ?>

    <div class="admin-products-card">

        <div class="admin-products-card-heading">

            <h2>

                <i class="fa-solid fa-box-open"></i>
                Product Inventory

            </h2>

            <span>

                Total Products:

                <strong><?php echo (int)$product_count; ?></strong>

            </span>

        </div>

        <div class="admin-products-table-wrapper">

            <table class="admin-products-table">

                <thead>

                    <tr>

                        <th class="id-column">ID</th>

                        <th class="name-column">Product Name</th>

                        <th class="price-column">Price</th>

                        <th class="stock-column">Stock</th>

                        <th class="action-column">Actions</th>

                    </tr>

                </thead>

                <tbody>

                    <?php if ($products_error) { ?>

                        <tr>

                            <td colspan="5" class="admin-empty-products">

                                <i class="fa-solid fa-circle-exclamation"></i>

                                <p>
                                    Unable to load products. Please try again later.
                                </p>

                            </td>

                        </tr>

                    <?php } elseif ($product_count === 0) { ?>

                        <tr>

                            <td colspan="5" class="admin-empty-products">

                                <i class="fa-solid fa-box-open"></i>

                                <p>No products found in your store.</p>

                            </td>

                        </tr>

                    <?php } else { ?>

                        <?php while ($product = mysqli_fetch_assoc($result)) { ?>

                            <?php

                            // Validate database product values.
                            $display_id = filter_var(
                                $product['id'] ?? null,
                                FILTER_VALIDATE_INT
                            );

                            $display_stock = filter_var(
                                $product['stock'] ?? null,
                                FILTER_VALIDATE_INT
                            );

                            $display_name = $product['name'] ?? null;
                            $display_price = $product['price'] ?? null;

                            $valid_product =
                                $display_id !== false &&
                                $display_id !== null &&
                                $display_id > 0 &&
                                $display_stock !== false &&
                                $display_stock !== null &&
                                $display_stock >= 0 &&
                                is_string($display_name) &&
                                is_numeric($display_price) &&
                                is_finite((float)$display_price) &&
                                (float)$display_price >= 0;

                            ?>

                            <?php if ($valid_product) { ?>

                                <tr>

                                    <td>

                                        <?php echo (int)$display_id; ?>

                                    </td>

                                    <td class="admin-product-name">

                                        <?php echo escapeOutput($display_name); ?>

                                    </td>

                                    <td class="admin-product-price">

                                        $<?php echo number_format((float)$display_price, 2); ?>

                                    </td>

                                    <td>

                                        <span class="admin-stock-badge">

                                            <?php echo (int)$display_stock; ?>

                                        </span>

                                    </td>

                                    <td class="product-actions">

                                        <a
                                            class="edit-btn"
                                            href="edit_product.php?id=<?php echo (int)$display_id; ?>"
                                        >

                                            <i class="fa-solid fa-pen-to-square"></i>
                                            Edit

                                        </a>

                                        <form
                                            method="POST"
                                            action="delete_product.php"
                                            onsubmit="return confirm('Are you sure you want to delete this product?');"
                                        >

                                            <input
                                                type="hidden"
                                                name="id"
                                                value="<?php echo (int)$display_id; ?>"
                                            >

                                            <input
                                                type="hidden"
                                                name="csrf_token"
                                                value="<?php echo escapeOutput($_SESSION['csrf_token']); ?>"
                                            >

                                            <button type="submit" class="delete-btn">

                                                <i class="fa-solid fa-trash"></i>
                                                Delete

                                            </button>

                                        </form>

                                    </td>

                                </tr>

                            <?php } ?>

                        <?php } ?>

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
