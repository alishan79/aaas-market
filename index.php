
<?php

session_start();

require_once "config.php";

// Enable strict MySQLi error handling.
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

// Escape output safely for HTML.
function homeEscape($value) {

    return htmlspecialchars(
        (string)($value ?? ''),
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );

}

// Safely calculate the total cart quantity.
function homeCartCount() {

    $cart_count = 0;

    if (
        !isset($_SESSION['cart']) ||
        !is_array($_SESSION['cart'])
    ) {
        return 0;
    }

    foreach ($_SESSION['cart'] as $quantity) {

        $valid_quantity = filter_var(
            $quantity,
            FILTER_VALIDATE_INT,
            ["options" => ["min_range" => 1]]
        );

        if ($valid_quantity !== false && $valid_quantity !== null) {

            if ($cart_count > PHP_INT_MAX - $valid_quantity) {
                return PHP_INT_MAX;
            }

            $cart_count += $valid_quantity;

        }

    }

    return $cart_count;

}

// Validate product image filenames.
// This prevents directory traversal through the image field.
function homeImageFilename($filename) {

    if (!is_string($filename) || $filename === '') {
        return '';
    }

    if (
        basename($filename) !== $filename ||
        strpos($filename, '/') !== false ||
        strpos($filename, '\\') !== false ||
        strpos($filename, '..') !== false ||
        preg_match('/[\x00-\x1F\x7F]/', $filename)
    ) {
        return '';
    }

    return $filename;

}

// Generate a valid CSRF token.
$csrf_token = $_SESSION['csrf_token'] ?? '';

if (
    !is_string($csrf_token) ||
    !preg_match('/\A[a-f0-9]{64}\z/', $csrf_token)
) {

    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

    $csrf_token = $_SESSION['csrf_token'];

}

// Prepare a safely encoded JavaScript CSRF token.
$csrf_token_json = json_encode(
    $csrf_token,
    JSON_HEX_TAG |
    JSON_HEX_AMP |
    JSON_HEX_APOS |
    JSON_HEX_QUOT
);

// Validate customer session information.
if (isset($_SESSION['user_id'])) {

    $home_user_id = filter_var(
        $_SESSION['user_id'],
        FILTER_VALIDATE_INT
    );

    if ($home_user_id === false || $home_user_id <= 0) {

        unset($_SESSION['user_id'], $_SESSION['user_name']);

    } else {

        $_SESSION['user_id'] = $home_user_id;

    }

}

$is_logged_in = isset($_SESSION['user_id']);

$user_name = '';

if ($is_logged_in) {

    if (
        isset($_SESSION['user_name']) &&
        is_string($_SESSION['user_name'])
    ) {
        $user_name = $_SESSION['user_name'];
    }

}

// Product search.
$search = $_GET['q'] ?? '';

if (!is_string($search)) {

    http_response_code(400);
    exit("Invalid search request.");

}

$search = trim($search);

// Limit search input length.
if (strlen($search) > 200) {

    http_response_code(400);
    exit("Search term is too long.");

}

// Initialize database result information.
$result = null;
$database_error = false;

$stmt = null;

// Retrieve products.
try {

    if ($search !== '') {

        $search_term = "%" . $search . "%";

        $stmt = mysqli_prepare(
            $conn,
            "SELECT id, name, description, category, price,
                    image, stock, rating, discount_percent, is_new
             FROM products
             WHERE stock > 0
             AND (name LIKE ? OR description LIKE ?)
             ORDER BY id DESC"
        );

        mysqli_stmt_bind_param(
            $stmt,
            "ss",
            $search_term,
            $search_term
        );

        mysqli_stmt_execute($stmt);

        $result = mysqli_stmt_get_result($stmt);

        if ($result === false) {
            throw new RuntimeException("Unable to retrieve product results.");
        }

        mysqli_stmt_close($stmt);
        $stmt = null;

    } else {

        $result = mysqli_query(
            $conn,
            "SELECT id, name, description, category, price,
                    image, stock, rating, discount_percent, is_new
             FROM products
             WHERE stock > 0
             ORDER BY id DESC"
        );

    }

} catch (Throwable $e) {

    // Close any open statement.
    if ($stmt instanceof mysqli_stmt) {

        try {
            mysqli_stmt_close($stmt);
        } catch (Throwable $closeError) {
            error_log("AAAS MARKET: Failed to close homepage query statement.");
        }

    }

    // Log technical details privately.
    error_log(
        "AAAS MARKET: Homepage product query failed: " .
        $e->getMessage()
    );

    $database_error = true;
    $result = null;

}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>AAAS MARKET | Online Shopping</title>

    <link
        rel="stylesheet"
        href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css"
    >

    <link rel="stylesheet" href="css/style.css">

</head>

<body>

<!-- Navigation -->
<header class="main-header">

    <div class="logo">
        AAAS <span>MARKET</span>
    </div>

    <nav class="main-nav">

        <a href="index.php" class="active">
            <i class="fa-solid fa-house"></i> Home
        </a>

        <a href="cart.php" class="cart-nav-link">

            <i class="fa-solid fa-cart-shopping"></i> Cart

            <span class="cart-count">
                <?php echo homeCartCount(); ?>
            </span>

        </a>

        <a href="login.php">
            <i class="fa-solid fa-right-to-bracket"></i> Login
        </a>

        <a href="register.php" class="nav-button">
            <i class="fa-solid fa-user-plus"></i> Register
        </a>

        <?php if ($is_logged_in) { ?>

            <span class="welcome-user">

                <i class="fa-solid fa-user"></i>

                Welcome, <?php echo homeEscape($user_name); ?>

            </span>

            <a href="my_orders.php">
                <i class="fa-solid fa-box"></i> My Orders
            </a>

            <a href="change_password.php">
                <i class="fa-solid fa-key"></i> Change Password
            </a>

            <form
                action="logout.php"
                method="POST"
                style="display: inline;"
            >

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?php echo homeEscape($csrf_token); ?>"
                >

                <button type="submit" class="nav-button">

                    <i class="fa-solid fa-right-from-bracket"></i> Logout

                </button>

            </form>

        <?php } ?>

    </nav>

</header>


<!-- Hero Section -->
<section class="hero-section">

    <div class="hero-content">

        <span class="hero-label">

            <i class="fa-solid fa-star"></i>

            YOUR EVERYDAY SHOPPING DESTINATION

        </span>

        <h1>

            Discover More.<br>

            Shop <span>Better.</span>

        </h1>

        <p>

            Explore quality products, amazing prices, and a convenient
            shopping experience at AAAS MARKET.

        </p>

        <a href="#products" class="shop-btn">

            <i class="fa-solid fa-store"></i> Explore Products

            <i class="fa-solid fa-arrow-right"></i>

        </a>

    </div>

    <div class="hero-decoration">

        <div class="hero-shopping-icon">

            <i class="fa-solid fa-bag-shopping"></i>

        </div>

    </div>

</section>


<!-- Products Section -->
<section class="products-section" id="products">

    <div class="section-heading">

        <div>

            <span class="section-label">OUR COLLECTION</span>

            <h2>
                <i class="fa-solid fa-store"></i> Explore Our Products
            </h2>

            <p>Find something you'll love.</p>

        </div>

    </div>


    <!-- Product Search -->
    <form method="GET" action="index.php" class="product-search">

        <input
            type="text"
            name="q"
            placeholder="Search products..."
            maxlength="200"
            value="<?php echo homeEscape($search); ?>"
        >

        <button type="submit">

            <i class="fa-solid fa-magnifying-glass"></i> Search

        </button>

        <?php if ($search !== '') { ?>

            <a href="index.php" class="clear-search">Clear</a>

        <?php } ?>

    </form>


    <!-- Product Cards -->
    <div class="product-container">

        <?php if ($database_error) { ?>

            <div class="no-products">

                <h3>Unable to Load Products</h3>

                <p>
                    We're having trouble loading our products.
                    Please try again later.
                </p>

            </div>

        <?php } elseif ($result && mysqli_num_rows($result) > 0) { ?>

            <?php while ($product = mysqli_fetch_assoc($result)) { ?>

                <?php

                // Validate product information.
                $product_id = filter_var(
                    $product['id'],
                    FILTER_VALIDATE_INT,
                    ["options" => ["min_range" => 1]]
                );

                $stock = filter_var(
                    $product['stock'],
                    FILTER_VALIDATE_INT,
                    ["options" => ["min_range" => 1]]
                );

                $price = is_numeric($product['price'])
                    ? (float)$product['price']
                    : -1;

                $discount = is_numeric($product['discount_percent'])
                    ? (float)$product['discount_percent']
                    : 0;

                $rating = is_numeric($product['rating'])
                    ? (float)$product['rating']
                    : 0;

                $is_new = (int)$product['is_new'] === 1;

                $image_filename = homeImageFilename(
                    $product['image']
                );

                ?>

                <?php

                // Skip invalid product records.
                if (
                    $product_id === false ||
                    $product_id === null ||
                    $stock === false ||
                    $stock === null ||
                    !is_finite($price) ||
                    $price < 0
                ) {
                    error_log(
                        "AAAS MARKET: Invalid product information " .
                        "on homepage. Product ID: " .
                        homeEscape($product['id'])
                    );

                    continue;
                }

                // Validate discount and rating display values.
                if (!is_finite($discount) || $discount < 0 || $discount > 100) {
                    $discount = 0;
                }

                if (!is_finite($rating) || $rating < 0 || $rating > 5) {
                    $rating = 0;
                }

                ?>

                <div class="product-card">

                    <?php if ($is_new) { ?>

                        <span class="new-arrival-badge">

                            <i class="fa-solid fa-sparkles"></i> NEW ARRIVAL

                        </span>

                    <?php } ?>


                    <?php if ($discount > 0) { ?>

                        <span class="discount-badge">

                            <i class="fa-solid fa-tag"></i>

                            <?php echo number_format($discount, 0); ?>% OFF

                        </span>

                    <?php } ?>


                    <div class="product-image">

                        <?php if ($image_filename !== '') { ?>

                            <img
                                src="images/<?php echo rawurlencode($image_filename); ?>"
                                alt="<?php echo homeEscape($product['name']); ?>"
                                loading="lazy"
                            >

                        <?php } else { ?>

                            <div class="product-placeholder">🛍️</div>

                        <?php } ?>

                    </div>


                    <div class="product-info">

                        <span class="product-category">

                            <?php echo homeEscape($product['category']); ?>

                        </span>


                        <span class="stock-label <?php echo ($stock <= 5) ? 'low-stock' : 'in-stock'; ?>">

                            <?php

                            if ($stock <= 5) {

                                echo "Only " . (int)$stock . " left!";

                            } else {

                                echo "In Stock";

                            }

                            ?>

                        </span>


                        <div class="product-rating">

                            <i class="fa-solid fa-star"></i>

                            <span>
                                <?php echo number_format($rating, 1); ?>
                            </span>

                            <span class="rating-out-of">/ 5</span>

                        </div>


                        <h3>

                            <?php echo homeEscape($product['name']); ?>

                        </h3>


                        <p>

                            <?php echo homeEscape($product['description']); ?>

                        </p>


                        <div class="product-bottom">

                            <h4>

                                $<?php echo number_format($price, 2); ?>

                            </h4>


                            <button
                                type="button"
                                class="add-cart-btn"
                                onclick="addToCart(<?php echo (int)$product_id; ?>, this)"
                            >

                                <i class="fa-solid fa-cart-plus"></i> Add to Cart

                            </button>

                        </div>

                    </div>

                </div>

            <?php } ?>


        <?php } else { ?>

            <div class="no-products">

                <h3>No products found</h3>

                <p>
                    Try another search or browse all our products.
                </p>

                <a href="index.php">View All Products</a>

            </div>

        <?php } ?>

    </div>

</section>


<!-- Footer -->
<footer class="main-footer">

    <h3>
        <i class="fa-solid fa-bag-shopping"></i> AAAS MARKET
    </h3>

    <p>Your everyday shopping destination.</p>

    <p>
        &copy; <?php echo date("Y"); ?> AAAS MARKET. All rights reserved.
    </p>

</footer>


<script>

// Safely embed the CSRF token generated by PHP.
const cartCsrfToken = <?php echo $csrf_token_json; ?>;

async function addToCart(productId, button) {

    const originalText = button.innerHTML;

    button.disabled = true;

    button.innerHTML =
        '<i class="fa-solid fa-spinner fa-spin"></i> Adding...';

    try {

        const response = await fetch('add_to_cart.php?ajax=1', {

            method: 'POST',

            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },

            body: new URLSearchParams({

                id: productId,

                csrf_token: cartCsrfToken

            })

        });

        const data = await response.json();

        if (!response.ok || !data.success) {

            alert(data.message || 'Unable to add product.');

            return;

        }

        // Update cart counter immediately.
        const cartCounter = document.querySelector('.cart-count');

        if (cartCounter) {

            cartCounter.textContent = data.cart_count;

        }

        // Show success message.
        button.innerHTML =
            '<i class="fa-solid fa-check"></i> Added!';

        setTimeout(() => {

            button.innerHTML = originalText;

        }, 1200);

    } catch (error) {

        alert('Something went wrong. Please try again.');

    } finally {

        button.disabled = false;

        if (button.innerHTML.includes('Adding...')) {

            button.innerHTML = originalText;

        }

    }

}

</script>


</body>
</html>

<?php

// Free any remaining database result.
if ($result instanceof mysqli_result) {

    mysqli_free_result($result);

}

?>
