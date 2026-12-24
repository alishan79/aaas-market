
<?php
session_start();

// Protect the admin page.
$adminId = filter_var(
    $_SESSION['admin_id'] ?? null,
    FILTER_VALIDATE_INT
);

if ($adminId === false || $adminId === null || $adminId <= 0) {
    header("Location: login.php");
    exit();
}

// Generate and validate a secure CSRF token.
if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token'])
) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

require_once "../config.php";

$error = "";
$success = "";

$name = "";
$description = "";
$priceInput = "";
$stockInput = "";

$csrfToken = $_SESSION['csrf_token'];

const MAX_IMAGE_SIZE = 5 * 1024 * 1024;
const MAX_IMAGE_WIDTH = 8000;
const MAX_IMAGE_HEIGHT = 8000;
const MAX_IMAGE_PIXELS = 40000000;
const MAX_DESCRIPTION_BYTES = 60000;

// Escape output before displaying it in HTML.
function addProductEscape($value)
{
    return htmlspecialchars(
        (string)$value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Validate CSRF token.
    $submittedToken = $_POST['csrf_token'] ?? '';

    if (
        !is_string($submittedToken) ||
        !isset($_SESSION['csrf_token']) ||
        !is_string($_SESSION['csrf_token']) ||
        !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token']) ||
        !preg_match('/^[a-f0-9]{64}$/', $submittedToken) ||
        !hash_equals($_SESSION['csrf_token'], $submittedToken)
    ) {
        http_response_code(403);
        exit("Invalid security token. Please refresh the page and try again.");
    }

    // Validate submitted product fields.
    $nameInput = $_POST['name'] ?? null;
    $descriptionInput = $_POST['description'] ?? null;
    $priceInput = $_POST['price'] ?? null;
    $stockInput = $_POST['stock'] ?? null;

    if (
        !is_string($nameInput) ||
        !is_string($descriptionInput) ||
        !is_string($priceInput) ||
        !is_string($stockInput)
    ) {
        $error = "Please enter valid product information.";

    } else {

        $name = trim($nameInput);
        $description = trim($descriptionInput);
        $priceInput = trim($priceInput);
        $stockInput = trim($stockInput);

        $nameLength = function_exists('mb_strlen')
            ? mb_strlen($name, 'UTF-8')
            : strlen($name);

        // Validate product name.
        if ($name === "" || $nameLength > 150) {

            $error = "Product name is required and must not exceed 150 characters.";

        // Validate description length.
        } elseif (strlen($description) > MAX_DESCRIPTION_BYTES) {

            $error = "Product description is too long.";

        // Validate price.
        } elseif (
            !preg_match('/^\d+(?:\.\d{1,2})?$/', $priceInput) ||
            !is_finite((float)$priceInput) ||
            (float)$priceInput <= 0 ||
            (float)$priceInput > 99999999.99
        ) {

            $error = "Please enter a valid price greater than zero.";

        } else {

            // Validate stock as a nonnegative integer.
            $stock = filter_var(
                $stockInput,
                FILTER_VALIDATE_INT
            );

            if (
                $stock === false ||
                $stock < 0 ||
                $stock > 2147483647
            ) {
                $error = "Please enter a valid nonnegative stock quantity.";
            }
        }
    }

    // Continue only if product information is valid.
    if ($error === "") {

        // Keep price as a decimal string for accurate database storage.
        $price = number_format(
            (float)$priceInput,
            2,
            '.',
            ''
        );

        // Validate uploaded image information.
        if (
            !isset($_FILES['image']) ||
            !is_array($_FILES['image']) ||
            !isset($_FILES['image']['error']) ||
            !is_int($_FILES['image']['error'])
        ) {

            $error = "Please select a valid product image.";

        } elseif ($_FILES['image']['error'] === UPLOAD_ERR_NO_FILE) {

            $error = "Please select a product image to upload.";

        } elseif ($_FILES['image']['error'] !== UPLOAD_ERR_OK) {

            $error = "Image upload failed. Please select another image and try again.";

        } elseif (
            !isset($_FILES['image']['tmp_name']) ||
            !is_string($_FILES['image']['tmp_name']) ||
            $_FILES['image']['tmp_name'] === '' ||
            !isset($_FILES['image']['size']) ||
            !is_int($_FILES['image']['size'])
        ) {

            $error = "The uploaded image is invalid.";

        } elseif (
            $_FILES['image']['size'] <= 0 ||
            $_FILES['image']['size'] > MAX_IMAGE_SIZE
        ) {

            $error = "Image size must be greater than zero and must not exceed 5 MB.";

        } else {

            $tmpName = $_FILES['image']['tmp_name'];

            // Confirm that PHP received a genuine uploaded file.
            if (!is_uploaded_file($tmpName) || !is_file($tmpName)) {

                $error = "The uploaded image could not be verified.";

            } else {

                $actualFileSize = filesize($tmpName);

                if (
                    $actualFileSize === false ||
                    $actualFileSize <= 0 ||
                    $actualFileSize > MAX_IMAGE_SIZE
                ) {

                    $error = "Image size must not exceed 5 MB.";

                } else {

                    try {

                        // Inspect the actual image contents.
                        $imageInfo = @getimagesize($tmpName);

                        if (
                            $imageInfo === false ||
                            !isset(
                                $imageInfo['mime'],
                                $imageInfo[0],
                                $imageInfo[1]
                            )
                        ) {

                            $error = "The selected file is not a valid image.";

                        } else {

                            $imageWidth = $imageInfo[0];
                            $imageHeight = $imageInfo[1];

                            // Reject excessively large image dimensions.
                            if (
                                !is_int($imageWidth) ||
                                !is_int($imageHeight) ||
                                $imageWidth <= 0 ||
                                $imageHeight <= 0 ||
                                $imageWidth > MAX_IMAGE_WIDTH ||
                                $imageHeight > MAX_IMAGE_HEIGHT ||
                                ($imageWidth * $imageHeight) > MAX_IMAGE_PIXELS
                            ) {

                                $error = "Image dimensions are too large. Please select a smaller image.";

                            } else {

                                // Supported image formats.
                                $allowedTypes = [
                                    'image/jpeg' => 'jpg',
                                    'image/png'  => 'png',
                                    'image/webp' => 'webp',
                                    'image/gif'  => 'gif'
                                ];

                                $mimeType = $imageInfo['mime'];

                                if (!isset($allowedTypes[$mimeType])) {

                                    $error = "Only JPG, PNG, WEBP, and GIF images are allowed.";

                                } else {

                                    // Verify MIME type independently using Fileinfo.
                                    if (!class_exists('finfo')) {

                                        throw new RuntimeException(
                                            "Fileinfo extension is unavailable."
                                        );
                                    }

                                    $finfo = new finfo(FILEINFO_MIME_TYPE);

                                    $actualMimeType = $finfo->file($tmpName);

                                    if (
                                        $actualMimeType === false ||
                                        $actualMimeType !== $mimeType
                                    ) {

                                        $error = "The uploaded image failed security validation.";

                                    } else {

                                        // Resolve the intended images directory.
                                        $uploadDirectory = realpath(
                                            __DIR__ . '/../images'
                                        );

                                        if (
                                            $uploadDirectory === false ||
                                            !is_dir($uploadDirectory) ||
                                            !is_writable($uploadDirectory)
                                        ) {

                                            $error = "The images folder is not available for uploading.";

                                        } else {

                                            $image = "";
                                            $uploadPath = null;
                                            $imageMoved = false;
                                            $stmt = null;

                                            try {

                                                // Generate a random, unpredictable filename.
                                                // Check that the destination does not already exist.
                                                for ($attempt = 0; $attempt < 5; $attempt++) {

                                                    $image = bin2hex(random_bytes(16))
                                                        . "."
                                                        . $allowedTypes[$mimeType];

                                                    $uploadPath = $uploadDirectory
                                                        . DIRECTORY_SEPARATOR
                                                        . $image;

                                                    if (!file_exists($uploadPath)) {
                                                        break;
                                                    }

                                                    $uploadPath = null;
                                                }

                                                if ($uploadPath === null) {
                                                    throw new RuntimeException(
                                                        "Unable to generate a unique image filename."
                                                    );
                                                }

                                                // Move the validated image into the images folder.
                                                if (
                                                    !move_uploaded_file(
                                                        $tmpName,
                                                        $uploadPath
                                                    )
                                                ) {
                                                    throw new RuntimeException(
                                                        "Unable to move uploaded product image."
                                                    );
                                                }

                                                $imageMoved = true;

                                                // Enable strict MySQLi error reporting.
                                                mysqli_report(
                                                    MYSQLI_REPORT_ERROR |
                                                    MYSQLI_REPORT_STRICT
                                                );

                                                // Insert product using a prepared statement.
                                                $stmt = mysqli_prepare(
                                                    $conn,
                                                    "INSERT INTO products
                                                    (name, description, price, image, stock)
                                                    VALUES (?, ?, ?, ?, ?)"
                                                );

                                                mysqli_stmt_bind_param(
                                                    $stmt,
                                                    "ssssi",
                                                    $name,
                                                    $description,
                                                    $price,
                                                    $image,
                                                    $stock
                                                );

                                                mysqli_stmt_execute($stmt);

                                                mysqli_stmt_close($stmt);
                                                $stmt = null;

                                                $success = "Product added successfully!";

                                                // Clear form values after successful insertion.
                                                $name = "";
                                                $description = "";
                                                $priceInput = "";
                                                $stockInput = "";

                                            } catch (Throwable $e) {

                                                // Log technical details privately.
                                                error_log(
                                                    "AAAS MARKET add product error: " .
                                                    $e->getMessage()
                                                );

                                                if ($stmt instanceof mysqli_stmt) {
                                                    mysqli_stmt_close($stmt);
                                                }

                                                // Remove uploaded image if database insertion failed.
                                                if (
                                                    $imageMoved &&
                                                    $uploadPath !== null &&
                                                    is_file($uploadPath)
                                                ) {
                                                    if (!unlink($uploadPath)) {
                                                        error_log(
                                                            "AAAS MARKET: Unable to remove unused product image."
                                                        );
                                                    }
                                                }

                                                $error = "Unable to add product. Please try again.";
                                            }
                                        }
                                    }
                                }
                            }
                        }

                    } catch (Throwable $e) {

                        // Keep internal technical details out of the browser.
                        error_log(
                            "AAAS MARKET image validation error: " .
                            $e->getMessage()
                        );

                        $error = "Unable to validate the uploaded image. Please try another image.";
                    }
                }
            }
        }
    }
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Add Product - AAAS MARKET Admin</title>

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
                Welcome,
                <?php echo addProductEscape($_SESSION['admin_username'] ?? 'Admin'); ?>
            </span>

            <form action="logout.php" method="POST" style="display: inline;">

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?php echo addProductEscape($csrfToken); ?>"
                >

                <button type="submit" class="admin-logout">
                    <i class="fa-solid fa-right-from-bracket"></i> Logout
                </button>

            </form>

        </nav>

    </div>

</header>

<main class="admin-dashboard-container">

    <div class="admin-dashboard-heading">

        <div>
            <h1>Add New Product</h1>
            <p>Enter the details below to add a product to your store.</p>
        </div>

        <a href="products.php" class="admin-back-products-btn">
            <i class="fa-solid fa-arrow-left"></i>
            Back to Products
        </a>

    </div>

    <div class="admin-form-card">

        <div class="admin-form-card-heading">
            <i class="fa-solid fa-box-open"></i>
            Product Information
        </div>

        <?php if ($success !== "") { ?>

            <div class="admin-form-success">
                <i class="fa-solid fa-circle-check"></i>
                <?php echo addProductEscape($success); ?>
            </div>

        <?php } ?>

        <?php if ($error !== "") { ?>

            <div class="admin-form-error">
                <i class="fa-solid fa-circle-exclamation"></i>
                <?php echo addProductEscape($error); ?>
            </div>

        <?php } ?>

        <form
            method="POST"
            action=""
            enctype="multipart/form-data"
            class="admin-product-form"
        >

            <input
                type="hidden"
                name="csrf_token"
                value="<?php echo addProductEscape($csrfToken); ?>"
            >

            <label>
                <i class="fa-solid fa-tag"></i> Product Name
            </label>

            <input
                type="text"
                name="name"
                maxlength="150"
                placeholder="Enter product name"
                value="<?php echo addProductEscape($name); ?>"
                required
            >

            <label>
                <i class="fa-solid fa-align-left"></i> Description
            </label>

            <textarea
                name="description"
                placeholder="Enter product description"
            ><?php echo addProductEscape($description); ?></textarea>

            <label>
                <i class="fa-solid fa-dollar-sign"></i> Price ($)
            </label>

            <input
                type="number"
                name="price"
                step="0.01"
                min="0.01"
                max="99999999.99"
                placeholder="Enter product price"
                value="<?php echo addProductEscape($priceInput); ?>"
                required
            >

            <label>
                <i class="fa-solid fa-image"></i> Product Image
            </label>

            <input
                type="file"
                name="image"
                id="productImage"
                accept="image/jpeg,image/png,image/webp,image/gif"
                required
            >

            <div
                id="imagePreviewContainer"
                style="display:none; margin-top:15px;"
            >

                <p>Image Preview:</p>

                <img
                    id="imagePreview"
                    src=""
                    alt="Product image preview"
                    style="max-width:200px; max-height:200px; object-fit:contain; border-radius:10px;"
                >

            </div>

            <small>
                Allowed formats: JPG, PNG, WEBP, GIF.
                Maximum size: 5 MB.
            </small>

            <label>
                <i class="fa-solid fa-boxes-stacked"></i> Stock Quantity
            </label>

            <input
                type="number"
                name="stock"
                min="0"
                max="2147483647"
                step="1"
                placeholder="Enter available stock"
                value="<?php echo addProductEscape($stockInput); ?>"
                required
            >

            <button type="submit" class="admin-submit-btn">
                <i class="fa-solid fa-plus"></i>
                Add Product
            </button>

        </form>

    </div>

</main>

<script>

const productImage = document.getElementById("productImage");
const imagePreview = document.getElementById("imagePreview");
const previewContainer = document.getElementById("imagePreviewContainer");

let previewUrl = null;

function clearImagePreview() {

    if (previewUrl !== null) {
        URL.revokeObjectURL(previewUrl);
        previewUrl = null;
    }

    imagePreview.src = "";
    previewContainer.style.display = "none";
}

productImage.addEventListener("change", function () {

    clearImagePreview();

    const file = this.files[0];

    if (!file) {
        return;
    }

    if (file.size <= 0 || file.size > 5 * 1024 * 1024) {

        alert("Image size must be greater than zero and must not exceed 5 MB.");

        this.value = "";
        return;
    }

    const allowedTypes = [
        "image/jpeg",
        "image/png",
        "image/webp",
        "image/gif"
    ];

    if (!allowedTypes.includes(file.type)) {

        alert("Please select a JPG, PNG, WEBP, or GIF image.");

        this.value = "";
        return;
    }

    previewUrl = URL.createObjectURL(file);

    imagePreview.src = previewUrl;

    previewContainer.style.display = "block";

});

window.addEventListener("beforeunload", clearImagePreview);

</script>

</body>
</html>
