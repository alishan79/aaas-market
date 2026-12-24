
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

mysqli_report(
    MYSQLI_REPORT_ERROR |
    MYSQLI_REPORT_STRICT
);

const EDIT_MAX_IMAGE_SIZE = 5 * 1024 * 1024;
const EDIT_MAX_IMAGE_WIDTH = 8000;
const EDIT_MAX_IMAGE_HEIGHT = 8000;
const EDIT_MAX_IMAGE_PIXELS = 40000000;
const EDIT_MAX_DESCRIPTION_BYTES = 60000;

// Escape output before displaying it in HTML.
function editProductEscape($value)
{
    return htmlspecialchars(
        (string)$value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

// Validate a stored image filename before displaying it.
function editProductSafeImageFilename($filename)
{
    if (
        !is_string($filename) ||
        $filename === '' ||
        strlen($filename) > 255 ||
        basename($filename) !== $filename ||
        preg_match('/[\/\\\\\x00-\x1F\x7F]/', $filename) ||
        $filename === '.' ||
        $filename === '..'
    ) {
        return '';
    }

    return $filename;
}

$error = "";
$success = "";

$csrfToken = $_SESSION['csrf_token'];

// Validate product ID.
$productIdInput = $_GET['id'] ?? null;

if (!is_string($productIdInput) || $productIdInput === '') {
    http_response_code(400);
    exit("Invalid product ID.");
}

$product_id = filter_var(
    $productIdInput,
    FILTER_VALIDATE_INT
);

if ($product_id === false || $product_id <= 0) {
    http_response_code(400);
    exit("Invalid product ID.");
}

// Retrieve existing product.
$stmt = null;

try {

    $stmt = mysqli_prepare(
        $conn,
        "SELECT id, name, description, price, image, stock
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

    if (!$result) {
        throw new RuntimeException(
            "Unable to retrieve product query result."
        );
    }

    $product = mysqli_fetch_assoc($result);

    mysqli_free_result($result);

    mysqli_stmt_close($stmt);
    $stmt = null;

    if (!$product) {
        http_response_code(404);
        exit("Product not found.");
    }

} catch (Throwable $e) {

    if ($stmt instanceof mysqli_stmt) {
        mysqli_stmt_close($stmt);
    }

    error_log(
        "AAAS MARKET edit product lookup error: " .
        $e->getMessage()
    );

    http_response_code(500);
    exit("Unable to retrieve product information. Please try again later.");
}

// Keep form values available if validation fails.
$name = (string)$product['name'];
$description = (string)$product['description'];
$priceInput = (string)$product['price'];
$stockInput = (string)$product['stock'];

// Update product when form is submitted.
if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $stmt = null;
    $newUploadPath = null;
    $newImageUploaded = false;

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

    // Validate submitted product information.
    $nameInput = $_POST['name'] ?? null;
    $descriptionInput = $_POST['description'] ?? null;
    $priceValue = $_POST['price'] ?? null;
    $stockValue = $_POST['stock'] ?? null;

    if (
        !is_string($nameInput) ||
        !is_string($descriptionInput) ||
        !is_string($priceValue) ||
        !is_string($stockValue)
    ) {

        $error = "Please enter valid product information.";

    } else {

        $name = trim($nameInput);
        $description = trim($descriptionInput);
        $priceInput = trim($priceValue);
        $stockInput = trim($stockValue);

        $nameLength = function_exists('mb_strlen')
            ? mb_strlen($name, 'UTF-8')
            : strlen($name);

        // Validate product name.
        if ($name === "" || $nameLength > 150) {

            $error = "Product name is required and must not exceed 150 characters.";

        // Validate description length.
        } elseif (strlen($description) > EDIT_MAX_DESCRIPTION_BYTES) {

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

            // Validate stock quantity.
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

    // Continue if product information is valid.
    if ($error === "") {

        // Keep price as a decimal string for accurate DECIMAL storage.
        $price = number_format(
            (float)$priceInput,
            2,
            '.',
            ''
        );

        // Keep the existing image unless a new image is uploaded.
        $image = $product['image'];

        // Check uploaded file structure.
        if (
            !isset($_FILES['image']) ||
            !is_array($_FILES['image']) ||
            !isset($_FILES['image']['error']) ||
            !is_int($_FILES['image']['error'])
        ) {

            $error = "The uploaded image information is invalid.";

        } else {

            $uploadError = $_FILES['image']['error'];

            // No new image selected: keep existing image.
            if ($uploadError === UPLOAD_ERR_NO_FILE) {

                // No image change is required.

            } elseif ($uploadError !== UPLOAD_ERR_OK) {

                $error = "Image upload failed. Please select another image and try again.";

            } else {

                // Validate temporary file and uploaded file size.
                if (
                    !isset($_FILES['image']['tmp_name']) ||
                    !is_string($_FILES['image']['tmp_name']) ||
                    $_FILES['image']['tmp_name'] === '' ||
                    !isset($_FILES['image']['size']) ||
                    !is_int($_FILES['image']['size'])
                ) {

                    $error = "The uploaded image is invalid.";

                } elseif (
                    $_FILES['image']['size'] <= 0 ||
                    $_FILES['image']['size'] > EDIT_MAX_IMAGE_SIZE
                ) {

                    $error = "Image size must be greater than zero and must not exceed 5 MB.";

                } else {

                    $tmpName = $_FILES['image']['tmp_name'];

                    // Verify genuine uploaded file.
                    if (
                        !is_uploaded_file($tmpName) ||
                        !is_file($tmpName)
                    ) {

                        $error = "The uploaded image could not be verified.";

                    } else {

                        $actualFileSize = filesize($tmpName);

                        if (
                            $actualFileSize === false ||
                            $actualFileSize <= 0 ||
                            $actualFileSize > EDIT_MAX_IMAGE_SIZE
                        ) {

                            $error = "Image size must not exceed 5 MB.";

                        } else {

                            // Inspect image contents.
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
                                    $imageWidth > EDIT_MAX_IMAGE_WIDTH ||
                                    $imageHeight > EDIT_MAX_IMAGE_HEIGHT ||
                                    ($imageWidth * $imageHeight) > EDIT_MAX_IMAGE_PIXELS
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

                                        try {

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

                                                    // Generate a unique random filename.
                                                    $newImage = "";
                                                    $newUploadPath = null;

                                                    for ($attempt = 0; $attempt < 5; $attempt++) {

                                                        $newImage = bin2hex(random_bytes(16))
                                                            . "."
                                                            . $allowedTypes[$mimeType];

                                                        $candidatePath = $uploadDirectory
                                                            . DIRECTORY_SEPARATOR
                                                            . $newImage;

                                                        if (!file_exists($candidatePath)) {
                                                            $newUploadPath = $candidatePath;
                                                            break;
                                                        }
                                                    }

                                                    if ($newUploadPath === null) {
                                                        throw new RuntimeException(
                                                            "Unable to generate a unique image filename."
                                                        );
                                                    }

                                                    // Move validated image into images folder.
                                                    if (
                                                        !move_uploaded_file(
                                                            $tmpName,
                                                            $newUploadPath
                                                        )
                                                    ) {
                                                        throw new RuntimeException(
                                                            "Unable to move uploaded product image."
                                                        );
                                                    }

                                                    $newImageUploaded = true;
                                                    $image = $newImage;
                                                }
                                            }

                                        } catch (Throwable $e) {

                                            error_log(
                                                "AAAS MARKET edit product image upload error: " .
                                                $e->getMessage()
                                            );

                                            $error = "Image upload failed. Please try again.";
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Update database if there are no validation errors.
    if ($error === "") {

        try {

            $stmt = mysqli_prepare(
                $conn,
                "UPDATE products
                 SET name = ?, description = ?, price = ?, image = ?, stock = ?
                 WHERE id = ?"
            );

            mysqli_stmt_bind_param(
                $stmt,
                "ssssii",
                $name,
                $description,
                $price,
                $image,
                $stock,
                $product_id
            );

            mysqli_stmt_execute($stmt);

            mysqli_stmt_close($stmt);
            $stmt = null;

            // Update displayed product information.
            $product['name'] = $name;
            $product['description'] = $description;
            $product['price'] = $price;
            $product['image'] = $image;
            $product['stock'] = $stock;

            $success = "Product updated successfully!";

        } catch (Throwable $e) {

            error_log(
                "AAAS MARKET edit product database update error: " .
                $e->getMessage()
            );

            if ($stmt instanceof mysqli_stmt) {
                mysqli_stmt_close($stmt);
                $stmt = null;
            }

            $error = "Unable to update product. Please try again.";
        }
    }

    // Remove newly uploaded image if database update failed.
    if (
        $error !== "" &&
        $newImageUploaded &&
        $newUploadPath !== null &&
        is_file($newUploadPath)
    ) {

        if (!unlink($newUploadPath)) {

            error_log(
                "AAAS MARKET: Unable to remove unused product image."
            );
        }
    }
}

// Validate stored image filename before displaying it.
$currentImageFilename = editProductSafeImageFilename(
    $product['image'] ?? ''
);

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Edit Product - AAAS MARKET Admin</title>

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
                <?php echo editProductEscape($_SESSION['admin_username'] ?? 'Admin'); ?>
            </span>

            <form action="logout.php" method="POST" style="display: inline;">

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?php echo editProductEscape($csrfToken); ?>"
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
            <h1>Edit Product</h1>
            <p>Update your product information and inventory.</p>
        </div>

        <a href="products.php" class="admin-back-products-btn">
            <i class="fa-solid fa-arrow-left"></i>
            Back to Products
        </a>

    </div>

    <div class="admin-form-card">

        <div class="admin-form-card-heading">
            <i class="fa-solid fa-edit"></i>
            Edit Product Information
        </div>

        <?php if ($success !== "") { ?>

            <div class="admin-form-success">
                <i class="fa-solid fa-circle-check"></i>
                <?php echo editProductEscape($success); ?>
            </div>

        <?php } ?>

        <?php if ($error !== "") { ?>

            <div class="admin-form-error">
                <i class="fa-solid fa-circle-exclamation"></i>
                <?php echo editProductEscape($error); ?>
            </div>

        <?php } ?>

        <form
            method="POST"
            action="edit_product.php?id=<?php echo (int)$product_id; ?>"
            enctype="multipart/form-data"
            class="admin-product-form"
        >

            <input
                type="hidden"
                name="csrf_token"
                value="<?php echo editProductEscape($csrfToken); ?>"
            >

            <label>
                <i class="fa-solid fa-tag"></i> Product Name
            </label>

            <input
                type="text"
                name="name"
                maxlength="150"
                value="<?php echo editProductEscape($name); ?>"
                placeholder="Enter product name"
                required
            >

            <label>
                <i class="fa-solid fa-align-left"></i> Description
            </label>

            <textarea
                name="description"
                placeholder="Enter product description"
            ><?php echo editProductEscape($description); ?></textarea>

            <label>
                <i class="fa-solid fa-dollar-sign"></i> Price ($)
            </label>

            <input
                type="number"
                name="price"
                step="0.01"
                min="0.01"
                max="99999999.99"
                value="<?php echo editProductEscape($priceInput); ?>"
                placeholder="Enter product price"
                required
            >

            <label>
                <i class="fa-solid fa-image"></i> Current Product Image
            </label>

            <?php if ($currentImageFilename !== "") { ?>

                <div style="margin-bottom:15px;">

                    <img
                        src="../images/<?php echo rawurlencode($currentImageFilename); ?>"
                        alt="Current product image"
                        style="max-width:200px; max-height:200px; object-fit:contain; border-radius:10px;"
                    >

                </div>

            <?php } else { ?>

                <p>No valid product image currently available.</p>

            <?php } ?>

            <label>
                <i class="fa-solid fa-upload"></i> Choose New Image (Optional)
            </label>

            <input
                type="file"
                name="image"
                id="productImage"
                accept="image/jpeg,image/png,image/webp,image/gif"
            >

            <div
                id="imagePreviewContainer"
                style="display:none; margin-top:15px;"
            >

                <p>New Image Preview:</p>

                <img
                    id="imagePreview"
                    src=""
                    alt="New product image preview"
                    style="max-width:200px; max-height:200px; object-fit:contain; border-radius:10px;"
                >

            </div>

            <small>
                Allowed formats: JPG, PNG, WEBP, GIF.
                Maximum size: 5 MB.
                Leave empty to keep the current image.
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
                value="<?php echo editProductEscape($stockInput); ?>"
                placeholder="Enter stock quantity"
                required
            >

            <button type="submit" class="admin-submit-btn">
                <i class="fa-solid fa-save"></i>
                Update Product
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
