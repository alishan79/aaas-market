
# AAAS MARKET

AAAS MARKET is a PHP and MySQL-based online shopping application developed using XAMPP. It provides customers with an online shopping experience and administrators with tools to manage products and orders.

## Features

### Customer Features
- Customer registration and login
- Email verification
- Forgot password and password reset
- Product browsing and search
- Shopping cart
- Stock-aware cart updates
- Checkout and order placement
- Order history and order details
- Customer password change

### Administrator Features
- Secure administrator login
- Admin dashboard
- Product management (add, edit, and delete)
- Product image uploads
- Order management
- Order status updates
- Sales reports

### Security Features
- Password hashing
- CSRF protection
- Login rate limiting
- Password reset rate limiting
- Session security settings
- Input validation
- Prepared SQL statements
- Secure file upload validation
- Protected configuration files
- Restricted access to private files and directories

## Technologies Used

- PHP
- MySQL
- MySQLi
- HTML5
- CSS3
- JavaScript
- Font Awesome
- PHPMailer
- Composer
- Apache
- XAMPP

## Requirements

- XAMPP
- PHP 8.2 or compatible version
- MySQL or MariaDB
- Composer
- Web browser

## Installation and Setup

### 1. Clone the Repository

Place the project inside the XAMPP `htdocs` directory.

### 2. Create the Database

1. Start Apache and MySQL from XAMPP.
2. Open phpMyAdmin.
3. Create a database named `online_shopping`.
4. Import a database SQL file if one is provided with the project.

**Note:** A database backup is not included in this repository. The database structure and sample data must be prepared separately.

### 3. Configure Database Connection

1. Copy `config.example.php`.
2. Rename the copy to `config.php`.
3. Update the database connection settings for your local environment.

### 4. Configure Email

1. Copy `mail_config.example.php`.
2. Rename the copy to `mail_config.php`.
3. Enter your own Gmail address and Gmail App Password.
4. Never publish your actual email credentials or App Password.

### 5. Install Dependencies

Open a terminal in the project directory and run:

```bash
composer install
```

### 6. Run the Application

Open your browser and visit:

```text
http://localhost/online_shopping/
```

## Project Structure

```text
online_shopping/
├── admin/
├── css/
├── images/
├── config.example.php
├── mail_config.example.php
├── composer.json
├── composer.lock
├── index.php
├── login.php
├── register.php
├── cart.php
├── checkout.php
├── my_orders.php
├── place_order.php
└── README.md
```

## Security Notice

Real configuration files, database backups, Composer dependencies, and local development files are excluded from this repository.

Use your own database credentials and email settings when running the application locally.

## Project Purpose

This project was developed as a practical demonstration of PHP, MySQL, e-commerce functionality, database integration, and web application security.

---

**AAAS MARKET — Online Shopping Application**
