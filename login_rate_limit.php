
<?php

// All rate-limit time calculations use the MySQL server clock.


// Validate rate-limit function arguments.
function isValidRateLimitRequest($scope, $identifierHash)
{
    return (
        is_string($scope) &&
        $scope !== "" &&
        strlen($scope) <= 10 &&
        is_string($identifierHash) &&
        preg_match('/^[a-f0-9]{64}$/', $identifierHash) === 1
    );
}


// Check whether an identifier is temporarily locked.
function isLoginRateLimited($conn, $scope, $identifierHash)
{
    if (!isValidRateLimitRequest($scope, $identifierHash)) {
        error_log("AAAS MARKET: Invalid rate-limit check parameters.");
        return true;
    }

    try {

        $stmt = mysqli_prepare(
            $conn,
            "SELECT
                (locked_until IS NOT NULL AND locked_until > NOW()) AS is_locked,
                (window_started_at <= DATE_SUB(NOW(), INTERVAL 15 MINUTE)) AS window_expired
             FROM login_rate_limits
             WHERE scope = ? AND identifier_hash = ?
             LIMIT 1"
        );

        mysqli_stmt_bind_param(
            $stmt,
            "ss",
            $scope,
            $identifierHash
        );

        mysqli_stmt_execute($stmt);

        $result = mysqli_stmt_get_result($stmt);
        $record = mysqli_fetch_assoc($result);

        mysqli_free_result($result);
        mysqli_stmt_close($stmt);

        if ($record === null) {
            return false;
        }

        // Reject requests while the lockout is active.
        if ((int)$record['is_locked'] === 1) {
            return true;
        }

        // Reset an expired 15-minute attempt window.
        if ((int)$record['window_expired'] === 1) {

            $stmt = mysqli_prepare(
                $conn,
                "UPDATE login_rate_limits
                 SET attempts = 0,
                     window_started_at = NOW(),
                     locked_until = NULL
                 WHERE scope = ? AND identifier_hash = ?"
            );

            mysqli_stmt_bind_param(
                $stmt,
                "ss",
                $scope,
                $identifierHash
            );

            mysqli_stmt_execute($stmt);
            mysqli_stmt_close($stmt);
        }

        return false;

    } catch (Throwable $e) {

        error_log(
            "AAAS MARKET: Rate-limit check failed: " .
            $e->getMessage()
        );

        // Fail closed if the rate-limit check cannot be completed.
        return true;
    }
}


// Record a rate-limit attempt.
// Used for registration and other request-limiting operations.
function recordRateLimitAttempt($conn, $scope, $identifierHash)
{
    if (!isValidRateLimitRequest($scope, $identifierHash)) {
        error_log("AAAS MARKET: Invalid rate-limit recording parameters.");
        return false;
    }

    $transactionStarted = false;

    try {

        mysqli_begin_transaction($conn);
        $transactionStarted = true;

        // Create the rate-limit record if it does not exist.
        $stmt = mysqli_prepare(
            $conn,
            "INSERT IGNORE INTO login_rate_limits
                (scope, identifier_hash, attempts, window_started_at)
             VALUES (?, ?, 0, NOW())"
        );

        mysqli_stmt_bind_param(
            $stmt,
            "ss",
            $scope,
            $identifierHash
        );

        mysqli_stmt_execute($stmt);
        mysqli_stmt_close($stmt);

        // Lock the record while checking and updating it.
        $stmt = mysqli_prepare(
            $conn,
            "SELECT
                attempts,
                (locked_until IS NOT NULL AND locked_until > NOW()) AS is_locked,
                (window_started_at <= DATE_SUB(NOW(), INTERVAL 15 MINUTE)) AS window_expired
             FROM login_rate_limits
             WHERE scope = ? AND identifier_hash = ?
             FOR UPDATE"
        );

        mysqli_stmt_bind_param(
            $stmt,
            "ss",
            $scope,
            $identifierHash
        );

        mysqli_stmt_execute($stmt);

        $result = mysqli_stmt_get_result($stmt);
        $record = mysqli_fetch_assoc($result);

        mysqli_free_result($result);
        mysqli_stmt_close($stmt);

        if ($record === null) {
            throw new Exception("Rate-limit record was not found.");
        }

        // Do not increase attempts while a lockout is active.
        if ((int)$record['is_locked'] === 1) {

            mysqli_commit($conn);
            $transactionStarted = false;

            return false;
        }

        $attempts = (int)$record['attempts'];
        $newWindow = (int)$record['window_expired'];

        // Start a new window if the previous window expired.
        if ($newWindow === 1) {
            $attempts = 0;
        }

        $attempts++;

        // Lock after five attempts.
        $stmt = mysqli_prepare(
            $conn,
            "UPDATE login_rate_limits
             SET attempts = ?,
                 window_started_at = IF(?, NOW(), window_started_at),
                 locked_until = IF(
                     ? >= 5,
                     DATE_ADD(NOW(), INTERVAL 15 MINUTE),
                     NULL
                 )
             WHERE scope = ? AND identifier_hash = ?"
        );

        mysqli_stmt_bind_param(
            $stmt,
            "iiiss",
            $attempts,
            $newWindow,
            $attempts,
            $scope,
            $identifierHash
        );

        mysqli_stmt_execute($stmt);
        mysqli_stmt_close($stmt);

        mysqli_commit($conn);
        $transactionStarted = false;

        return true;

    } catch (Throwable $e) {

        if ($transactionStarted) {

            try {
                mysqli_rollback($conn);
            } catch (Throwable $rollbackError) {

                error_log(
                    "AAAS MARKET: Rate-limit rollback failed: " .
                    $rollbackError->getMessage()
                );
            }
        }

        error_log(
            "AAAS MARKET: Rate-limit recording failed: " .
            $e->getMessage()
        );

        return false;
    }
}


// Backward-compatible function for existing login and recovery pages.
function recordFailedLoginAttempt($conn, $scope, $identifierHash)
{
    return recordRateLimitAttempt(
        $conn,
        $scope,
        $identifierHash
    );
}


// Clear rate-limit records after successful login.
function clearLoginRateLimit($conn, $scope, $identifierHash)
{
    if (!isValidRateLimitRequest($scope, $identifierHash)) {
        error_log("AAAS MARKET: Invalid rate-limit cleanup parameters.");
        return false;
    }

    try {

        $stmt = mysqli_prepare(
            $conn,
            "DELETE FROM login_rate_limits
             WHERE scope = ? AND identifier_hash = ?"
        );

        mysqli_stmt_bind_param(
            $stmt,
            "ss",
            $scope,
            $identifierHash
        );

        mysqli_stmt_execute($stmt);
        mysqli_stmt_close($stmt);

        return true;

    } catch (Throwable $e) {

        error_log(
            "AAAS MARKET: Rate-limit cleanup failed: " .
            $e->getMessage()
        );

        return false;
    }
}

?>
