<?php

session_start();
require 'db.php';

$error = '';

// Initialize login attempts tracking
if (!isset($_SESSION['login_attempts'])) {
    $_SESSION['login_attempts'] = 0;
    $_SESSION['last_attempt_time'] = 0;
}

// Rate limiting: max 5 attempts per 15 minutes
$max_attempts = 5;
$lockout_time = 900; // 15 minutes in seconds

$current_time = time();
$time_since_last_attempt = $current_time - $_SESSION['last_attempt_time'];

if ($time_since_last_attempt > $lockout_time) {
    $_SESSION['login_attempts'] = 0;
}

try {

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {

        // Check if account is locked due to too many attempts
        if ($_SESSION['login_attempts'] >= $max_attempts) {
            $error = "Too many login attempts. Please try again later.";
        } else {
            
            // Validate CSRF token
            if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
                throw new Exception('CSRF token validation failed');
            }

            $email = trim($_POST['email'] ?? '');
            $password = $_POST['password'] ?? '';

            // Input validation
            if (empty($email) || empty($password)) {
                $error = "Invalid credentials";
                $_SESSION['login_attempts']++;
                $_SESSION['last_attempt_time'] = $current_time;
            } else {
                // Validate email format
                if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                    $error = "Invalid credentials";
                    $_SESSION['login_attempts']++;
                    $_SESSION['last_attempt_time'] = $current_time;
                } else {
                    // Use prepared statement to prevent SQL injection
                    $stmt = $pdo->prepare("SELECT id, password FROM users WHERE email = ?");
                    $stmt->execute([$email]);
                    $user = $stmt->fetch();

                    if ($user && password_verify($password, $user['password'])) {
                        // Reset login attempts on successful login
                        $_SESSION['login_attempts'] = 0;
                        $_SESSION['user_id'] = $user['id'];
                        header('Location: dashboard.php');
                        exit;
                    } else {
                        $error = "Invalid credentials";
                        $_SESSION['login_attempts']++;
                        $_SESSION['last_attempt_time'] = $current_time;
                    }
                }
            }
        }

    }

} catch (Exception $e) {
    $error = "An error occurred. Please try again.";
}

// Generate CSRF token if not exists
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>Login</title>
</head>
<body>

<h2>Login</h2>

<?php if ($error): ?>
    <p style="color:red;"><?php echo htmlspecialchars($error); ?></p>
<?php endif; ?>

<form method="POST">
    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>">
    
    <label>Email:</label><br>
    <input type="email" name="email" required><br><br>

    <label>Password:</label><br>
    <input type="password" name="password" required><br><br>

    <button type="submit">Login</button>
</form>
<br>
<a href="signup.php">Go to Signup</a>
</body>
</html>
