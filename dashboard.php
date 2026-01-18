<?php

session_start();
require 'db.php';

$user_email = '';

if (isset($_SESSION['user_id'])) {
    $user_id = $_SESSION['user_id'];
    
    // Use prepared statement to prevent SQL injection
    $stmt = $pdo->prepare("SELECT email FROM users WHERE id = ?");
    $stmt->execute([$user_id]);
    $user = $stmt->fetch();
    
    if ($user) {
        $user_email = $user['email'];
    } else {
        // User session is invalid, redirect to login
        session_destroy();
        header('Location: login.php');
        exit;
    }
} else {
    // Redirect to login if not authenticated
    header('Location: login.php');
    exit;
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>Dashboard</title>
</head>
<body>

<h1>Welcome to my site</h1>
<?php if ($user_email): ?>
    <p>Logged In User: <?php echo htmlspecialchars($user_email); ?></p>
<?php endif; ?>

<a href="logout.php">
    <button>Logout</button>
</a>

</body>
</html>
