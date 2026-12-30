<?php
session_start();
require_once 'config.php';

function redirectByRole($role)
{
    $role = strtolower(trim($role));

    switch ($role) {
        case 'admin':
        case 'administrator':
            header('Location: admin.php');
            exit;

        case 'registrar':
            header('Location: registrar.php');
            exit;

        case 'program head':
        case 'program-head':
        case 'program_head':
            header('Location: program_head.php');
            exit;

        case 'instructor':
            header('Location: instructor.php');
            exit;

        case 'professor':
            header('Location: professor.php');
            exit;

        case 'student':
            header('Location: dashboard.php');
            exit;

        default:
            return false;
    }
}

if (isset($_SESSION['user_id'], $_SESSION['role'])) {
    if (redirectByRole($_SESSION['role'])) {
        exit;
    }

    $_SESSION = [];
    session_destroy();
    session_start();
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $student_no = trim($_POST['student_no'] ?? '');
    $password = $_POST['password'] ?? '';

    if ($student_no === '' || $password === '') {
        $error = 'Please enter your student number and password.';
    } else {
        try {
            $stmt = $pdo->prepare("
                SELECT id, student_no, full_name, password_hash, role
                FROM users
                WHERE student_no = ?
                LIMIT 1
            ");

            $stmt->execute([$student_no]);
            $user = $stmt->fetch(PDO::FETCH_ASSOC);

            if ($user && password_verify($password, $user['password_hash'])) {
                $role = strtolower(trim($user['role'] ?? ''));

                $allowedRoles = [
                    'admin',
                    'administrator',
                    'registrar',
                    'program head',
                    'program-head',
                    'program_head',
                    'instructor',
                    'professor',
                    'student'
                ];

                if (!in_array($role, $allowedRoles, true)) {
                    $error = 'Invalid account role: ' .
                        htmlspecialchars($role ?: 'empty', ENT_QUOTES, 'UTF-8') .
                        '. Please check your registered account role.';
                } else {
                    session_regenerate_id(true);

                    $_SESSION['user_id'] = $user['id'];
                    $_SESSION['student_no'] = $user['student_no'];
                    $_SESSION['full_name'] = $user['full_name'];
                    $_SESSION['role'] = $role;

                    redirectByRole($role);
                }
            } else {
                $error = 'Incorrect student number or password.';
            }
        } catch (PDOException $e) {
            $error = 'Unable to log in. Please check your database configuration.';
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">

<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Login | BCC Grade Monitor</title>

<style>
* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

body {
    font-family: Arial, Helvetica, sans-serif;
    background: #4C0808;
    min-height: 100vh;
    display: flex;
    justify-content: center;
    align-items: center;
    padding: 20px;
}

.login-container {
    width: 100%;
    max-width: 430px;
}

.login-card {
    background: #ffffff;
    padding: 38px 32px;
    border-radius: 16px;
    box-shadow: 0 15px 45px rgba(0,0,0,0.25);
    width: 100%;
}

.header {
    text-align: center;
    margin-bottom: 28px;
}

.logo {
    width: 65px;
    height: 65px;
    background: #4C0808;
    color: #ffffff;
    border-radius: 50%;
    display: flex;
    justify-content: center;
    align-items: center;
    font-size: 23px;
    font-weight: bold;
    margin: 0 auto 15px;
    border: 4px solid #E8D5A5;
}

.header h1 {
    color: #4C0808;
    font-size: 23px;
    margin-bottom: 7px;
}

.header p {
    color: #777777;
    font-size: 13px;
    line-height: 1.6;
}

.form-group {
    margin-bottom: 18px;
}

label {
    display: block;
    font-size: 13px;
    font-weight: bold;
    color: #4C0808;
    margin-bottom: 7px;
}

input {
    width: 100%;
    padding: 12px 13px;
    border: 1px solid #dedede;
    border-radius: 7px;
    font-size: 14px;
    background: #fafafa;
    outline: none;
    transition: 0.2s;
}

input:focus {
    border-color: #4C0808;
    box-shadow: 0 0 0 3px rgba(76,8,8,0.10);
    background: #ffffff;
}

.password-wrapper {
    position: relative;
}

.password-wrapper input {
    padding-right: 65px;
}

.toggle-password {
    position: absolute;
    right: 12px;
    top: 50%;
    transform: translateY(-50%);
    border: none;
    background: none;
    color: #4C0808;
    font-size: 12px;
    font-weight: bold;
    cursor: pointer;
    width: auto;
    margin: 0;
    padding: 5px;
}

.login-btn {
    width: 100%;
    padding: 13px;
    background: #4C0808;
    color: #ffffff;
    border: none;
    border-radius: 7px;
    font-size: 15px;
    font-weight: bold;
    cursor: pointer;
    transition: 0.2s;
    margin-top: 5px;
}

.login-btn:hover {
    background: #6B1111;
}

.error {
    background: #FDE8E8;
    color: #B42318;
    padding: 11px;
    border-radius: 7px;
    font-size: 13px;
    margin-bottom: 17px;
}

.success {
    background: #E3F3EA;
    color: #1F7A4D;
    padding: 11px;
    border-radius: 7px;
    font-size: 13px;
    margin-bottom: 17px;
}

.register-link {
    text-align: center;
    margin-top: 22px;
    font-size: 13px;
    color: #777777;
}

.register-link a {
    color: #4C0808;
    font-weight: bold;
    text-decoration: none;
}

.register-link a:hover {
    text-decoration: underline;
}

.footer {
    text-align: center;
    color: #E8D5A5;
    font-size: 11px;
    margin-top: 20px;
    line-height: 1.7;
}

@media (max-width: 480px) {
    .login-card {
        padding: 28px 22px;
    }

    .header h1 {
        font-size: 20px;
    }
}
</style>
</head>

<body>

<div class="login-container">

    <div class="login-card">

        <div class="header">
            <div class="logo">
                BCC
            </div>

            <h1>Welcome Back!</h1>

            <p>
                Subject Checklist and Grade Monitor
            </p>

            <p>
                Binangonan Catholic College
            </p>
        </div>

        <?php if (isset($_GET['registered'])): ?>
            <div class="success">
                Account created successfully!
                You can now log in.
            </div>
        <?php endif; ?>

        <?php if ($error): ?>
            <div class="error">
                <?= $error ?>
            </div>
        <?php endif; ?>

        <form method="POST" action="">

            <div class="form-group">
                <label for="student_no">
                    Student / Employee Number
                </label>

                <input
                    type="text"
                    id="student_no"
                    name="student_no"
                    placeholder="Enter your ID number"
                    value="<?= htmlspecialchars($_POST['student_no'] ?? '', ENT_QUOTES, 'UTF-8') ?>"
                    autocomplete="username"
                    required
                >
            </div>

            <div class="form-group">
                <label for="password">
                    Password
                </label>

                <div class="password-wrapper">
                    <input
                        type="password"
                        id="password"
                        name="password"
                        placeholder="Enter your password"
                        autocomplete="current-password"
                        required
                    >

                    <button
                        type="button"
                        class="toggle-password"
                        onclick="togglePassword()"
                        id="toggleBtn"
                    >
                        Show
                    </button>
                </div>
            </div>

            <button type="submit" class="login-btn">
                Log In
            </button>

        </form>

        <div class="register-link">
            Don't have an account?

            <a href="register.php">
                Create Account
            </a>
        </div>

    </div>

    <div class="footer">
        © <?= date('Y') ?> Binangonan Catholic College

        <br>

        Subject Checklist and Grade Monitor
    </div>

</div>

<script>
function togglePassword() {
    const password = document.getElementById('password');
    const toggleBtn = document.getElementById('toggleBtn');

    if (password.type === 'password') {
        password.type = 'text';
        toggleBtn.textContent = 'Hide';
    } else {
        password.type = 'password';
        toggleBtn.textContent = 'Show';
    }
}
</script>

</body>
</html>