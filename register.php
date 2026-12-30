
<?php
session_start();
require_once 'config.php';

$error = '';

function old($key) {
    return htmlspecialchars($_POST[$key] ?? '', ENT_QUOTES, 'UTF-8');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $student_no = trim($_POST['student_no'] ?? '');
    $full_name = trim($_POST['full_name'] ?? '');
    $password = $_POST['password'] ?? '';
    $role = strtolower(trim($_POST['role'] ?? ''));
    $program = trim($_POST['program'] ?? '');

    
    $allowedRoles = [
        'registrar',
        'program_head',
        'instructor',
        'student'
    ];

    // Validate inputs
    if (
        $student_no === '' ||
        $full_name === '' ||
        strlen($password) < 6 ||
        !in_array($role, $allowedRoles, true) ||
        ($role === 'student' && $program === '')
    ) {

        $error = 'Please fill in all fields correctly. Students must enter their program. Password must be at least 6 characters.';

    } else {

        try {

            // Automatically use student/employee number as username
            $username = $student_no;

            // Check duplicate student/employee number or username
            $check = $pdo->prepare("
                SELECT id
                FROM users
                WHERE student_no = ? OR username = ?
                LIMIT 1
            ");

            $check->execute([
                $student_no,
                $username
            ]);

            if ($check->fetch()) {

                $error = 'Student / Employee number or username is already registered.';

            } else {

                // Hash password
                $hash = password_hash($password, PASSWORD_DEFAULT);

                // Only student accounts will have a program
                $programToSave = ($role === 'student') ? $program : null;

                // Insert account, including username
                $ins = $pdo->prepare("
                    INSERT INTO users
                    (
                        username,
                        student_no,
                        full_name,
                        program,
                        password_hash,
                        role
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                ");

                $ins->execute([
                    $username,
                    $student_no,
                    $full_name,
                    $programToSave,
                    $hash,
                    $role
                ]);

                header('Location: index.php?registered=1');
                exit;
            }

        } catch (PDOException $e) {

            // Handle duplicate entry
            if ($e->getCode() === '23000') {

                $error = 'This username or student/employee number is already registered. Please use a different ID number.';

            } else {

                $error = 'Registration failed. Please check your database configuration.';

            }
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>Create Account | BCC Grade Monitor</title>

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

.register-container {
    width: 100%;
    max-width: 430px;
}

.register-card {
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
}

.form-group {
    margin-bottom: 17px;
}

label {
    display: block;
    font-size: 13px;
    font-weight: bold;
    color: #4C0808;
    margin-bottom: 7px;
}

input,
select {
    width: 100%;
    padding: 12px 13px;
    border: 1px solid #dedede;
    border-radius: 7px;
    font-size: 14px;
    background: #fafafa;
    outline: none;
    transition: 0.2s;
}

input:focus,
select:focus {
    border-color: #4C0808;
    box-shadow: 0 0 0 3px rgba(76,8,8,0.10);
    background: #ffffff;
}

button {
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

button:hover {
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

.login-link {
    text-align: center;
    margin-top: 22px;
    font-size: 13px;
    color: #777777;
}

.login-link a {
    color: #4C0808;
    font-weight: bold;
    text-decoration: none;
}

.login-link a:hover {
    text-decoration: underline;
}

.footer {
    text-align: center;
    color: #E8D5A5;
    font-size: 11px;
    margin-top: 20px;
}

.program-group {
    display: none;
}

.program-group.show {
    display: block;
}

@media (max-width: 480px) {

    .register-card {
        padding: 28px 22px;
    }

    .header h1 {
        font-size: 20px;
    }

}

</style>

</head>

<body>

<div class="register-container">

    <div class="register-card">

        <div class="header">

            <div class="logo">BCC</div>

            <h1>Create Account</h1>

            <p>Subject Checklist and Grade Monitor</p>
            <p>Binangonan Catholic College</p>

        </div>

        <?php if ($error): ?>

            <div class="error">
                <?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?>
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
                    value="<?= old('student_no') ?>"
                    required
                >

            </div>

            <div class="form-group">

                <label for="full_name">Full Name</label>

                <input
                    type="text"
                    id="full_name"
                    name="full_name"
                    placeholder="Enter your full name"
                    value="<?= old('full_name') ?>"
                    required
                >

            </div>

            <div class="form-group">

                <label for="role">Account Role</label>

                <select id="role" name="role" required>

                    <option value="">-- Select Role --</option>

                    <option value="registrar" <?= ($_POST['role'] ?? '') === 'registrar' ? 'selected' : '' ?>>
                        Registrar
                    </option>

                    <option value="program_head" <?= ($_POST['role'] ?? '') === 'program_head' ? 'selected' : '' ?>>
                        Program Head
                    </option>

                    <option value="instructor" <?= ($_POST['role'] ?? '') === 'professor' ? 'selected' : '' ?>>
                        Instructor
                    </option>

                    <option value="student" <?= ($_POST['role'] ?? '') === 'student' ? 'selected' : '' ?>>
                        Student
                    </option>

                </select>

            </div>

            <div class="form-group program-group" id="programGroup">

                <label for="program">Program</label>

                <input
                    type="text"
                    id="program"
                    name="program"
                    placeholder="Enter your program (e.g. BS Information Technology)"
                    value="<?= old('program') ?>"
                    maxlength="150"
                >

            </div>

            <div class="form-group">

                <label for="password">Password</label>

                <input
                    type="password"
                    id="password"
                    name="password"
                    placeholder="Minimum 6 characters"
                    minlength="6"
                    required
                >

            </div>

            <button type="submit">
                Create Account
            </button>

        </form>

        <div class="login-link">

            Already have an account?

            <a href="index.php">Log in</a>

        </div>

    </div>

    <div class="footer">

        © <?= date('Y') ?> Binangonan Catholic College

        <br>

        Subject Checklist and Grade Monitor

    </div>

</div>

<script>

document.addEventListener('DOMContentLoaded', function () {

    const roleSelect = document.getElementById('role');
    const programGroup = document.getElementById('programGroup');
    const programInput = document.getElementById('program');

    function toggleProgramField() {

        const isStudent = roleSelect.value === 'student';

        programGroup.classList.toggle('show', isStudent);
        programInput.required = isStudent;

        if (!isStudent) {
            programInput.value = '';
        }

    }

    roleSelect.addEventListener('change', toggleProgramField);

    toggleProgramField();

});

</script>

</body>
</html>
